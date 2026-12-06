package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"homelab-policy-controller/internal/policy"
	"homelab-policy-controller/internal/unified"
)

const version = "sdwan-engine 1.0.0-unified"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		printUsage(errOut)
		return 2
	}
	cmd := args[0]
	switch cmd {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "validate":
		return cmdValidate(args[1:], out, errOut)
	case "render":
		return cmdRender(args[1:], out, errOut)
	case "import-dwsplit":
		return cmdImportDWSplit(args[1:], out, errOut)
	case "import-bundle":
		return cmdImportBundle(args[1:], out, errOut)
	case "boot-guard":
		return cmdBootGuard(args[1:], out, errOut)
	case "update-lists":
		return cmdUpdateLists(args[1:], out, errOut)
	case "update-geo":
		return cmdUpdateGeo(args[1:], out, errOut)
	case "render-singbox":
		return cmdRenderSingBox(args[1:], out, errOut)
	case "import-airport":
		return cmdImportAirport(args[1:], out, errOut)
	case "explain":
		return cmdExplain(args[1:], out, errOut)
	case "sysupgrade-sync":
		return cmdSysupgradeSync(args[1:], out, errOut)
	case "run":
		return cmdRun(args[1:], out, errOut)
	case "status", "toggle", "reload", "ddns-sync":
		return cmdClient(cmd, args[1:], out, errOut)
	default:
		printUsage(errOut)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: sdwan-engine {run|validate|render|render-singbox|explain|import-dwsplit|import-bundle|import-airport|boot-guard|update-lists|update-geo|sysupgrade-sync|status|toggle|reload|ddns-sync|version} [flags]")
}

func cmdValidate(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return writeOutJSON(out, map[string]any{"valid": true, "metadata": cfg.Metadata, "egresses": len(cfg.Egresses), "groups": len(cfg.EgressGroups), "policies": len(cfg.Policies)})
}

func cmdExplain(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	iif := fs.String("iif", "", "incoming interface name")
	srcIP := fs.String("src-ip", "", "source IPv4")
	srcMAC := fs.String("src-mac", "", "source MAC")
	proto := fs.String("proto", "", "L4 protocol (tcp|udp|icmp)")
	sport := fs.Int("sport", 0, "source port")
	dport := fs.Int("dport", 0, "destination port")
	dstIP := fs.String("dst-ip", "", "destination IPv4")
	domain := fs.String("domain", "", "destination domain")
	country := fs.String("country", "", "country ISO code override")
	region := fs.String("region", "", "region override (ASIA|EUROPE|AMERICAS|OCEANIA|AFRICA)")
	asn := fs.Uint("asn", 0, "destination ASN override")
	carrier := fs.String("carrier", "", "carrier set override")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	geo, err := unified.BuildGeoIndex(cfg)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	st := unified.ExplainState{
		Geo:          geo,
		CarrierCIDRs: unified.LoadCarrierPrefixesFromDir(cfg),
	}
	res := unified.Explain(cfg, st, unified.ExplainQuery{
		IIFName:    *iif,
		SourceIP:   *srcIP,
		SourceMAC:  *srcMAC,
		Protocol:   *proto,
		SourcePort: *sport,
		DestPort:   *dport,
		DestIP:     *dstIP,
		Domain:     *domain,
		Country:    *country,
		Region:     *region,
		ASN:        uint32(*asn),
		CarrierSet: *carrier,
	})
	return writeOutJSON(out, res)
}

func cmdRenderSingBox(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("render-singbox", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	outPath := fs.String("out", "", "write sing-box JSON to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, err := unified.LoadAllProxyNodes(ctx, cfg, nil)
	if err != nil && len(nodes) == 0 {
		fmt.Fprintln(errOut, err)
		return 1
	}
	raw, err := unified.CompileSingBoxConfig(cfg, nodes)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if len(raw) == 0 {
		raw = []byte("{}\n")
	}
	return writeYAMLTarget(out, errOut, *outPath, raw)
}

func cmdUpdateGeo(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("update-geo", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	counts, err := unified.UpdateCountryLists(ctx, cfg, nil)
	_ = writeOutJSON(out, map[string]any{"counts": counts})
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

func cmdImportAirport(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("import-airport", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, err := unified.LoadAllProxyNodes(ctx, cfg, nil)
	if err != nil && len(nodes) == 0 {
		fmt.Fprintln(errOut, err)
		return 1
	}
	type sanitizedNode struct {
		ID       string `json:"id"`
		Name     string `json:"name,omitempty"`
		Protocol string `json:"protocol"`
		Server   string `json:"server,omitempty"`
		Port     int    `json:"port,omitempty"`
		Country  string `json:"country,omitempty"`
		Region   string `json:"region,omitempty"`
		Tier     string `json:"tier,omitempty"`
	}
	summary := make([]sanitizedNode, 0, len(nodes))
	for _, n := range nodes {
		summary = append(summary, sanitizedNode{
			ID:       n.ID,
			Name:     n.Name,
			Protocol: n.Protocol,
			Server:   n.Server,
			Port:     n.Port,
			Country:  n.Country,
			Region:   n.Region,
			Tier:     n.Tier,
		})
	}
	return writeOutJSON(out, map[string]any{"node_count": len(summary), "nodes": summary})
}

func cmdRender(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	snap := unified.RuntimeSnapshot{Interfaces: map[string]unified.InterfaceInfo{}, ActiveMember: map[string]string{}}
	for _, e := range cfg.Egresses {
		dev := e.Device
		if dev == "" {
			dev = e.Interface
		}
		snap.Interfaces[e.ID] = unified.InterfaceInfo{Logical: e.Interface, Device: dev, Up: true}
	}
	for _, g := range cfg.EgressGroups {
		if len(g.Members) > 0 {
			snap.ActiveMember[g.ID] = g.Members[0]
		}
	}
	res := map[string]any{
		"nft_table":   unified.RenderTableInit(cfg, snap),
		"boot_guard":  unified.RenderBootGuard(cfg),
		"offload_bit": fmt.Sprintf("0x%x", unified.OffloadBit(cfg.Runtime.MarkMask)),
		"egresses":    cfg.Egresses,
		"groups":      cfg.EgressGroups,
	}
	return writeOutJSON(out, res)
}

func cmdImportDWSplit(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("import-dwsplit", flag.ContinueOnError)
	fs.SetOutput(errOut)
	uciPath := fs.String("uci", "/etc/config/dwsplit", "dwsplit UCI config path")
	bootPath := fs.String("boot-uci", "", "optional dwsplit_boot UCI config path")
	listsDir := fs.String("lists-dir", "/etc/sdwan-unified/lists", "target carrier lists directory")
	outPath := fs.String("out", "", "write YAML to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dwBytes, err := os.ReadFile(*uciPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	var bootBytes []byte
	if *bootPath != "" {
		bootBytes, err = os.ReadFile(*bootPath)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
	}
	cfg, err := unified.ImportDWSplitUCI(dwBytes, bootBytes, *listsDir)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	yamlBytes, err := cfg.MarshalYAML()
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return writeYAMLTarget(out, errOut, *outPath, yamlBytes)
}

func cmdImportBundle(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("import-bundle", flag.ContinueOnError)
	fs.SetOutput(errOut)
	bundlePath := fs.String("bundle", "", "HPC PolicyBundle YAML path")
	outPath := fs.String("out", "", "write YAML to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *bundlePath == "" {
		fmt.Fprintln(errOut, "--bundle required")
		return 2
	}
	pb, err := policy.Load(*bundlePath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	cfg, err := unified.FromPolicyBundle(pb)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	yamlBytes, err := cfg.MarshalYAML()
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return writeYAMLTarget(out, errOut, *outPath, yamlBytes)
}

func cmdBootGuard(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: sdwan-engine boot-guard {arm|release|disarm|render} --config FILE")
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("boot-guard", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if action == "render" {
		fmt.Fprint(out, unified.RenderBootGuard(cfg))
		return 0
	}
	mgr := unified.NewBootGuardManager(cfg, unified.NewOSBackend())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch action {
	case "arm":
		err = mgr.Arm(ctx)
	case "release":
		err = mgr.Release(ctx)
	case "disarm":
		err = mgr.Disarm(ctx)
	default:
		fmt.Fprintln(errOut, "unknown boot-guard action:", action)
		return 2
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return writeOutJSON(out, map[string]any{"boot_guard": action, "ok": true})
}

func cmdUpdateLists(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("update-lists", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	lm := unified.NewListManager(cfg, unified.NewOSBackend(), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := lm.UpdateAll(ctx)
	_ = writeOutJSON(out, res)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

func cmdSysupgradeSync(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("sysupgrade-sync", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	added, err := unified.EnsureSysupgradePersistence(cfg)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return writeOutJSON(out, map[string]any{"sysupgrade_conf": cfg.Runtime.SysupgradeConf, "added": added})
}

func cmdRun(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "unified YAML policy path (required)")
	httpAddr := fs.String("http", "127.0.0.1:18266", "loopback HTTP management address (empty to disable)")
	sockPath := fs.String("sock", "/var/run/sdwan-unified.sock", "Unix control socket path (empty to disable)")
	syncSysupgrade := fs.Bool("sync-sysupgrade", true, "ensure persist_paths exist in sysupgrade.conf")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(errOut, "--config required")
		return 2
	}
	cfg, err := unified.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if *syncSysupgrade {
		_, _ = unified.EnsureSysupgradePersistence(cfg)
	}
	eng, err := unified.NewEngine(cfg, unified.NewOSBackend(), unified.WithConfigPath(*cfgPath))
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	handler := unified.NewAPIHandler(eng)
	var servers []*http.Server
	if *httpAddr != "" {
		ln, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			fmt.Fprintln(errOut, "http listen:", err)
			return 1
		}
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, srv)
		go func() { _ = srv.Serve(ln) }()
	}
	if *sockPath != "" {
		_ = os.MkdirAll(filepath.Dir(*sockPath), 0755)
		_ = os.Remove(*sockPath)
		ln, err := net.Listen("unix", *sockPath)
		if err != nil {
			fmt.Fprintln(errOut, "unix listen:", err)
			return 1
		}
		_ = os.Chmod(*sockPath, 0600)
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, srv)
		go func() { _ = srv.Serve(ln) }()
		defer os.Remove(*sockPath)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(shutCtx)
		}
	}()

	_ = json.NewEncoder(out).Encode(map[string]any{"event": "starting", "http": *httpAddr, "sock": *sockPath})
	if err := eng.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

func cmdClient(action string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(errOut)
	sockPath := fs.String("sock", "/var/run/sdwan-unified.sock", "Unix socket path")
	httpAddr := fs.String("http", "", "HTTP address override (e.g. http://127.0.0.1:18266)")
	enable := fs.String("enable", "", "optional true|false for toggle")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	client := &http.Client{Timeout: 15 * time.Second}
	baseURL := strings.TrimRight(*httpAddr, "/")
	if baseURL == "" {
		baseURL = "http://unix"
		client.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", *sockPath)
			},
		}
	}

	method := http.MethodPost
	path := ""
	var body io.Reader
	switch action {
	case "status":
		method = http.MethodGet
		path = "/api/v1/status"
	case "toggle":
		path = "/api/v1/toggle"
		if *enable == "true" || *enable == "false" {
			body = bytes.NewBufferString(fmt.Sprintf(`{"enabled":%s}`, *enable))
		}
	case "reload":
		path = "/api/v1/reload"
	case "ddns-sync":
		path = "/api/v1/ddns/sync"
	}

	req, err := http.NewRequest(method, baseURL+path, body)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_, _ = fmt.Fprintln(out, strings.TrimSpace(string(raw)))
	if resp.StatusCode >= 400 {
		return 1
	}
	return 0
}

func writeOutJSON(out io.Writer, v any) int {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return 0
}

func writeYAMLTarget(out, errOut io.Writer, path string, data []byte) int {
	if path == "" {
		_, _ = out.Write(data)
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}
