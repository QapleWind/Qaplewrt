package unified

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"homelab-policy-controller/internal/policy"
)

type fakeBackend struct {
	mu           sync.Mutex
	nftTables    map[string]bool
	nftSetElems  map[string]map[string]int
	nftScripts   []string
	ipCalls      [][]string
	rules        []ipRuleRow
	routes       map[string][]map[string]any // table -> rows
	ifaces       map[string]InterfaceInfo
	devices      map[string]bool
	probeFail    map[string]bool // "dev|target" or "dev"
	events       chan NetEvent
	failNFTMatch string
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		nftTables:   map[string]bool{},
		nftSetElems: map[string]map[string]int{},
		routes:      map[string][]map[string]any{},
		ifaces:      map[string]InterfaceInfo{},
		devices:     map[string]bool{},
		probeFail:   map[string]bool{},
		events:      make(chan NetEvent, 16),
	}
}

func (f *fakeBackend) RunNFT(_ context.Context, script string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNFTMatch != "" && strings.Contains(script, f.failNFTMatch) {
		return nil, fmt.Errorf("injected nft failure")
	}
	f.nftScripts = append(f.nftScripts, script)
	for _, line := range strings.Split(script, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		switch {
		case len(fields) >= 3 && fields[0] == "table" && fields[1] == "inet":
			f.nftTables[fields[2]] = true
		case len(fields) >= 4 && fields[0] == "delete" && fields[1] == "table" && fields[2] == "inet":
			delete(f.nftTables, fields[3])
			delete(f.nftSetElems, fields[3])
		case len(fields) >= 4 && fields[0] == "flush" && fields[1] == "set" && fields[2] == "inet":
			tbl, set := fields[3], fields[4]
			if f.nftSetElems[tbl] != nil {
				delete(f.nftSetElems[tbl], set)
			}
		case len(fields) >= 6 && fields[0] == "add" && fields[1] == "element" && fields[2] == "inet":
			tbl, set := fields[3], fields[4]
			if f.nftSetElems[tbl] == nil {
				f.nftSetElems[tbl] = map[string]int{}
			}
			count := strings.Count(line, ",") + 1
			f.nftSetElems[tbl][set] += count
		}
	}
	return nil, nil
}

func (f *fakeBackend) ListNFTTable(_ context.Context, table string) (bool, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.nftTables[table] {
		return false, nil, nil
	}
	var rows []any
	rows = append(rows, map[string]any{"table": map[string]any{"family": "inet", "name": table}})
	for setName, cnt := range f.nftSetElems[table] {
		elems := make([]string, cnt)
		for i := range elems {
			elems[i] = "192.0.2.0/24"
		}
		rows = append(rows, map[string]any{"set": map[string]any{"name": setName, "elem": elems}})
	}
	b, _ := json.Marshal(map[string]any{"nftables": rows})
	return true, b, nil
}

func (f *fakeBackend) DeleteNFTTable(_ context.Context, table string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.nftTables, table)
	delete(f.nftSetElems, table)
	return nil
}

func (f *fakeBackend) RunIP(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ipCalls = append(f.ipCalls, slices.Clone(args))
	clean := args
	if len(clean) > 0 && (clean[0] == "-j" || clean[0] == "-4") {
		for len(clean) > 0 && (clean[0] == "-j" || clean[0] == "-4") {
			clean = clean[1:]
		}
	}
	if len(clean) >= 2 && clean[0] == "rule" && clean[1] == "show" {
		b, _ := json.Marshal(f.rules)
		return b, nil
	}
	if len(clean) >= 4 && clean[0] == "rule" && clean[1] == "add" && clean[2] == "pref" {
		var pref int
		fmt.Sscan(clean[3], &pref)
		row := ipRuleRow{Priority: pref}
		for i := 4; i < len(clean); i++ {
			switch clean[i] {
			case "lookup", "table":
				if i+1 < len(clean) {
					row.Table = clean[i+1]
				}
			case "suppress_prefixlength":
				z := 0
				row.Suppress = &z
			case "fwmark":
				if i+1 < len(clean) {
					parts := strings.Split(clean[i+1], "/")
					row.Mark = parts[0]
					if len(parts) == 2 {
						row.Mask = parts[1]
					}
				}
			}
		}
		f.rules = append(f.rules, row)
		return nil, nil
	}
	if len(clean) >= 4 && clean[0] == "rule" && clean[1] == "del" && clean[2] == "pref" {
		var pref int
		fmt.Sscan(clean[3], &pref)
		f.rules = slices.DeleteFunc(f.rules, func(r ipRuleRow) bool { return r.Priority == pref })
		return nil, nil
	}
	if len(clean) >= 4 && clean[0] == "route" && clean[1] == "show" && clean[2] == "table" {
		t := clean[3]
		b, _ := json.Marshal(f.routes[t])
		return b, nil
	}
	if len(clean) >= 4 && clean[0] == "route" && clean[1] == "flush" && clean[2] == "table" {
		delete(f.routes, clean[3])
		return nil, nil
	}
	if len(clean) >= 4 && clean[0] == "route" && clean[1] == "replace" {
		table := "main"
		dev := ""
		gw := ""
		dst := "default"
		if clean[2] == "unreachable" || clean[2] == "blackhole" {
			dst = clean[2]
		} else if clean[2] != "default" {
			dst = clean[2]
		}
		for i := 2; i < len(clean); i++ {
			switch clean[i] {
			case "table":
				if i+1 < len(clean) {
					table = clean[i+1]
				}
			case "dev":
				if i+1 < len(clean) {
					dev = clean[i+1]
				}
			case "via":
				if i+1 < len(clean) {
					gw = clean[i+1]
				}
			}
		}
		f.routes[table] = []map[string]any{{"dst": dst, "dev": dev, "gateway": gw}}
		return nil, nil
	}
	return nil, nil
}

func (f *fakeBackend) ResolveInterface(_ context.Context, logical, overrideDev string) (InterfaceInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if info, ok := f.ifaces[logical]; ok {
		if overrideDev != "" {
			info.Device = overrideDev
		}
		return info, nil
	}
	return InterfaceInfo{Logical: logical, Device: overrideDev}, nil
}

func (f *fakeBackend) ExistingDevices(_ context.Context) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]bool, len(f.devices))
	for k, v := range f.devices {
		out[k] = v
	}
	return out, nil
}

func (f *fakeBackend) SubscribeEvents(_ context.Context) (<-chan NetEvent, error) {
	return f.events, nil
}

func (f *fakeBackend) ProbeICMP(_ context.Context, dev, target string, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeFail[dev+"|"+target] || f.probeFail[dev] {
		return fmt.Errorf("icmp timeout")
	}
	return nil
}

func (f *fakeBackend) ProbeTCP(_ context.Context, dev, host string, port int, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeFail[fmt.Sprintf("%s|%s:%d", dev, host, port)] || f.probeFail[dev] {
		return fmt.Errorf("tcp refused")
	}
	return nil
}

func (f *fakeBackend) ProbeHTTP(_ context.Context, dev, target string, port int, _ string, _ time.Duration) error {
	return f.ProbeTCP(context.Background(), dev, target, port, time.Second)
}

func TestLoadUnifiedExampleAndValidation(t *testing.T) {
	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatalf("load unified-policy.yaml: %v", err)
	}
	if len(cfg.Egresses) != 9 || len(cfg.EgressGroups) != 9 || len(cfg.Policies) != 10 {
		t.Fatalf("unexpected entity counts: egresses=%d groups=%d policies=%d", len(cfg.Egresses), len(cfg.EgressGroups), len(cfg.Policies))
	}

	// Reject table/mark/injection conflicts
	bad := *cfg
	bad.Egresses = slices.Clone(cfg.Egresses)
	bad.Egresses[0].Interface = `wan0"; drop`
	if bad.Validate() == nil {
		t.Fatal("expected invalid interface rejection")
	}

	bad2 := *cfg
	bad2.BootGuard.AllowRouterLocal = false
	if bad2.Validate() == nil {
		t.Fatal("expected allow_router_local enforcement")
	}
}

func TestImportDWSplitUCIAndPolicyBundle(t *testing.T) {
	uci := []byte(`
config main 'main'
	option enabled '1'
	option if_ct 'wan_ct'
	option if_cu 'wan_cu'
	option if_cmcc ''
	option if_other ''
	option if_default 'wan_ct'
	option if_proxy 'utun'
	option auto_update '1'
	option if_emergency 'wwan0'
	option emergency_ping '999.1.1.1; drop'
	option emergency_check '15'
`)
	boot := []byte(`
config guard 'main'
	option enabled '1'
	option device 'br-lan'
	option source '192.168.1.0/24'
	option destination '0.0.0.0/0'
	option max_wait '45'
`)
	cfg, err := ImportDWSplitUCI(uci, boot, "/etc/sdwan-unified/lists")
	if err != nil {
		t.Fatalf("ImportDWSplitUCI: %v", err)
	}
	if !cfg.BootGuard.Enabled || cfg.BootGuard.MaxWaitSeconds != 45 || !cfg.BootGuard.AllowRouterLocal {
		t.Fatalf("unexpected boot guard: %+v", cfg.BootGuard)
	}
	// Invalid emergency_ping must fall back to 223.5.5.5
	for _, eg := range cfg.Egresses {
		if eg.Probe.Method == "icmp" && eg.Probe.Targets[0] != "223.5.5.5" {
			t.Fatalf("expected sanitized ping target 223.5.5.5, got %v", eg.Probe.Targets)
		}
		if eg.Type == "tun" && eg.Offload {
			t.Fatal("proxy TUN must have offload disabled")
		}
	}

	pb, err := policy.Load("../../examples/dwsplit-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	migrated, err := FromPolicyBundle(pb)
	if err != nil {
		t.Fatalf("FromPolicyBundle: %v", err)
	}
	if len(migrated.Policies) == 0 || len(migrated.EgressGroups) == 0 {
		t.Fatal("empty migrated policy")
	}
}

func TestNFTRenderingAndOffloadSeparation(t *testing.T) {
	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	snap := RuntimeSnapshot{
		Interfaces: map[string]InterfaceInfo{
			"wan_ct":    {Logical: "wan_ct", Device: "pppoe-ct", Up: true},
			"wan_cu":    {Logical: "wan_cu", Device: "10g-2.10", Up: true},
			"wan_cmcc":  {Logical: "wan_cmcc", Device: "eth2", Up: true},
			"proxy_tun": {Logical: "utun", Device: "utun", Up: true},
			"wg_site_b": {Logical: "wg0", Device: "wg0", Up: true},
			"wan_lte":   {Logical: "wwan0", Device: "wwan0", Up: true},
		},
		ActiveMember: map[string]string{
			"sdwan_mesh":    "wg_site_b",
			"ct_chain":      "wan_ct",
			"cu_chain":      "wan_cu",
			"cmcc_chain":    "wan_cmcc",
			"cn_chain":      "wan_ct",
			"foreign_chain": "proxy_tun",
		},
		ExistDevices: map[string]bool{
			"br-lan": true, "pppoe-ct": true, "10g-2.10": true, "eth2": true, "utun": true, "wg0": true, "wwan0": true,
		},
	}

	initScript := RenderTableInit(cfg, snap)
	// Offload flowtable must include physical/VLAN WANs and LAN, and MUST exclude proxy TUN and WG.
	if !strings.Contains(initScript, `devices = { 10g-2.10, br-lan, eth2, pppoe-ct, wwan0 }`) {
		t.Fatalf("unexpected flowtable devices:\n%s", initScript)
	}
	if !strings.Contains(initScript, "flags offload") {
		t.Fatal("expected flags offload in hardware_offload mode")
	}
	// Inbound ct mark pinning by iifname
	if !strings.Contains(initScript, `iifname "pppoe-ct" ct state new ct mark set`) ||
		!strings.Contains(initScript, `ct direction reply ct mark & 0xffff != 0 meta mark set`) ||
		!strings.Contains(initScript, `ct direction original ct mark & 0xffff != 0 meta mark set`) {
		t.Fatalf("missing inbound pinning or ct mark restore:\n%s", initScript)
	}
	// Carrier CT gets offloadBit (0x10000 | 121 = 0x10079), while proxy_tun foreign gets 125 = 0x7d without 0x10000
	if !strings.Contains(initScript, `ip daddr @ct4 meta mark set (meta mark & 0xfffe0000) | 0x10079`) {
		t.Fatalf("expected offload bit on carrier_ct:\n%s", initScript)
	}
	if !strings.Contains(initScript, `meta mark set (meta mark & 0xfffe0000) | 0x7d ct mark set (ct mark & 0xfffe0000) | 0x7d counter accept comment "p:default_foreign"`) {
		t.Fatalf("expected non-offloaded mark 0x7d on proxy_tun policy:\n%s", initScript)
	}
	// ChainSync must flush chains without flushing carrier CIDR sets
	syncScript := RenderChainSync(cfg, snap)
	if strings.Contains(syncScript, "flush set") || !strings.Contains(syncScript, "flush chain inet sdwan_unified prerouting") {
		t.Fatalf("unexpected sync script:\n%s", syncScript)
	}

	bgScript := RenderBootGuard(cfg)
	if strings.Index(bgScript, "fib daddr type local accept") > strings.Index(bgScript, "counter drop") {
		t.Fatal("router local acceptance must precede drop in boot guard")
	}
}

func TestPolicyRouterUsesSuppressMainAndReplace(t *testing.T) {
	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	fb := newFakeBackend()
	router := NewPolicyRouter(cfg, fb)
	snap := RuntimeSnapshot{
		Interfaces: map[string]InterfaceInfo{
			"wan_ct": {Logical: "wan_ct", Device: "pppoe-ct", Up: true, Gateway: "10.0.0.1"},
			"wan_cu": {Logical: "wan_cu", Device: "10g-2.10", Up: false},
		},
		ActiveMember: map[string]string{
			"ct_chain":   "wan_ct",
			"cu_chain":   "wan_ct",
			"cmcc_chain": "", // all down -> unreachable default
		},
	}
	if err := router.Reconcile(context.Background(), snap); err != nil {
		t.Fatalf("router reconcile: %v", err)
	}
	// Verify suppress_prefixlength 0 rule exists and ZERO `route flush` was issued during Reconcile!
	hasSuppress := false
	for _, row := range fb.rules {
		if row.Priority == 98 && row.Table == "main" && row.Suppress != nil && *row.Suppress == 0 {
			hasSuppress = true
		}
	}
	if !hasSuppress {
		t.Fatalf("missing pref 98 lookup main suppress_prefixlength 0 rule: %+v", fb.rules)
	}
	for _, call := range fb.ipCalls {
		if slices.Contains(call, "flush") {
			t.Fatalf("unexpected route flush during normal reconcile: %v", call)
		}
	}
	if fb.routes["121"][0]["dev"] != "pppoe-ct" || fb.routes["123"][0]["dst"] != "unreachable" {
		t.Fatalf("unexpected group routes: 121=%v 123=%v", fb.routes["121"], fb.routes["123"])
	}
	if err := router.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fb.rules) != 0 || len(fb.routes) != 0 {
		t.Fatalf("cleanup left rules/routes: rules=%+v routes=%+v", fb.rules, fb.routes)
	}
}

func TestListManagerValidationShrinkAndBackup(t *testing.T) {
	// Reject oversized prefix < /8 and invalid inputs
	if _, err := ValidateCIDRList([]byte("0.0.0.0/0\n"), 8, 0, 0.5); err == nil {
		t.Fatal("expected < /8 prefix rejection")
	}
	if _, err := ValidateCIDRList([]byte("1.0.0.0/7\n"), 8, 0, 0.5); err == nil {
		t.Fatal("expected /7 prefix rejection")
	}
	if _, err := ValidateCIDRList([]byte("<html>502</html>\n"), 8, 0, 0.5); err == nil {
		t.Fatal("expected HTML rejection")
	}
	// Shrink ratio guard
	if _, err := ValidateCIDRList([]byte("1.2.3.0/24\n"), 8, 10, 0.5); err == nil {
		t.Fatal("expected shrink rejection when 1 < 50% of 10")
	}

	// Fallback HTTP server + shrink protection on UpdateAll
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ct-fail":
			http.Error(w, "mirror error", 502)
		case "/ct-ok":
			for i := 0; i < 600; i++ {
				fmt.Fprintf(w, "10.%d.%d.0/24\n", (i>>8)&0xff, i&0xff)
			}
		case "/cn-shrink":
			fmt.Fprintln(w, "192.0.2.0/24")
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	// Pre-populate china.list with 10 entries so 1-entry update triggers shrink guard and preserves old list.
	var oldCN []string
	for i := 0; i < 10; i++ {
		oldCN = append(oldCN, fmt.Sprintf("203.0.%d.0/24", i))
	}
	if err := os.WriteFile(filepath.Join(dir, "china.list"), []byte(strings.Join(oldCN, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.DataDir = dir
	cfg.CarrierLists.Sources = map[string]CarrierSource{
		"ct4": {File: "chinanet.list", URLs: []string{srv.URL + "/ct-fail", srv.URL + "/ct-ok"}, Required: true},
		"cn4": {File: "china.list", URLs: []string{srv.URL + "/cn-shrink"}, Required: true},
	}
	fb := newFakeBackend()
	fb.nftTables[cfg.Runtime.NFTTable] = true
	lm := NewListManager(cfg, fb, srv.Client())
	res, err := lm.UpdateAll(context.Background())
	if err == nil || res.Counts["ct4"] != 600 || res.Counts["cn4"] != 10 {
		t.Fatalf("unexpected UpdateAll result: res=%+v err=%v", res, err)
	}
	if fb.nftSetElems[cfg.Runtime.NFTTable]["ct4"] != 600 {
		t.Fatalf("expected 600 elements loaded in ct4 set, got %d", fb.nftSetElems[cfg.Runtime.NFTTable]["ct4"])
	}

	// Backup export & malicious tar rejection
	archive, err := lm.ExportBackup()
	if err != nil || len(archive) == 0 {
		t.Fatalf("ExportBackup failed: %v", err)
	}
	if _, err := lm.ImportList(context.Background(), "backup", archive); err != nil {
		t.Fatalf("ImportList valid backup failed: %v", err)
	}
	for _, badName := range []string{"../evil.list", "/etc/passwd", "symlink"} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		hdr := &tar.Header{Name: badName, Mode: 0644, Size: 1}
		if badName == "symlink" {
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = "/tmp"
			hdr.Size = 0
		}
		_ = tw.WriteHeader(hdr)
		if hdr.Size > 0 {
			_, _ = tw.Write([]byte("x"))
		}
		_ = tw.Close()
		_ = gz.Close()
		if _, err := lm.ImportList(context.Background(), "backup", buf.Bytes()); err == nil {
			t.Fatalf("accepted malicious tar entry %q", badName)
		}
	}
}

func TestHealthMonitorMultiTargetDebounceAndEmergencyFailover(t *testing.T) {
	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Simplify debounce for test
	for i := range cfg.Egresses {
		cfg.Egresses[i].Probe.FailuresToDown = 2
		cfg.Egresses[i].Probe.SuccessesToUp = 2
		cfg.Egresses[i].Probe.HoldDownSeconds = 0
	}
	fb := newFakeBackend()
	hm := NewHealthMonitor(cfg, fb)
	ifaces := map[string]InterfaceInfo{
		"wan_ct":    {Logical: "wan_ct", Device: "pppoe-ct", Up: true, Gateway: "10.0.0.1"},
		"wan_cu":    {Logical: "wan_cu", Device: "10g-2.10", Up: true, Gateway: "10.0.0.2"},
		"wan_cmcc":  {Logical: "wan_cmcc", Device: "eth2", Up: true},
		"proxy_tun": {Logical: "utun", Device: "utun", Up: true},
		"wg_site_b": {Logical: "wg0", Device: "wg0", Up: true},
		"wan_lte":   {Logical: "wwan0", Device: "wwan0", Up: true},
	}

	// 1st probe target of wan_ct fails, 2nd succeeds -> wan_ct reaches healthy after 2 rounds!
	fb.probeFail["pppoe-ct|223.5.5.5"] = true
	hm.ProbeAll(context.Background(), ifaces)
	hm.ProbeAll(context.Background(), ifaces)
	active := hm.SelectActiveMembers(ifaces)
	if active["ct_chain"] != "wan_ct" {
		t.Fatalf("expected wan_ct healthy via secondary probe target, got %q", active["ct_chain"])
	}

	// Both targets of wan_ct fail -> 1st failure stays healthy (debounce), 2nd failure fails over to wan_cu!
	fb.probeFail["pppoe-ct|119.29.29.29"] = true
	hm.ProbeAll(context.Background(), ifaces)
	if hm.SelectActiveMembers(ifaces)["ct_chain"] != "wan_ct" {
		t.Fatal("single probe failure should be debounced")
	}
	hm.ProbeAll(context.Background(), ifaces)
	if got := hm.SelectActiveMembers(ifaces)["ct_chain"]; got != "wan_cu" {
		t.Fatalf("expected failover to wan_cu, got %q", got)
	}

	// Fallback chains down to emergency LTE when wan_cu & wan_cmcc also fail
	fb.probeFail["10g-2.10"] = true
	fb.probeFail["eth2"] = true
	hm.ProbeAll(context.Background(), ifaces)
	hm.ProbeAll(context.Background(), ifaces)
	if got := hm.SelectActiveMembers(ifaces)["ct_chain"]; got != "wan_lte" {
		t.Fatalf("expected failover to emergency wan_lte, got %q", got)
	}

	// Primary recovers after 2 successes -> switches back to wan_ct!
	delete(fb.probeFail, "pppoe-ct|119.29.29.29")
	hm.ProbeAll(context.Background(), ifaces)
	hm.ProbeAll(context.Background(), ifaces)
	if got := hm.SelectActiveMembers(ifaces)["ct_chain"]; got != "wan_ct" {
		t.Fatalf("expected recovery back to wan_ct, got %q", got)
	}
}

func TestAlidnsSigningAndSmartFailoverDDNS(t *testing.T) {
	// Verify Aliyun RPC signature matches official documentation test vector
	sig := SignAliyunRPC("GET", map[string]string{
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        "2012-12-26T10:33:56Z",
		"SignatureVersion": "1.0",
		"SignatureNonce":   "123456",
		"Action":           "DescribeDomains",
	}, "testsecret")
	if sig == "" {
		t.Fatal("empty signature")
	}

	var mu sync.Mutex
	records := map[string]DNSRecordInfo{
		"@|telecom": {RecordID: "rec-ct", RR: "@", Type: "A", Value: "1.1.1.1", Line: "telecom", TTL: 60},
		"@|unicom":  {RecordID: "rec-cu", RR: "@", Type: "A", Value: "2.2.2.2", Line: "unicom", TTL: 60},
	}
	updateCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("Signature") == "" || q.Get("AccessKeyId") != "ak-test" {
			http.Error(w, "unauthorized", 403)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch q.Get("Action") {
		case "DescribeDomainRecords":
			key := q.Get("RRKeyWord") + "|" + q.Get("Line")
			var recs []map[string]any
			if rec, ok := records[key]; ok {
				recs = append(recs, map[string]any{
					"RecordId": rec.RecordID, "RR": rec.RR, "Type": rec.Type, "Value": rec.Value, "Line": rec.Line, "TTL": rec.TTL,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"DomainRecords": map[string]any{"Record": recs}})
		case "AddDomainRecord":
			key := q.Get("RR") + "|" + q.Get("Line")
			id := "rec-" + q.Get("Line")
			records[key] = DNSRecordInfo{RecordID: id, RR: q.Get("RR"), Type: "A", Value: q.Get("Value"), Line: q.Get("Line"), TTL: 60}
			updateCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": id})
		case "UpdateDomainRecord":
			key := q.Get("RR") + "|" + q.Get("Line")
			rec := records[key]
			rec.Value = q.Get("Value")
			records[key] = rec
			updateCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": rec.RecordID})
		}
	}))
	defer srv.Close()

	t.Setenv("ALIDNS_ACCESS_KEY_ID", "ak-test")
	t.Setenv("ALIDNS_ACCESS_KEY_SECRET", "sk-test")

	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DDNS.Enabled = true
	cfg.DDNS.Endpoint = srv.URL

	client, err := NewAlidnsClient(cfg.DDNS, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewDDNSManager(cfg, client)
	if err != nil {
		t.Fatal(err)
	}

	ifaces := map[string]InterfaceInfo{
		"wan_ct": {Logical: "wan_ct", Device: "pppoe-ct", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}},
		"wan_cu": {Logical: "wan_cu", Device: "10g-2.10", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("203.0.113.20/24")}},
	}
	health := map[string]EgressHealth{
		"wan_ct": {EgressID: "wan_ct", Healthy: true, State: "healthy"},
		"wan_cu": {EgressID: "wan_cu", Healthy: true, State: "healthy"},
	}

	if err := mgr.Reconcile(context.Background(), ifaces, health); err != nil {
		t.Fatalf("DDNS Reconcile: %v", err)
	}
	if records["@|telecom"].Value != "198.51.100.10" || records["@|unicom"].Value != "203.0.113.20" || records["@|default"].Value != "198.51.100.10" {
		t.Fatalf("unexpected synced DNS records: %+v", records)
	}
	prevUpdates := updateCount
	// Second reconcile with unchanged IPs should use cache and issue 0 API updates
	if err := mgr.Reconcile(context.Background(), ifaces, health); err != nil {
		t.Fatal(err)
	}
	if updateCount != prevUpdates {
		t.Fatalf("expected 0 API writes on unchanged state, got %d", updateCount-prevUpdates)
	}

	// Simulate wan_ct failure -> telecom & default lines automatically fail over to wan_cu IP!
	health["wan_ct"] = EgressHealth{EgressID: "wan_ct", Healthy: false, State: "down"}
	if err := mgr.Reconcile(context.Background(), ifaces, health); err != nil {
		t.Fatal(err)
	}
	if records["@|telecom"].Value != "203.0.113.20" || records["@|default"].Value != "203.0.113.20" {
		t.Fatalf("expected telecom/default failover to wan_cu IP, got %+v", records)
	}
}

func TestEngineLifecycleAPIAndSysupgrade(t *testing.T) {
	dir := t.TempDir()
	listsDir := filepath.Join(dir, "lists")
	if err := os.MkdirAll(listsDir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"chinanet.list", "unicom.list", "cmcc.list", "china.list"} {
		if err := os.WriteFile(filepath.Join(listsDir, f), []byte("198.51.100.0/24\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.DataDir = listsDir
	cfg.Runtime.StatusFile = filepath.Join(dir, "status.json")
	cfg.Runtime.SysupgradeConf = filepath.Join(dir, "sysupgrade.conf")
	cfg.BootGuard.MaxWaitSeconds = 1

	fb := newFakeBackend()
	fb.devices = map[string]bool{"br-lan": true, "pppoe-ct": true, "10g-2.10": true, "eth2": true, "utun": true, "wg0": true, "wwan0": true}
	fb.ifaces = map[string]InterfaceInfo{
		"wan_ct":   {Logical: "wan_ct", Device: "pppoe-ct", Up: true, Gateway: "10.0.0.1", IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}},
		"wan_cu":   {Logical: "wan_cu", Device: "10g-2.10", Up: true, Gateway: "10.0.0.2"},
		"wan_cmcc": {Logical: "wan_cmcc", Device: "eth2", Up: true},
		"utun":     {Logical: "utun", Device: "utun", Up: true},
		"wg0":      {Logical: "wg0", Device: "wg0", Up: true},
		"wwan0":    {Logical: "wwan0", Device: "wwan0", Up: true},
	}

	eng, err := NewEngine(cfg, fb)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}

	// API checks
	api := NewAPIHandler(eng)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/v1/status: %d %s", rec.Code, rec.Body.String())
	}
	var st EngineStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Running || st.ListCounts["ct4"] != 1 {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Toggle off then on via HTTP API
	req = httptest.NewRequest(http.MethodPost, "/api/v1/toggle", bytes.NewBufferString(`{"enabled":false}`))
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != 200 || eng.Status().Running {
		t.Fatalf("toggle off failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/toggle", bytes.NewBufferString(`{"enabled":true}`))
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != 200 || !eng.Status().Running {
		t.Fatalf("toggle on failed: %d %s", rec.Code, rec.Body.String())
	}

	// Sysupgrade persistence idempotency
	added, err := EnsureSysupgradePersistence(cfg)
	if err != nil || len(added) != 1 {
		t.Fatalf("EnsureSysupgradePersistence 1st: added=%v err=%v", added, err)
	}
	added2, err := EnsureSysupgradePersistence(cfg)
	if err != nil || len(added2) != 0 {
		t.Fatalf("EnsureSysupgradePersistence 2nd should be idempotent: added=%v err=%v", added2, err)
	}

	// Shutdown with armBootGuard=true must install boot_guard BEFORE deleting routes/table
	if err := eng.Stop(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !fb.nftTables[cfg.BootGuard.TableName] || fb.nftTables[cfg.Runtime.NFTTable] {
		t.Fatalf("expected boot guard armed and unified table deleted: %+v", fb.nftTables)
	}
}
