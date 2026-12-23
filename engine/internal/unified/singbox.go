package unified

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CompileSingBoxConfig compiles all proxy_tproxy / airport_group egresses and resolved
// ProxyNodes (self-hosted Trojan/VLESS/SS + cheap airport subscription nodes) into a
// single sing-box 1.14 JSON configuration with explicit anti-loop routing_mark.
func CompileSingBoxConfig(cfg *Config, nodes []ProxyNode) ([]byte, error) {
	hasProxy := false
	for _, eg := range cfg.Egresses {
		if eg.Type == "proxy_tproxy" || eg.Type == "airport_group" {
			hasProxy = true
			break
		}
	}
	if !hasProxy {
		return nil, nil
	}

	routingMark := cfg.Runtime.SingBoxRoutingMark
	nodeByID := map[string]ProxyNode{}
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	outbounds := []map[string]any{
		{"type": "direct", "tag": "_sdwan_direct", "routing_mark": routingMark},
		{"type": "block", "tag": "block"},
	}
	addedOutbound := map[string]bool{"_sdwan_direct": true, "block": true}

	addNodeOutbound := func(n ProxyNode) (string, error) {
		if addedOutbound[n.ID] {
			return n.ID, nil
		}
		ob, err := buildSingBoxOutbound(n, routingMark)
		if err != nil {
			return "", err
		}
		outbounds = append(outbounds, ob)
		addedOutbound[n.ID] = true
		return n.ID, nil
	}

	inbounds := []map[string]any{}
	routeRules := []map[string]any{
		{"ip_version": 6, "action": "reject"},
	}

	for _, eg := range cfg.Egresses {
		if eg.Type != "proxy_tproxy" && eg.Type != "airport_group" {
			continue
		}
		var targetTag string
		switch eg.Type {
		case "proxy_tproxy":
			if eg.ProxyNode == "" {
				return nil, fmt.Errorf("egress %s (proxy_tproxy) requires proxy_node", eg.ID)
			}
			n, ok := nodeByID[eg.ProxyNode]
			if !ok {
				return nil, fmt.Errorf("egress %s references unknown proxy_node %q", eg.ID, eg.ProxyNode)
			}
			var err error
			targetTag, err = addNodeOutbound(n)
			if err != nil {
				return nil, err
			}
		case "airport_group":
			var memberTags []string
			for _, n := range nodes {
				if !nodeMatchesEgressFilter(n, eg) {
					continue
				}
				tag, err := addNodeOutbound(n)
				if err != nil {
					continue
				}
				memberTags = append(memberTags, tag)
			}
			if len(memberTags) == 0 {
				targetTag = "block"
			} else if len(memberTags) == 1 {
				targetTag = memberTags[0]
			} else {
				targetTag = "urltest_" + eg.ID
				outbounds = append(outbounds, map[string]any{
					"type":      "urltest",
					"tag":       targetTag,
					"outbounds": memberTags,
					"url":       "https://www.gstatic.com/generate_204",
					"interval":  "3m",
					"tolerance": 50,
				})
			}
		}

		tproxyTag := "tp_" + eg.ID
		probeTag := "probe_" + eg.ID
		inbounds = append(inbounds,
			map[string]any{
				"type":        "tproxy",
				"tag":         tproxyTag,
				"listen":      "127.0.0.1",
				"listen_port": eg.TProxyPort,
				"network":     "tcp",
			},
			map[string]any{
				"type":        "tproxy",
				"tag":         tproxyTag + "_udp",
				"listen":      "127.0.0.1",
				"listen_port": eg.TProxyPort,
				"network":     "udp",
			},
			map[string]any{
				"type":        "mixed",
				"tag":         probeTag,
				"listen":      "127.0.0.1",
				"listen_port": eg.ProbeSOCKSPort,
			},
		)
		if targetTag == "block" {
			routeRules = append(routeRules,
				map[string]any{"inbound": []string{tproxyTag, tproxyTag + "_udp", probeTag}, "action": "reject"},
			)
		} else {
			routeRules = append(routeRules,
				map[string]any{"inbound": []string{tproxyTag, tproxyTag + "_udp", probeTag}, "action": "route", "outbound": targetTag},
			)
		}
	}

	bootstrapDNS := "223.5.5.5"
	if len(cfg.DNSRouter.DomesticUpstreams) > 0 {
		host, _, _ := strings.Cut(cfg.DNSRouter.DomesticUpstreams[0], ":")
		if host != "" {
			bootstrapDNS = host
		}
	}

	doc := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "udp", "tag": "bootstrap", "server": bootstrapDNS, "server_port": 53, "detour": "_sdwan_direct"},
			},
			"final":    "bootstrap",
			"strategy": "ipv4_only",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"rules":                   routeRules,
			"final":                   "_sdwan_direct",
			"auto_detect_interface":   false,
			"default_domain_resolver": map[string]any{"server": "bootstrap", "strategy": "ipv4_only"},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func nodeMatchesEgressFilter(n ProxyNode, eg Egress) bool {
	if len(eg.SubscriptionIDs) > 0 {
		matchedSub := false
		for _, sid := range eg.SubscriptionIDs {
			if strings.HasPrefix(n.ID, sanitizeID("sub_"+sid+"_")) {
				matchedSub = true
				break
			}
		}
		if !matchedSub {
			return false
		}
	}
	if eg.Country != "" && !strings.EqualFold(n.Country, eg.Country) {
		return false
	}
	if eg.Region != "" && !strings.EqualFold(n.Region, eg.Region) {
		return false
	}
	return true
}

func buildSingBoxOutbound(n ProxyNode, routingMark uint32) (map[string]any, error) {
	sec := func(key string) string {
		if ref := n.SecretRefs[key]; ref != "" {
			if v, err := resolveSecretRef(ref); err == nil {
				return v
			}
		}
		return n.RawSecrets[key]
	}

	ob := map[string]any{
		"type":         n.Protocol,
		"tag":          n.ID,
		"routing_mark": routingMark,
	}
	if n.Protocol == "direct" {
		return ob, nil
	}
	ob["server"] = n.Server
	ob["server_port"] = n.Port

	switch n.Protocol {
	case "socks":
		ob["version"] = "5"
		if u := sec("username"); u != "" {
			ob["username"] = u
			ob["password"] = sec("password")
		}
	case "http":
		if u := sec("username"); u != "" {
			ob["username"] = u
			ob["password"] = sec("password")
		}
	case "shadowsocks":
		ob["method"] = n.Method
		ob["password"] = sec("password")
	case "trojan":
		ob["password"] = sec("password")
		tls := map[string]any{"enabled": true}
		if n.SNI != "" {
			tls["server_name"] = n.SNI
		}
		if n.SkipVerify {
			tls["insecure"] = true
		}
		ob["tls"] = tls
	case "vless":
		ob["uuid"] = sec("uuid")
		if n.Flow != "" {
			ob["flow"] = n.Flow
		}
		if n.SNI != "" || sec("reality_public_key") != "" {
			tls := map[string]any{"enabled": true}
			if n.SNI != "" {
				tls["server_name"] = n.SNI
			}
			if n.SkipVerify {
				tls["insecure"] = true
			}
			if pbk := sec("reality_public_key"); pbk != "" {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
				tls["reality"] = map[string]any{"enabled": true, "public_key": pbk, "short_id": sec("reality_short_id")}
			}
			ob["tls"] = tls
		}
	case "vmess":
		ob["uuid"] = sec("uuid")
		ob["security"] = "auto"
		if n.SNI != "" {
			tls := map[string]any{"enabled": true, "server_name": n.SNI}
			if n.SkipVerify {
				tls["insecure"] = true
			}
			ob["tls"] = tls
		}
	default:
		return nil, fmt.Errorf("unsupported sing-box proxy protocol %q", n.Protocol)
	}
	return ob, nil
}

// SingBoxManager manages the lifecycle of the single supervised sing-box child process
// when proxy_tproxy or airport_group egresses are configured.
type SingBoxManager struct {
	mu         sync.Mutex
	cfg        *Config
	lastDigest string
	cmd        *exec.Cmd
	cancel     context.CancelFunc
	running    bool
	nodeCount  int
	lastErr    string
}

func NewSingBoxManager(cfg *Config) *SingBoxManager {
	return &SingBoxManager{cfg: cfg}
}

// Sync compiles sing-box config from cfg + nodes and starts or reloads the process if needed.
func (s *SingBoxManager) Sync(ctx context.Context, nodes []ProxyNode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := CompileSingBoxConfig(s.cfg, nodes)
	if err != nil {
		s.lastErr = err.Error()
		return err
	}
	if len(raw) == 0 {
		s.stopLocked()
		s.nodeCount = 0
		s.lastErr = ""
		return nil
	}
	s.nodeCount = len(nodes)

	cfgPath := s.cfg.Runtime.SingBoxConfigPath
	if cfgPath == "" {
		cfgPath = filepath.Join(s.cfg.Runtime.StateDir, "sing-box.json")
	}
	if err := atomicWriteFile(cfgPath, raw, 0600); err != nil {
		s.lastErr = err.Error()
		return err
	}

	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	bin := s.resolveBinary()
	if bin == "" {
		// Config compiled & written cleanly; record warning if sing-box binary is absent in test/offline hosts.
		s.lastErr = "sing-box binary not found in PATH"
		return nil
	}
	if s.running && s.lastDigest == digest {
		return nil
	}
	s.stopLocked()
	procCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, bin, "run", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		cancel()
		s.lastErr = err.Error()
		return err
	}
	s.cmd = cmd
	s.cancel = cancel
	s.running = true
	s.lastDigest = digest
	s.lastErr = ""
	go func(c *exec.Cmd) {
		_ = c.Wait()
		s.mu.Lock()
		if s.cmd == c {
			s.running = false
		}
		s.mu.Unlock()
	}(cmd)
	return nil
}

func (s *SingBoxManager) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *SingBoxManager) stopLocked() {
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		time.Sleep(20 * time.Millisecond)
	}
	s.cmd = nil
	s.running = false
	s.lastDigest = ""
}

func (s *SingBoxManager) resolveBinary() string {
	if s.cfg.Runtime.SingBoxBinary != "" {
		if _, err := os.Stat(s.cfg.Runtime.SingBoxBinary); err == nil {
			return s.cfg.Runtime.SingBoxBinary
		}
		return ""
	}
	for _, cand := range []string{"/usr/bin/sing-box", "/usr/libexec/sdwan-gateway/sing-box", "sing-box"} {
		if p, err := exec.LookPath(cand); err == nil {
			return p
		}
	}
	return ""
}

func (s *SingBoxManager) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"running":    s.running,
		"node_count": s.nodeCount,
		"last_error": s.lastErr,
	}
}
