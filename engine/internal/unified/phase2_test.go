package unified

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func boolPtr(v bool) *bool { return &v }

func buildTestMultiDimConfig(t *testing.T) *Config {
	t.Helper()
	dir := t.TempDir()
	listsDir := filepath.Join(dir, "lists")
	if err := os.MkdirAll(listsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(listsDir, "china.list"), []byte("223.5.5.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   Metadata{Name: "phase2-test", Version: "2.0.0"},
		Runtime: func() RuntimeConfig {
			r := DefaultRuntime()
			r.DataDir = listsDir
			r.StateDir = filepath.Join(dir, "state")
			r.StatusFile = filepath.Join(dir, "status.json")
			r.SysupgradeConf = filepath.Join(dir, "sysupgrade.conf")
			r.SingBoxConfigPath = filepath.Join(dir, "sing-box.json")
			r.OffloadFlowtable.Enabled = true
			r.OffloadFlowtable.Devices = []string{"br-lan"}
			return r
		}(),
		CarrierLists: CarrierLists{
			Sources: map[string]CarrierSource{
				"cn4": {File: "china.list", Required: true},
			},
		},
		Geo: GeoConfig{
			DataDir: listsDir,
			CustomEntries: []GeoEntry{
				{CIDR: "104.16.0.0/16", Country: "US", Region: "AMERICAS", ASN: 13335},
				{CIDR: "45.32.0.0/16", Country: "JP", Region: "ASIA", ASN: 20473},
				{CIDR: "195.154.0.0/16", Country: "FR", Region: "EUROPE", ASN: 12876},
				{CIDR: "223.5.5.0/24", Country: "CN", Region: "ASIA", ASN: 37963},
			},
		},
		SourceScopes: []SourceScope{
			{ID: "lan_core", IIFNames: []string{"br-lan"}, SourceCIDRs: []string{"192.168.10.0/24"}},
			{ID: "apple_tv", Includes: []string{"lan_core"}, SourceMACs: []string{"aa:bb:cc:11:22:33"}},
		},
		Applications: []Application{
			{
				ID:        "openai",
				Category:  "ai",
				Domains:   DomainMatch{Suffix: []string{"openai.com", "chatgpt.com"}, Exclude: []string{"status.openai.com"}},
				Protocols: []string{"tcp"},
				DestPorts: []string{"443"},
			},
		},
		DNSRouter: DNSRouterConfig{
			Enabled:           true,
			Listen:            "127.0.0.1:0",
			DomesticUpstreams: []string{"223.5.5.5"},
			RemoteUpstreams:   []string{"1.1.1.1"},
			MinTTLSeconds:     30,
			MaxTTLSeconds:     600,
			PerSourceBinding:  true,
		},
		ProxyNodes: []ProxyNode{
			{
				ID:         "self_us",
				Name:       "Self US VLESS",
				Protocol:   "vless",
				Server:     "198.51.100.10",
				Port:       443,
				Flow:       "xtls-rprx-vision",
				SNI:        "us.example.com",
				Country:    "US",
				Region:     "AMERICAS",
				Tier:       "primary",
				RawSecrets: map[string]string{"uuid": "11111111-1111-1111-1111-111111111111"},
			},
			{
				ID:         "cheap_jp",
				Name:       "JP 廉价备用 01",
				Protocol:   "trojan",
				Server:     "203.0.113.21",
				Port:       443,
				Country:    "JP",
				Region:     "ASIA",
				Tier:       "airport_fallback",
				RawSecrets: map[string]string{"password": "pw-jp"},
			},
			{
				ID:         "cheap_eu",
				Name:       "DE 法兰克福 02",
				Protocol:   "shadowsocks",
				Server:     "203.0.113.22",
				Port:       8388,
				Method:     "aes-128-gcm",
				Country:    "DE",
				Region:     "EUROPE",
				Tier:       "airport_fallback",
				RawSecrets: map[string]string{"password": "pw-eu"},
			},
		},
		Egresses: []Egress{
			{
				ID: "wan_ct", Type: "physical_wan", Tier: "primary", Interface: "wan_ct", Device: "pppoe-ct",
				Mark: 101, Table: 101, RulePriority: 101, Offload: true,
				Probe: ProbeConfig{Method: "icmp", Targets: []string{"223.5.5.5"}, IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 2, SuccessesToUp: 1},
			},
			{
				ID: "sb_self_us", Type: "proxy_tproxy", Tier: "primary", ProxyNode: "self_us", TProxyPort: 7893, ProbeSOCKSPort: 17893,
				Country: "US", Region: "AMERICAS", Mark: 102, Table: 102, RulePriority: 102,
				Probe: ProbeConfig{Method: "tcp", Targets: []string{"127.0.0.1"}, Port: 17893, IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 1, SuccessesToUp: 1},
			},
			{
				ID: "sb_airport_asia", Type: "airport_group", Tier: "airport_fallback", Region: "ASIA", TProxyPort: 7894, ProbeSOCKSPort: 17894,
				Mark: 103, Table: 103, RulePriority: 103,
				Probe: ProbeConfig{Method: "tcp", Targets: []string{"127.0.0.1"}, Port: 17894, IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 1, SuccessesToUp: 1},
			},
			{
				ID: "sb_airport_eu", Type: "airport_group", Tier: "airport_fallback", Region: "EUROPE", TProxyPort: 7895, ProbeSOCKSPort: 17895,
				Mark: 104, Table: 104, RulePriority: 104,
				Probe: ProbeConfig{Method: "tcp", Targets: []string{"127.0.0.1"}, Port: 17895, IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 1, SuccessesToUp: 1},
			},
		},
		EgressGroups: []EgressGroup{
			{ID: "direct_cn", Members: []string{"wan_ct"}, AllowAirportFallback: boolPtr(false), FailAction: "unreachable", Mark: 120, Table: 120, RulePriority: 120},
			{ID: "ai_strict", Members: []string{"sb_self_us", "sb_airport_asia"}, AllowAirportFallback: boolPtr(false), FailAction: "blackhole", Mark: 121, Table: 121, RulePriority: 121},
			{ID: "asia_relaxed", Members: []string{"sb_self_us", "sb_airport_asia"}, AllowAirportFallback: boolPtr(true), FailAction: "unreachable", Mark: 122, Table: 122, RulePriority: 122},
			{ID: "eu_relaxed", Members: []string{"sb_airport_eu"}, AllowAirportFallback: boolPtr(true), FailAction: "unreachable", Mark: 123, Table: 123, RulePriority: 123},
		},
		Policies: []Policy{
			{
				ID: "ai_strict_rule", Enabled: true, Priority: 10,
				Match:  PolicyMatch{SourceScopes: []string{"apple_tv"}, Applications: []string{"openai"}},
				Action: PolicyAction{EgressGroup: "ai_strict"},
			},
			{
				ID: "cn_direct", Enabled: true, Priority: 20,
				Match:  PolicyMatch{CarrierSets: []string{"cn4"}},
				Action: PolicyAction{EgressGroup: "direct_cn"},
			},
			{
				ID: "eu_by_region", Enabled: true, Priority: 30,
				Match:  PolicyMatch{SourceScopes: []string{"lan_core"}, Protocols: []string{"tcp", "udp"}, DestPorts: []string{"80", "443"}, Regions: []string{"EUROPE"}, Exclude: PolicyExclude{DestPorts: []string{"22"}}},
				Action: PolicyAction{EgressGroup: "eu_relaxed"},
			},
			{
				ID: "asia_by_region_exc_cn", Enabled: true, Priority: 40,
				Match:  PolicyMatch{SourceScopes: []string{"lan_core"}, Regions: []string{"ASIA"}, Exclude: PolicyExclude{Countries: []string{"CN"}}},
				Action: PolicyAction{EgressGroup: "asia_relaxed"},
			},
		},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
}

func TestPhase2MultiDimValidationAndScopeInheritance(t *testing.T) {
	cfg := buildTestMultiDimConfig(t)
	scopes := map[string]SourceScope{}
	for _, s := range cfg.SourceScopes {
		scopes[s.ID] = s
	}
	exp, err := ExpandSourceScope(scopes, "apple_tv", map[string]bool{})
	if err != nil {
		t.Fatalf("ExpandSourceScope: %v", err)
	}
	if len(exp.IIFNames) != 1 || exp.IIFNames[0] != "br-lan" || len(exp.SourceCIDRs) != 1 || len(exp.SourceMACs) != 1 {
		t.Fatalf("unexpected expanded scope: %+v", exp)
	}

	// Detect cycle in includes.
	bad := *cfg
	bad.SourceScopes = []SourceScope{
		{ID: "a", Includes: []string{"b"}},
		{ID: "b", Includes: []string{"a"}},
	}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected includes cycle error, got %v", err)
	}

	// Reject ICMP + port combination.
	badPort := *cfg
	badPort.Policies = []Policy{{
		ID: "bad_icmp", Enabled: true, Priority: 1,
		Match:  PolicyMatch{Protocols: []string{"icmp"}, DestPorts: []string{"443"}, AnyDestination: true},
		Action: PolicyAction{Block: true},
	}}
	if err := badPort.Validate(); err == nil {
		t.Fatal("expected error when icmp combines with dest_ports")
	}
}

func TestPhase2GeoIndexRegionsCountriesASNs(t *testing.T) {
	if NormalizeCountryCode("uk") != "GB" {
		t.Fatalf("expected uk -> GB")
	}
	if NormalizeRegionCode("亚洲") != RegionAsia || NormalizeRegionCode("欧洲") != RegionEurope || NormalizeRegionCode("美洲") != RegionAmericas {
		t.Fatalf("unexpected Chinese region alias normalization")
	}

	cfg := buildTestMultiDimConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "jp"):
			_, _ = w.Write([]byte("13.112.0.0/16\n45.32.0.0/16\n"))
		default:
			_, _ = w.Write([]byte("195.154.0.0/16\n"))
		}
	}))
	defer srv.Close()
	cfg.Geo.CountryURLTempl = srv.URL + "/{cc}-aggregated.zone"

	counts, err := UpdateCountryLists(context.Background(), cfg, srv.Client())
	if err != nil {
		t.Fatalf("UpdateCountryLists: %v", err)
	}
	if counts["JP"] < 2 {
		t.Fatalf("expected JP cidrs downloaded, got %+v", counts)
	}

	idx, err := BuildGeoIndex(cfg)
	if err != nil {
		t.Fatalf("BuildGeoIndex: %v", err)
	}
	cc, reg, asn := idx.Lookup(netip.MustParseAddr("13.112.1.5"))
	if cc != "JP" || reg != RegionAsia {
		t.Fatalf("expected JP/ASIA lookup, got cc=%s reg=%s asn=%d", cc, reg, asn)
	}
	cc, reg, asn = idx.Lookup(netip.MustParseAddr("104.16.123.96"))
	if cc != "US" || reg != RegionAmericas || asn != 13335 {
		t.Fatalf("expected US/AMERICAS/13335, got cc=%s reg=%s asn=%d", cc, reg, asn)
	}
	reqSets := idx.RequiredSets(cfg)
	if len(reqSets["geo_reg_asia"]) == 0 || len(reqSets["geo_reg_europe"]) == 0 || len(reqSets["geo_cc_cn"]) == 0 {
		t.Fatalf("expected populated geo sets, got keys=%v", sortedKeys(reqSets))
	}
}

func TestPhase2AirportSubscriptionsAndSingBoxCompile(t *testing.T) {
	clashYAML := `
proxies:
  - name: "剩余流量: 99GB"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: pass
  - name: "香港 IPLC 01"
    type: trojan
    server: 203.0.113.10
    port: 443
    password: hk-pw
    sni: hk.example.com
  - name: "US-Seattle VLESS"
    type: vless
    server: 198.51.100.20
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    flow: xtls-rprx-vision
    servername: seattle.example.com
    reality-opts:
      public-key: pubkey123
      short-id: abcd
`
	uriLines := strings.Join([]string{
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:de-pass")) + "@203.0.113.30:8388#法兰克福%20DE%2001",
		"trojan://jp-pw@203.0.113.40:443?sni=jp.example.com#Tokyo%20JP%2002",
	}, "\n")
	encodedURIs := base64.StdEncoding.EncodeToString([]byte(uriLines))

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/clash" {
			_, _ = w.Write([]byte(clashYAML))
			return
		}
		_, _ = w.Write([]byte(encodedURIs))
	}))
	defer subSrv.Close()

	cfg := buildTestMultiDimConfig(t)
	cfg.ProxySubscriptions = []ProxySubscription{
		{ID: "air_clash", URL: subSrv.URL + "/clash", Tier: "airport_fallback"},
		{ID: "air_uris", URL: subSrv.URL + "/uris", Tier: "airport_fallback"},
	}

	nodes, err := LoadAllProxyNodes(context.Background(), cfg, subSrv.Client())
	if err != nil {
		t.Fatalf("LoadAllProxyNodes: %v", err)
	}
	// Expect 3 static nodes + 2 clash nodes (1 banner filtered) + 2 URI nodes = 7 nodes.
	if len(nodes) != 7 {
		t.Fatalf("expected 7 nodes after banner filtering, got %d: %+v", len(nodes), nodes)
	}
	foundHK, foundDE := false, false
	for _, n := range nodes {
		if n.Country == "HK" && n.Region == RegionAsia {
			foundHK = true
		}
		if n.Country == "DE" && n.Region == RegionEurope {
			foundDE = true
		}
		if strings.Contains(n.Name, "剩余流量") {
			t.Fatalf("banner node should have been filtered out: %+v", n)
		}
	}
	if !foundHK || !foundDE {
		t.Fatalf("expected auto-tagged HK/ASIA and DE/EUROPE nodes, got %+v", nodes)
	}

	sbRaw, err := CompileSingBoxConfig(cfg, nodes)
	if err != nil {
		t.Fatalf("CompileSingBoxConfig: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal(sbRaw, &sbDoc); err != nil {
		t.Fatalf("invalid sing-box json: %v", err)
	}
	sbStr := string(sbRaw)
	if !strings.Contains(sbStr, `"urltest_sb_airport_asia"`) ||
		!strings.Contains(sbStr, `"urltest_sb_airport_eu"`) ||
		!strings.Contains(sbStr, `"routing_mark":255`) && !strings.Contains(sbStr, `"routing_mark": 255`) {
		t.Fatalf("missing urltest or routing_mark in sing-box config:\n%s", sbStr)
	}

	// Verify SingBoxManager subprocess supervision with a harmless sleep script stub.
	binPath := filepath.Join(t.TempDir(), "fake-sing-box")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nsleep 30\n"), 0755); err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.SingBoxBinary = binPath
	mgr := NewSingBoxManager(cfg)
	if err := mgr.Sync(context.Background(), nodes); err != nil {
		t.Fatalf("SingBoxManager.Sync: %v", err)
	}
	defer mgr.Stop()
	st := mgr.Status()
	if running, _ := st["running"].(bool); !running {
		t.Fatalf("expected fake sing-box process running, status=%+v", st)
	}
	mgr.Stop()
	st = mgr.Status()
	if running, _ := st["running"].(bool); running {
		t.Fatalf("expected fake sing-box stopped, status=%+v", st)
	}
}

func TestPhase2AllowAirportFallbackGuardAndTProxyRouting(t *testing.T) {
	cfg := buildTestMultiDimConfig(t)
	fb := newFakeBackend()
	fb.devices = map[string]bool{"br-lan": true, "pppoe-ct": true}
	fb.ifaces["wan_ct"] = InterfaceInfo{Logical: "wan_ct", Device: "pppoe-ct", Up: true, Gateway: "10.0.0.1"}

	// Make sb_self_us FAIL health check, while sb_airport_asia and sb_airport_eu are HEALTHY.
	fb.probeFail["lo|127.0.0.1"] = false
	hm := NewHealthMonitor(cfg, fb)
	for _, eg := range cfg.Egresses {
		info := fb.ifaces[eg.ID]
		if eg.ID == "sb_self_us" {
			hm.recordSample(eg, InterfaceInfo{Logical: "lo", Device: "lo", Up: true}, false, "127.0.0.1", os.ErrDeadlineExceeded, time.Now())
			continue
		}
		if eg.Type == "airport_group" {
			hm.ProbeOne(context.Background(), eg, info)
			continue
		}
		hm.ProbeOne(context.Background(), eg, info)
	}

	active := hm.SelectActiveMembers(fb.ifaces)
	if active["ai_strict"] != "" {
		t.Fatalf("ai_strict MUST NOT fall back to cheap airport, got %q", active["ai_strict"])
	}
	if active["asia_relaxed"] != "sb_airport_asia" {
		t.Fatalf("asia_relaxed SHOULD fall back to sb_airport_asia, got %q", active["asia_relaxed"])
	}

	snap := RuntimeSnapshot{
		Interfaces:   fb.ifaces,
		ActiveMember: active,
		ExistDevices: fb.devices,
	}
	nftScript := RenderTableInit(cfg, snap)
	if !strings.Contains(nftScript, `counter drop comment "p:ai_strict_rule:down"`) {
		t.Fatalf("expected ai_strict_rule to drop fail-closed when self_us down & allow_airport_fallback=false:\n%s", nftScript)
	}
	if !strings.Contains(nftScript, `tproxy ip to 127.0.0.1:7894 meta mark set`) {
		t.Fatalf("expected asia_relaxed fallback tproxy port 7894:\n%s", nftScript)
	}

	// PolicyRouter must create fwmark 0x20000/0x20000 lookup local rule for TProxy.
	pr := NewPolicyRouter(cfg, fb)
	if err := pr.Reconcile(context.Background(), snap); err != nil {
		t.Fatalf("PolicyRouter.Reconcile: %v", err)
	}
	foundLocalTProxyRule := false
	for _, call := range fb.ipCalls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "rule add pref 96 fwmark 0x20000/0x20000 lookup local") {
			foundLocalTProxyRule = true
		}
	}
	if !foundLocalTProxyRule {
		t.Fatalf("expected TProxy lookup local ip rule, got calls=%v", fb.ipCalls)
	}
}

func startFakeDNSServer(t *testing.T, cname, answerIP string, ttl uint32, counter *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if counter != nil {
				counter.Add(1)
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID: hdr.ID, Response: true, OpCode: hdr.OpCode, RecursionDesired: hdr.RecursionDesired, RecursionAvailable: true,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			ip4 := netip.MustParseAddr(answerIP).As4()
			if cname != "" {
				cnameName := dnsmessage.MustNewName(cname + ".")
				_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.CNAMEResource{CNAME: cnameName})
				_ = b.AResource(dnsmessage.ResourceHeader{Name: cnameName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: ip4})
			} else {
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: ip4})
			}
			resp, _ := b.Finish()
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func makeDNSQueryWire(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestPhase2DNSRouterPreAckSetInstallAndConflictSafety(t *testing.T) {
	var domHits, remHits atomic.Int64
	domAddr := startFakeDNSServer(t, "", "203.0.113.99", 1200, &domHits)
	remAddr := startFakeDNSServer(t, "edge.chatgpt.com", "198.51.100.50", 1800, &remHits)

	cfg := buildTestMultiDimConfig(t)
	cfg.DNSRouter.DomesticUpstreams = []string{domAddr}
	cfg.DNSRouter.RemoteUpstreams = []string{remAddr}
	cfg.DNSRouter.MaxTTLSeconds = 600
	cfg.DNSRouter.PerSourceBinding = true

	fb := newFakeBackend()
	fb.nftTables[cfg.Runtime.NFTTable] = true
	dr := NewDNSRouter(cfg, fb)

	// Query matching openai policy from LAN client 192.168.10.50 -> must use remote upstream,
	// install `192.168.10.50 . 198.51.100.50 timeout 600s` BEFORE HandleWire returns, and clamp TTL.
	respWire, err := dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryWire(t, "api.openai.com"))
	if err != nil {
		t.Fatalf("HandleWire: %v", err)
	}
	if remHits.Load() != 1 || domHits.Load() != 0 {
		t.Fatalf("expected query routed to remote DNS, rem=%d dom=%d", remHits.Load(), domHits.Load())
	}
	if len(fb.nftScripts) == 0 || !strings.Contains(fb.nftScripts[0], "add element inet sdwan_unified "+DynamicSetName("ai_strict_rule")+" { 192.168.10.50 . 198.51.100.50 timeout 600s }") {
		t.Fatalf("expected pre-ACK per-source element install, got scripts=%v", fb.nftScripts)
	}
	_, ipv4s, minTTL, err := parseDNSAnswers(respWire)
	if err != nil || len(ipv4s) != 1 || minTTL != 600 {
		t.Fatalf("expected clamped TTL 600s and IPv4 answer, got ipv4s=%v ttl=%d err=%v", ipv4s, minTTL, err)
	}

	// Shared-IP policy conflict isolation test (global mode).
	cfg2 := buildTestMultiDimConfig(t)
	sharedAddr := startFakeDNSServer(t, "", "203.0.113.99", 300, nil)
	cfg2.DNSRouter.DomesticUpstreams = []string{sharedAddr}
	cfg2.DNSRouter.RemoteUpstreams = []string{sharedAddr}
	cfg2.DNSRouter.PerSourceBinding = false
	cfg2.Policies = []Policy{
		{ID: "high_dom", Enabled: true, Priority: 10, Match: PolicyMatch{Domains: DomainMatch{Exact: []string{"dom.example"}}}, Action: PolicyAction{EgressGroup: "direct_cn"}},
		{ID: "low_proxy", Enabled: true, Priority: 50, Match: PolicyMatch{Domains: DomainMatch{Exact: []string{"other.example"}}}, Action: PolicyAction{EgressGroup: "eu_relaxed"}},
	}
	fb2 := newFakeBackend()
	fb2.nftTables[cfg2.Runtime.NFTTable] = true
	dr2 := NewDNSRouter(cfg2, fb2)

	if _, err := dr2.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.5"), makeDNSQueryWire(t, "dom.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := dr2.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.5"), makeDNSQueryWire(t, "other.example")); err != nil {
		t.Fatal(err)
	}
	if dr2.Status().ConflictsAvoided != 1 {
		t.Fatalf("expected ConflictsAvoided == 1, got %+v", dr2.Status())
	}

	// Start real UDP socket listener and resolve over UDP.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := dr.Start(ctx); err != nil {
		t.Fatalf("DNSRouter.Start: %v", err)
	}
	defer dr.Stop()
	conn, err := net.DialTimeout("udp", dr.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write(makeDNSQueryWire(t, "baidu.com"))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 || domHits.Load() == 0 {
		t.Fatalf("live UDP DNS query failed: n=%d domHits=%d err=%v", n, domHits.Load(), err)
	}
	_ = binary.BigEndian.Uint16(buf[:2])
}

func TestPhase2MultiDimNFTRenderingExplainAndCounters(t *testing.T) {
	cfg := buildTestMultiDimConfig(t)
	fb := newFakeBackend()
	fb.devices = map[string]bool{"br-lan": true, "pppoe-ct": true}
	fb.ifaces["wan_ct"] = InterfaceInfo{Logical: "wan_ct", Device: "pppoe-ct", Up: true, Gateway: "10.0.0.1"}

	eng, err := NewEngine(cfg, fb)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background(), false) }()

	// Verify rendered multi-dim nft features.
	joinedNFT := strings.Join(fb.nftScripts, "\n")
	for _, needle := range []string{
		`ether saddr aa:bb:cc:11:22:33`,
		`meta l4proto tcp tcp dport 443 ip saddr . ip daddr @dyn_p_ai_strict_rule`,
		`ip daddr != @geo_cc_cn`,
		`meta l4proto tcp tcp dport { 443, 80 } tcp dport != 22 ip daddr @geo_reg_europe`,
		`meta mark == 0xff accept`,
	} {
		if !strings.Contains(joinedNFT, needle) {
			t.Fatalf("missing expected multi-dim nft expression %q in:\n%s", needle, joinedNFT)
		}
	}

	// Explain checks across dimensions + HTTP API endpoints.
	api := NewAPIHandler(eng)

	// 1. Europe geo + L4 port query
	reqBody := `{"iifname":"br-lan","source_ip":"192.168.10.20","protocol":"tcp","dest_port":443,"dest_ip":"195.154.10.10"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/explain", strings.NewReader(reqBody))
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("/api/v1/explain failed: %d %s", rec.Code, rec.Body.String())
	}
	var expEU ExplainResult
	if err := json.Unmarshal(rec.Body.Bytes(), &expEU); err != nil {
		t.Fatal(err)
	}
	if !expEU.Matched || expEU.MatchedPolicyID != "eu_by_region" || expEU.SelectedEgress != "sb_airport_eu" {
		t.Fatalf("unexpected EU explain verdict: %+v", expEU)
	}

	// 2. CN excluded from asia_by_region_exc_cn -> matches cn_direct via geo/carrier set
	expCN := eng.ExplainFlow(ExplainQuery{
		IIFName: "br-lan", SourceIP: "192.168.10.20", Protocol: "tcp", DestPort: 443, DestIP: "223.5.5.5",
	})
	if !expCN.Matched || expCN.MatchedPolicyID != "cn_direct" || expCN.SelectedEgress != "wan_ct" || !expCN.Offload {
		t.Fatalf("unexpected CN explain verdict: %+v", expCN)
	}

	// 3. Rule counters aggregation JSON parser
	nftCounterJSON := []byte(`{"nftables":[
		{"rule":{"chain":"prerouting","comment":"p:eu_by_region","expr":[{"counter":{"packets":10,"bytes":1500}}]}},
		{"rule":{"chain":"prerouting","comment":"p:eu_by_region","expr":[{"counter":{"packets":5,"bytes":700}}]}},
		{"rule":{"chain":"prerouting","comment":"p:cn_direct","expr":[{"counter":{"packets":99,"bytes":99000}}]}}
	]}`)
	parsed := ParseRuleCounters(nftCounterJSON)
	if parsed["eu_by_region"].Packets != 15 || parsed["eu_by_region"].Bytes != 2200 || parsed["cn_direct"].Packets != 99 {
		t.Fatalf("unexpected aggregated counters: %+v", parsed)
	}

	// 4. Verify new API read endpoints
	for _, ep := range []string{"/api/v1/counters", "/api/v1/singbox", "/api/v1/dns"} {
		r := httptest.NewRequest(http.MethodGet, ep, nil)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("GET %s failed: %d %s", ep, w.Code, w.Body.String())
		}
	}
}

func makeDNSQueryTypeWire(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2345, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	})
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func startMappedFakeDNSServer(t *testing.T, answers map[string]string, counter *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if counter != nil {
				counter.Add(1)
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			qname := normalizeDomainName(q.Name.String())
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID: hdr.ID, Response: true, OpCode: hdr.OpCode, RecursionDesired: hdr.RecursionDesired, RecursionAvailable: true,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			switch q.Type {
			case dnsmessage.TypeA:
				if ipStr, ok := answers[qname]; ok {
					ip4 := netip.MustParseAddr(ipStr).As4()
					_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300}, dnsmessage.AResource{A: ip4})
				}
			case dnsmessage.TypeTXT:
				_ = b.TXTResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 300}, dnsmessage.TXTResource{TXT: []string{"ok"}})
			}
			resp, _ := b.Finish()
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSRouterCNIPSplit(t *testing.T) {
	var domHits, remHits atomic.Int64
	domAddr := startMappedFakeDNSServer(t, map[string]string{
		"baidu.com":      "223.5.5.5",
		"google.com":     "80.87.199.46",
		"api.openai.com": "31.13.83.2",
		"portal.gov.cn":  "223.5.5.8",
	}, &domHits)
	remAddr := startMappedFakeDNSServer(t, map[string]string{
		"baidu.com":      "198.51.100.1",
		"google.com":     "142.250.190.46",
		"api.openai.com": "104.18.41.241",
	}, &remHits)

	cfg := buildTestMultiDimConfig(t)
	cfg.CarrierLists.Sources["cn4"] = CarrierSource{File: "china.list", Required: true}
	if err := os.WriteFile(filepath.Join(cfg.Runtime.DataDir, "china.list"), []byte("223.5.5.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg.DNSRouter.DomesticUpstreams = []string{domAddr}
	cfg.DNSRouter.RemoteUpstreams = []string{remAddr}
	cfg.DNSRouter.CNIPSplit = true
	cfg.DNSRouter.CNIPSet = "cn4"

	fb := newFakeBackend()
	fb.nftTables[cfg.Runtime.NFTTable] = true
	dr := NewDNSRouter(cfg, fb)

	st := dr.Status()
	if !st.CNIPSplit || st.CNPrefixes != 1 {
		t.Fatalf("expected CNIPSplit=true and CNPrefixes=1, got %+v", st)
	}

	// 1. Domestic domain returning CN IP -> served from domestic without hitting remote.
	resp, err := dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryWire(t, "baidu.com"))
	if err != nil {
		t.Fatal(err)
	}
	_, ips, _, err := parseDNSAnswers(resp)
	if err != nil || len(ips) != 1 || ips[0].String() != "223.5.5.5" {
		t.Fatalf("expected domestic CN IP 223.5.5.5, got ips=%v err=%v", ips, err)
	}
	if domHits.Load() != 1 || remHits.Load() != 0 || dr.Status().DomesticQueries != 1 {
		t.Fatalf("expected domestic=1 remote=0, got dom=%d rem=%d status=%+v", domHits.Load(), remHits.Load(), dr.Status())
	}

	// 2. Poisoned/foreign domain -> domestic returns non-CN IP (80.87.199.46), discarded for remote (142.250.190.46).
	resp, err = dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryWire(t, "google.com"))
	if err != nil {
		t.Fatal(err)
	}
	_, ips, _, err = parseDNSAnswers(resp)
	if err != nil || len(ips) != 1 || ips[0].String() != "142.250.190.46" {
		t.Fatalf("expected clean remote IP 142.250.190.46, got ips=%v err=%v", ips, err)
	}
	if domHits.Load() != 2 || remHits.Load() != 1 || dr.Status().RemoteQueries != 1 {
		t.Fatalf("expected dom=2 rem=1 remoteQueries=1, got dom=%d rem=%d status=%+v", domHits.Load(), remHits.Load(), dr.Status())
	}

	// 3. Explicit domain policy still overrides CN-IP split and goes directly to remote.
	resp, err = dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryWire(t, "api.openai.com"))
	if err != nil {
		t.Fatal(err)
	}
	_, ips, _, err = parseDNSAnswers(resp)
	if err != nil || len(ips) != 1 || ips[0].String() != "104.18.41.241" {
		t.Fatalf("expected remote IP 104.18.41.241, got ips=%v err=%v", ips, err)
	}
	if domHits.Load() != 2 || remHits.Load() != 2 || dr.Status().RemoteQueries != 2 {
		t.Fatalf("expected direct remote bypass without domestic hit, got dom=%d rem=%d status=%+v", domHits.Load(), remHits.Load(), dr.Status())
	}

	// 4. Non-A queries follow cached locality (cached CN -> domestic, .cn -> domestic, cached foreign/unknown -> remote).
	if _, err := dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryTypeWire(t, "baidu.com", dnsmessage.TypeTXT)); err != nil {
		t.Fatal(err)
	}
	if domHits.Load() != 3 || remHits.Load() != 2 {
		t.Fatalf("expected cached CN domain TXT to hit domestic only, got dom=%d rem=%d", domHits.Load(), remHits.Load())
	}
	if _, err := dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryTypeWire(t, "portal.gov.cn", dnsmessage.TypeTXT)); err != nil {
		t.Fatal(err)
	}
	if domHits.Load() != 4 || remHits.Load() != 2 {
		t.Fatalf("expected .cn domain TXT to hit domestic only, got dom=%d rem=%d", domHits.Load(), remHits.Load())
	}
	if _, err := dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryTypeWire(t, "google.com", dnsmessage.TypeTXT)); err != nil {
		t.Fatal(err)
	}
	if domHits.Load() != 4 || remHits.Load() != 3 {
		t.Fatalf("expected foreign domain TXT to hit remote only, got dom=%d rem=%d", domHits.Load(), remHits.Load())
	}
}

func TestDNSRouterDNSUpstreamOverride(t *testing.T) {
	var domHits, remHits atomic.Int64
	domAddr := startMappedFakeDNSServer(t, map[string]string{
		"www.10000api.net": "80.87.199.46",
	}, &domHits)
	remAddr := startMappedFakeDNSServer(t, map[string]string{
		"www.10000api.net": "104.21.61.86",
	}, &remHits)

	cfg := buildTestMultiDimConfig(t)
	cfg.DNSRouter.DomesticUpstreams = []string{domAddr}
	cfg.DNSRouter.RemoteUpstreams = []string{remAddr}
	cfg.DNSRouter.PerSourceBinding = false
	cfg.Policies = append([]Policy{
		{
			ID:       "dom_10000api",
			Enabled:  true,
			Priority: 5,
			Match: PolicyMatch{
				SourceScopes: []string{"lan_core"},
				Domains:      DomainMatch{Suffix: []string{"www.10000api.net"}},
			},
			Action: PolicyAction{
				EgressGroup: "direct_cn",
				DNSUpstream: "remote",
			},
		},
	}, cfg.Policies...)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	fb := newFakeBackend()
	fb.nftTables[cfg.Runtime.NFTTable] = true
	dr := NewDNSRouter(cfg, fb)

	resp, err := dr.HandleWire(context.Background(), netip.MustParseAddr("192.168.10.50"), makeDNSQueryWire(t, "www.10000api.net"))
	if err != nil {
		t.Fatal(err)
	}
	_, ips, _, err := parseDNSAnswers(resp)
	if err != nil || len(ips) != 1 || ips[0].String() != "104.21.61.86" {
		t.Fatalf("expected clean remote IP 104.21.61.86, got ips=%v err=%v", ips, err)
	}
	if domHits.Load() != 0 || remHits.Load() != 1 {
		t.Fatalf("expected query routed directly to remote DNS despite domestic egress, got dom=%d rem=%d", domHits.Load(), remHits.Load())
	}
	if len(fb.nftScripts) == 0 || !strings.Contains(fb.nftScripts[0], "add element inet sdwan_unified "+DynamicSetName("dom_10000api")+" { 104.21.61.86") {
		t.Fatalf("expected dynamic set injection for dom_10000api, got scripts=%v", fb.nftScripts)
	}

	exp := Explain(cfg, ExplainState{ActiveMembers: map[string]string{"direct_cn": "wan_ct"}}, ExplainQuery{
		IIFName: "br-lan", SourceIP: "192.168.10.50", Protocol: "tcp", DestPort: 443, Domain: "www.10000api.net",
	})
	if !exp.Matched || exp.MatchedPolicyID != "dom_10000api" || exp.SelectedEgress != "wan_ct" || exp.DNSUpstreamHint != "remote" {
		t.Fatalf("unexpected explain result for remote-DNS + domestic-egress policy: %+v", exp)
	}
}
