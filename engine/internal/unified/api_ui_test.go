package unified

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestEmbeddedDashboardAssets verifies the offline control panel is embedded and served
// without any external CDN references.
func TestEmbeddedDashboardAssets(t *testing.T) {
	api := NewAPIHandler(&Engine{})
	cases := []struct {
		path, ctype, needle string
	}{
		{"/", "text/html", "/assets/app.js"},
		{"/assets/app.js", "javascript", "/api/v1/status"},
		{"/assets/app.css", "text/css", "--accent"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, c.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", c.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, c.ctype) {
			t.Fatalf("GET %s: unexpected content-type %q", c.path, ct)
		}
		body := rec.Body.String()
		if !strings.Contains(body, c.needle) {
			t.Fatalf("GET %s: missing %q", c.path, c.needle)
		}
		for _, banned := range []string{"http://", "https://"} {
			if strings.Contains(strings.ReplaceAll(body, "http://www.w3.org/2000/svg", ""), banned) {
				t.Fatalf("GET %s: external URL reference %q found", c.path, banned)
			}
		}
	}
	for _, p := range []string{"/nope", "/assets/missing.js"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: want 404, got %d", p, rec.Code)
		}
	}
}

type mockDDNSProvider struct {
	mu      sync.Mutex
	records map[string]DNSRecordInfo
	updates int
}

func (m *mockDDNSProvider) DescribeRecords(_ context.Context, _, rr, line string) ([]DNSRecordInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, ok := m.records[rr+"|"+line]; ok {
		return []DNSRecordInfo{rec}, nil
	}
	return nil, nil
}

func (m *mockDDNSProvider) AddRecord(_ context.Context, _, rr, line, ip string, ttl int) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := "rec-" + rr + "-" + line
	m.records[rr+"|"+line] = DNSRecordInfo{RecordID: id, RR: rr, Type: "A", Value: ip, Line: line, TTL: ttl}
	m.updates++
	return id, nil
}

func (m *mockDDNSProvider) UpdateRecord(_ context.Context, recordID, rr, line, ip string, ttl int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[rr+"|"+line] = DNSRecordInfo{RecordID: recordID, RR: rr, Type: "A", Value: ip, Line: line, TTL: ttl}
	m.updates++
	return nil
}

func TestDDNSConfigAPISaveMaskPreserveAndSync(t *testing.T) {
	// Zero-value engine must not panic on GET /api/v1/ddns/config.
	zeroAPI := NewAPIHandler(&Engine{})
	zeroRec := httptest.NewRecorder()
	zeroAPI.ServeHTTP(zeroRec, httptest.NewRequest(http.MethodGet, "/api/v1/ddns/config", nil))
	if zeroRec.Code != http.StatusOK {
		t.Fatalf("GET zero engine ddns config: %d %s", zeroRec.Code, zeroRec.Body.String())
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "policy.yaml")
	initialYAML := `# keep-comment-marker
api_version: sdwan/v1
kind: UnifiedEgressPolicy
metadata:
  name: ddns-test
  version: "1.0"
runtime:
  state_dir: ` + filepath.Join(dir, "state") + `
  data_dir: ` + filepath.Join(dir, "lists") + `
  status_file: ` + filepath.Join(dir, "status.json") + `
  sysupgrade_conf: ` + filepath.Join(dir, "sysupgrade.conf") + `
carrier_lists:
  sources:
    ct4:
      file: chinanet.list
      required: false
egresses:
  - id: wan_ct
    type: physical_wan
    interface: wanct
    device: pppoe-ct
    ddns_line: telecom
  - id: wan_cu
    type: physical_wan
    interface: wancu
    device: eth1
    ddns_line: unicom
egress_groups:
  - id: default_chain
    members: [wan_ct, wan_cu]
policies:
  - id: default_all
    priority: 100
    match:
      any_destination: true
    action:
      egress_group: default_chain
ddns:
  enabled: false
  provider: alidns
  domain: old.example.com
  ttl: 600
  sync_interval_seconds: 30
`
	if err := os.MkdirAll(filepath.Join(dir, "lists"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lists", "chinanet.list"), []byte("1.2.3.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fb := newFakeBackend()
	fb.ifaces = map[string]InterfaceInfo{
		"wanct": {Logical: "wanct", Device: "pppoe-ct", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}},
		"wancu": {Logical: "wancu", Device: "eth1", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("203.0.113.20/24")}},
	}
	mockDNS := &mockDDNSProvider{records: map[string]DNSRecordInfo{}}

	eng, err := NewEngine(cfg, fb, WithConfigPath(cfgPath), WithDNSProvider(mockDNS))
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPIHandler(eng)

	// 1. Initial GET shows disabled state, unset credentials, and available egresses.
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ddns/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET initial ddns config: %d %s", rec.Code, rec.Body.String())
	}
	var view1 DDNSConfigView
	if err := json.Unmarshal(rec.Body.Bytes(), &view1); err != nil {
		t.Fatal(err)
	}
	if view1.Enabled || view1.AccessKeyIDSet || view1.AccessKeySecretSet || len(view1.AvailableEgresses) != 2 {
		t.Fatalf("unexpected initial ddns view: %+v", view1)
	}

	// 2. PUT enables DDNS, writes 0600 secrets, updates YAML preserving comments, and syncs.
	const testAK = "LTAI5tTestAccessKey1234"
	const testSK = "TestSecretValue987654"
	upd1 := DDNSConfigUpdate{
		Enabled:             true,
		Provider:            "alidns",
		Domain:              "home.example.com",
		TTL:                 600,
		SyncIntervalSeconds: 30,
		AccessKeyID:         "  " + testAK + "\n",
		AccessKeySecret:     "  " + testSK + "\n",
		Records: []DDNSRecord{
			{RR: "@", Line: "telecom", Egress: "wan_ct", FallbackEgresses: []string{"wan_cu"}},
			{RR: "@", Line: "default", Egress: "wan_ct", FallbackEgresses: []string{"wan_cu"}},
		},
		SyncNow: true,
	}
	body1, _ := json.Marshal(upd1)
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/ddns/config", bytes.NewReader(body1)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT ddns config 1: %d %s", rec.Code, rec.Body.String())
	}
	var putResp1 struct {
		Config    DDNSConfigView `json:"config"`
		Status    EngineStatus   `json:"status"`
		SyncError string         `json:"sync_error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &putResp1); err != nil {
		t.Fatal(err)
	}
	if putResp1.SyncError != "" {
		t.Fatalf("unexpected sync_error: %s", putResp1.SyncError)
	}
	if len(mockDNS.records) != 2 || mockDNS.records["@|telecom"].Value != "198.51.100.10" {
		t.Fatalf("expected mock DNS sync, got %+v", mockDNS.records)
	}

	// Verify secret directory/files permissions and trimmed values.
	secretsDir := filepath.Join(dir, "secrets")
	dirInfo, err := os.Stat(secretsDir)
	if err != nil || dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("secrets dir mode=%v err=%v", dirInfo.Mode().Perm(), err)
	}
	akPath := filepath.Join(secretsDir, "alidns_access_key_id")
	skPath := filepath.Join(secretsDir, "alidns_access_key_secret")
	for _, p := range []string{akPath, skPath} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("secret file %s mode=%v err=%v", p, fi.Mode().Perm(), err)
		}
	}
	akRaw, _ := os.ReadFile(akPath)
	skRaw, _ := os.ReadFile(skPath)
	if strings.TrimSpace(string(akRaw)) != testAK || strings.TrimSpace(string(skRaw)) != testSK {
		t.Fatalf("unexpected secret file contents: ak=%q sk=%q", string(akRaw), string(skRaw))
	}

	// Verify policy.yaml preserves comments, uses file:// refs, and omits plaintext secrets.
	yamlAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	yamlStr := string(yamlAfter)
	if !strings.Contains(yamlStr, "# keep-comment-marker") {
		t.Fatalf("expected comment preserved in policy.yaml:\n%s", yamlStr)
	}
	if strings.Contains(yamlStr, testAK) || strings.Contains(yamlStr, testSK) {
		t.Fatalf("plaintext secret leaked into policy.yaml:\n%s", yamlStr)
	}
	if !strings.Contains(yamlStr, "file://"+akPath) || !strings.Contains(yamlStr, "file://"+skPath) {
		t.Fatalf("expected file:// refs in policy.yaml:\n%s", yamlStr)
	}

	// Verify AlidnsClient resolves the written file:// secret refs cleanly.
	ali, err := NewAlidnsClient(eng.cfg.DDNS, nil)
	if err != nil || ali.AccessKeyID != testAK || ali.AccessKeySecret != testSK {
		t.Fatalf("NewAlidnsClient resolution failed: err=%v", err)
	}

	// 3. GET masks secrets and never leaks plaintext credentials.
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ddns/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET masked ddns config: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), testAK) || strings.Contains(rec.Body.String(), testSK) {
		t.Fatalf("plaintext secret leaked in GET response: %s", rec.Body.String())
	}
	var view2 DDNSConfigView
	if err := json.Unmarshal(rec.Body.Bytes(), &view2); err != nil {
		t.Fatal(err)
	}
	if !view2.Enabled || !view2.AccessKeyIDSet || view2.AccessKeyIDHint != "LTAI****1234" || !view2.AccessKeySecretSet || view2.AccessKeySecretHint != "****7654" {
		t.Fatalf("unexpected masked view: %+v", view2)
	}

	// 4. Second PUT changing domain with empty secrets keeps existing secret files and refs.
	upd2 := DDNSConfigUpdate{
		Enabled:             true,
		Provider:            "alidns",
		Domain:              "updated.example.com",
		TTL:                 600,
		SyncIntervalSeconds: 60,
		Records: []DDNSRecord{
			{RR: "home", Line: "unicom", Egress: "wan_cu", FallbackEgresses: []string{"wan_ct"}},
		},
		SyncNow: false,
	}
	body2, _ := json.Marshal(upd2)
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/ddns/config", bytes.NewReader(body2)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT ddns config 2: %d %s", rec.Code, rec.Body.String())
	}
	var putResp2 struct {
		Config DDNSConfigView `json:"config"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &putResp2)
	if putResp2.Config.Domain != "updated.example.com" || !putResp2.Config.AccessKeyIDSet || !putResp2.Config.AccessKeySecretSet {
		t.Fatalf("expected preserved secrets on second PUT: %+v", putResp2.Config)
	}

	// 5. Invalid PUT returns 400 and does NOT overwrite policy.yaml or secret files.
	beforeInvalidYAML, _ := os.ReadFile(cfgPath)
	badUpd := DDNSConfigUpdate{
		Enabled:             true,
		Provider:            "alidns",
		Domain:              "bad.example.com",
		AccessKeyID:         "SHOULD-NOT-WRITE-AK",
		AccessKeySecret:     "SHOULD-NOT-WRITE-SK",
		Records:             []DDNSRecord{{RR: "@", Line: "default", Egress: "unknown_egress"}},
		SyncIntervalSeconds: 30,
	}
	badBody, _ := json.Marshal(badUpd)
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/ddns/config", bytes.NewReader(badBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid PUT, got %d %s", rec.Code, rec.Body.String())
	}
	afterInvalidYAML, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(beforeInvalidYAML, afterInvalidYAML) {
		t.Fatalf("invalid PUT modified policy.yaml")
	}
	akAfterBad, _ := os.ReadFile(akPath)
	if strings.TrimSpace(string(akAfterBad)) != testAK {
		t.Fatalf("invalid PUT modified secret file: %q", string(akAfterBad))
	}
}

func TestDomainRulesAPIGetSaveAndPreserveOtherPolicies(t *testing.T) {
	// Zero-value engine must not panic on GET /api/v1/domain-rules.
	zeroAPI := NewAPIHandler(&Engine{})
	zeroRec := httptest.NewRecorder()
	zeroAPI.ServeHTTP(zeroRec, httptest.NewRequest(http.MethodGet, "/api/v1/domain-rules", nil))
	if zeroRec.Code != http.StatusOK {
		t.Fatalf("GET zero engine domain-rules: %d %s", zeroRec.Code, zeroRec.Body.String())
	}

	var domHits, remHits atomic.Int64
	domAddr := startMappedFakeDNSServer(t, map[string]string{"www.10000api.net": "80.87.199.46"}, &domHits)
	remAddr := startMappedFakeDNSServer(t, map[string]string{"www.10000api.net": "104.21.61.86"}, &remHits)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "policy.yaml")
	initialYAML := `# preserve-domain-comment
api_version: sdwan/v1
kind: UnifiedEgressPolicy
metadata:
  name: domain-rules-test
  version: "1.0"
runtime:
  state_dir: ` + filepath.Join(dir, "state") + `
  data_dir: ` + filepath.Join(dir, "lists") + `
  status_file: ` + filepath.Join(dir, "status.json") + `
  sysupgrade_conf: ` + filepath.Join(dir, "sysupgrade.conf") + `
carrier_lists:
  sources:
    ct4:
      file: chinanet.list
      required: false
source_scopes:
  - id: lan_all
    iifnames: [br-lan]
    source_cidrs: [192.168.15.0/24]
dns_router:
  enabled: true
  listen: 127.0.0.1:0
  domestic_upstreams: [` + domAddr + `]
  remote_upstreams: [` + remAddr + `]
  min_ttl_seconds: 30
  max_ttl_seconds: 600
  per_source_binding: false
egresses:
  - id: wan_ct
    type: physical_wan
    interface: wanct
    device: pppoe-ct
  - id: wg_us
    type: wireguard
    interface: wg_us
    device: wg_us
egress_groups:
  - id: ct_chain
    members: [wan_ct]
  - id: foreign_chain
    members: [wg_us, wan_ct]
policies:
  - id: carrier_ct
    enabled: true
    priority: 200
    match:
      source_scopes: [lan_all]
      carrier_sets: [ct4]
    action:
      egress_group: ct_chain
  - id: default_foreign
    enabled: true
    priority: 900
    match:
      source_scopes: [lan_all]
      any_destination: true
    action:
      egress_group: foreign_chain
`
	if err := os.MkdirAll(filepath.Join(dir, "lists"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lists", "chinanet.list"), []byte("1.2.3.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fb := newFakeBackend()
	fb.devices = map[string]bool{"br-lan": true, "pppoe-ct": true, "wg_us": true}
	fb.ifaces = map[string]InterfaceInfo{
		"wanct": {Logical: "wanct", Device: "pppoe-ct", Up: true, Gateway: "58.35.88.1"},
		"wg_us": {Logical: "wg_us", Device: "wg_us", Up: true},
	}

	eng, err := NewEngine(cfg, fb, WithConfigPath(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background(), false) }()

	api := NewAPIHandler(eng)

	// PUT domain rule with pasted URL (scheme + path) -> cleaned to www.10000api.net,
	// persisted while preserving comments & non-domain policies, synced to nftables, and warmed up.
	upd := DomainRulesUpdate{
		Rules: []DomainRuleItem{
			{
				Enabled:     true,
				Priority:    110,
				MatchType:   "suffix",
				Domains:     []string{"https://www.10000api.net/v1/models"},
				DNSUpstream: "remote",
				EgressGroup: "ct_chain",
			},
		},
	}
	body, _ := json.Marshal(upd)
	reqCtx, reqCancel := context.WithCancel(context.Background())
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/domain-rules", bytes.NewReader(body)).WithContext(reqCtx)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, putReq)
	reqCancel() // Simulate net/http canceling request context right after response returns.
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT domain-rules failed: %d %s", rec.Code, rec.Body.String())
	}

	var putResp struct {
		Config DomainRulesView `json:"config"`
		Status EngineStatus    `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &putResp); err != nil {
		t.Fatal(err)
	}
	if len(putResp.Config.Rules) != 1 {
		t.Fatalf("expected 1 managed domain rule, got %+v", putResp.Config.Rules)
	}
	r := putResp.Config.Rules[0]
	if r.Domains[0] != "www.10000api.net" || r.DNSUpstream != "remote" || r.EgressGroup != "ct_chain" {
		t.Fatalf("unexpected saved rule: %+v", r)
	}
	if len(r.ResolvedIPs) != 1 || r.ResolvedIPs[0] != "104.21.61.86" {
		t.Fatalf("expected warmup resolved_ips [104.21.61.86], got %v (domHits=%d remHits=%d)", r.ResolvedIPs, domHits.Load(), remHits.Load())
	}
	if domHits.Load() != 0 {
		t.Fatalf("expected remote DNS override without hitting domestic DNS, got domHits=%d", domHits.Load())
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(diskBytes)
	for _, needle := range []string{"# preserve-domain-comment", "carrier_ct", "default_foreign", "www.10000api.net", "dns_upstream: remote"} {
		if !strings.Contains(diskStr, needle) {
			t.Fatalf("missing %q in persisted policy.yaml:\n%s", needle, diskStr)
		}
	}

	joinedNFT := strings.Join(fb.nftScripts, "\n")
	setName := DynamicSetName(r.ID)
	if !strings.Contains(joinedNFT, "add set inet sdwan_unified "+setName) || !strings.Contains(joinedNFT, "104.21.61.86") {
		t.Fatalf("expected nft set %s creation and element injection, got scripts:\n%s", setName, joinedNFT)
	}

	// GET returns the persisted rule with resolved_ips.
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domain-rules", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET domain-rules: %d", rec.Code)
	}
	var got DomainRulesView
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 1 || got.Rules[0].ID != r.ID || len(got.Rules[0].ResolvedIPs) != 1 {
		t.Fatalf("unexpected GET domain-rules payload: %+v", got)
	}

	// Regression check: DNSRouter must continue serving live UDP queries even after
	// the PUT HTTP request context was canceled.
	conn, err := net.DialTimeout("udp", eng.dnsRouter.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial dnsRouter UDP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(makeDNSQueryWire(t, "www.10000api.net")); err != nil {
		t.Fatalf("write UDP query: %v", err)
	}
	respBuf := make([]byte, 1024)
	n, err := conn.Read(respBuf)
	if err != nil || n == 0 {
		t.Fatalf("read UDP response after HTTP request cancel: n=%d err=%v", n, err)
	}
	var parser dnsmessage.Parser
	respHdr, err := parser.Start(respBuf[:n])
	if err != nil || respHdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected RCodeSuccess after HTTP reload, got rcode=%v err=%v", respHdr.RCode, err)
	}
	_, udpIPs, _, err := parseDNSAnswers(respBuf[:n])
	if err != nil || len(udpIPs) != 1 || udpIPs[0].String() != "104.21.61.86" {
		t.Fatalf("expected 104.21.61.86 over live UDP after HTTP reload, got ips=%v err=%v", udpIPs, err)
	}
}

type blockingDDNSGate struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func newBlockingDDNSGate() *blockingDDNSGate {
	return &blockingDDNSGate{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

type blockingDDNSProvider struct {
	mu   sync.Mutex
	gate *blockingDDNSGate
	inner *mockDDNSProvider
}

func (b *blockingDDNSProvider) setGate(g *blockingDDNSGate) {
	b.mu.Lock()
	b.gate = g
	b.mu.Unlock()
}

func (b *blockingDDNSProvider) DescribeRecords(ctx context.Context, domain, rr, line string) ([]DNSRecordInfo, error) {
	b.mu.Lock()
	g := b.gate
	b.mu.Unlock()
	if g != nil {
		g.once.Do(func() { close(g.entered) })
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.inner.DescribeRecords(ctx, domain, rr, line)
}

func (b *blockingDDNSProvider) AddRecord(ctx context.Context, domain, rr, line, ip string, ttl int) (string, error) {
	return b.inner.AddRecord(ctx, domain, rr, line, ip, ttl)
}

func (b *blockingDDNSProvider) UpdateRecord(ctx context.Context, recordID, rr, line, ip string, ttl int) error {
	return b.inner.UpdateRecord(ctx, recordID, rr, line, ip, ttl)
}

func TestEngineStatusDoesNotBlockDuringSlowDDNS(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "policy.yaml")
	akPath := filepath.Join(dir, "ak")
	skPath := filepath.Join(dir, "sk")
	if err := os.WriteFile(akPath, []byte("test-ak\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skPath, []byte("test-sk\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "lists"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lists", "chinanet.list"), []byte("1.2.3.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}

	rawYAML := `api_version: sdwan/v1
kind: UnifiedEgressPolicy
metadata:
  name: slow-ddns-test
  version: "1.0"
runtime:
  state_dir: ` + filepath.Join(dir, "state") + `
  data_dir: ` + filepath.Join(dir, "lists") + `
  status_file: ` + filepath.Join(dir, "status.json") + `
  sysupgrade_conf: ` + filepath.Join(dir, "sysupgrade.conf") + `
carrier_lists:
  sources:
    ct4:
      file: chinanet.list
      required: false
source_scopes:
  - id: lan_all
    iifnames: [br-lan]
    source_cidrs: [192.168.15.0/24]
egresses:
  - id: wan_ct
    type: physical_wan
    interface: wanct
    device: pppoe-ct
    probe:
      method: link
      successes_to_up: 1
egress_groups:
  - id: ct_chain
    members: [wan_ct]
policies:
  - id: default_ct
    enabled: true
    priority: 200
    match:
      source_scopes: [lan_all]
      any_destination: true
    action:
      egress_group: ct_chain
ddns:
  enabled: true
  provider: alidns
  domain: example.com
  ttl: 600
  sync_interval_seconds: 30
  access_key_id_ref: file://` + akPath + `
  access_key_secret_ref: file://` + skPath + `
  records:
    - rr: "@"
      line: default
      egress: wan_ct
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	fb := newFakeBackend()
	fb.devices = map[string]bool{"br-lan": true, "pppoe-ct": true}
	fb.ifaces = map[string]InterfaceInfo{
		"wanct": {Logical: "wanct", Device: "pppoe-ct", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}},
	}

	gate1 := newBlockingDDNSGate()
	prov := &blockingDDNSProvider{
		gate:  gate1,
		inner: &mockDDNSProvider{records: map[string]DNSRecordInfo{}},
	}

	eng, err := NewEngine(cfg, fb, WithConfigPath(cfgPath), WithDNSProvider(prov))
	if err != nil {
		t.Fatal(err)
	}

	startDone := make(chan error, 1)
	go func() {
		startDone <- eng.Start(context.Background())
	}()
	select {
	case err := <-startDone:
		if err != nil {
			t.Fatalf("eng.Start: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("eng.Start blocked on slow DDNS")
	}
	defer func() { _ = eng.Stop(context.Background(), false) }()

	select {
	case <-gate1.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background DDNS DescribeRecords")
	}

	api := NewAPIHandler(eng)
	assertFastStatus := func(stage string) EngineStatus {
		t.Helper()
		type apiRes struct {
			code int
			st   EngineStatus
		}
		ch := make(chan apiRes, 1)
		go func() {
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
			var st EngineStatus
			_ = json.Unmarshal(rec.Body.Bytes(), &st)
			ch <- apiRes{code: rec.Code, st: st}
		}()
		select {
		case res := <-ch:
			if res.code != http.StatusOK || !res.st.Running {
				t.Fatalf("%s: unexpected GET /api/v1/status code=%d running=%v", stage, res.code, res.st.Running)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("%s: GET /api/v1/status blocked while DDNS was in flight", stage)
		}

		directCh := make(chan EngineStatus, 1)
		go func() { directCh <- eng.Status() }()
		select {
		case st := <-directCh:
			if !st.Running {
				t.Fatalf("%s: expected running=true from eng.Status()", stage)
			}
			return st
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("%s: eng.Status() blocked while DDNS was in flight", stage)
		}
		return EngineStatus{}
	}

	// Phase A: while initial background DDNS is blocked in DescribeRecords, status remains instant.
	assertFastStatus("background-start")

	close(gate1.release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := eng.Status()
		if len(st.DDNS) == 1 && st.DDNS[0].CurrentIP == "198.51.100.10" && st.DDNS[0].LastError == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for initial DDNS sync result: %+v", st.DDNS)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Phase B: while manual SyncDDNS is blocked in DescribeRecords, status remains instant.
	fb.mu.Lock()
	fb.ifaces["wanct"] = InterfaceInfo{Logical: "wanct", Device: "pppoe-ct", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.22/32")}}
	fb.mu.Unlock()

	gate2 := newBlockingDDNSGate()
	prov.setGate(gate2)
	syncErrCh := make(chan error, 1)
	go func() {
		syncErrCh <- eng.SyncDDNS(context.Background())
	}()

	select {
	case <-gate2.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SyncDDNS DescribeRecords")
	}

	assertFastStatus("manual-sync")

	close(gate2.release)
	select {
	case err := <-syncErrCh:
		if err != nil {
			t.Fatalf("SyncDDNS returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SyncDDNS completion")
	}

	st := eng.Status()
	if len(st.DDNS) != 1 || st.DDNS[0].CurrentIP != "198.51.100.22" || st.DDNS[0].LastError != "" {
		t.Fatalf("unexpected DDNS status after SyncDDNS: %+v", st.DDNS)
	}
}

func TestSelectDDNSEgressFiltersCGNATAndPrivateIPv4(t *testing.T) {
	rec := DDNSRecord{
		RR:               "@",
		Line:             "default",
		Egress:           "wan_cgnat",
		FallbackEgresses: []string{"wan_priv", "wan_pub"},
	}
	ifaces := map[string]InterfaceInfo{
		"wan_cgnat": {
			Logical:   "wan_cgnat",
			Device:    "pppoe-cgnat",
			Up:        true,
			IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.10.2/32")},
		},
		"wan_priv": {
			Logical:   "wan_priv",
			Device:    "eth1",
			Up:        true,
			IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")},
		},
		"wan_pub": {
			Logical:   "wan_pub",
			Device:    "pppoe-pub",
			Up:        true,
			IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")},
		},
	}
	health := map[string]EgressHealth{
		"wan_cgnat": {Healthy: true, State: "up"},
		"wan_priv":  {Healthy: true, State: "up"},
		"wan_pub":   {Healthy: true, State: "up"},
	}

	id, ip, fb := selectDDNSEgress(rec, ifaces, health)
	if id != "wan_pub" || ip != "203.0.113.5" || !fb {
		t.Fatalf("expected fallback to wan_pub 203.0.113.5, got id=%q ip=%q fallback=%v", id, ip, fb)
	}

	// Verify CGNAT is not picked even during unknown initial health state.
	recOnlyNonPublic := DDNSRecord{
		RR:               "@",
		Line:             "default",
		Egress:           "wan_cgnat",
		FallbackEgresses: []string{"wan_priv"},
	}
	healthUnknown := map[string]EgressHealth{
		"wan_cgnat": {Healthy: false, State: "unknown"},
		"wan_priv":  {Healthy: true, State: "up"},
	}
	id, ip, fb = selectDDNSEgress(recOnlyNonPublic, ifaces, healthUnknown)
	if id != "" || ip != "" || fb {
		t.Fatalf("expected empty result when only CGNAT/private IPs exist, got id=%q ip=%q fallback=%v", id, ip, fb)
	}
}
