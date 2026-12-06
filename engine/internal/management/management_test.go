package management

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"homelab-policy-controller/internal/policy"
)

func sample(t *testing.T) policy.Config {
	t.Helper()
	var c policy.Config
	if e := policy.DecodeStrict(defaultConfig, &c); e != nil {
		t.Fatal(e)
	}
	return c
}
func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, e := NewStore(filepath.Join(t.TempDir(), "draft"), false, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func request(t *testing.T, s *Server, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	b, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest(method, "http://127.0.0.1:18273"+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-HPC-Session", token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func TestStoreIsolationRevisionResume(t *testing.T) {
	s := newTestStore(t)
	before := s.Get()
	c := before.Config
	c.Metadata.Name = "edited"
	after, e := s.Save(c, before.Revision)
	if e != nil || after.Revision != 2 {
		t.Fatalf("save: %v", e)
	}
	if _, e = s.Save(before.Config, before.Revision); e == nil {
		t.Fatal("stale save accepted")
	}
	// Callers cannot mutate stored state through returned slices.
	after.Config.SourceScopes[0].ID = "detached"
	if s.Get().Config.SourceScopes[0].ID == "detached" {
		t.Fatal("store aliases caller")
	}
	if _, e = NewStore(s.dir, true, nil); e == nil {
		t.Fatal("concurrent process lock missing")
	}
	for _, file := range []string{"draft.json", ".lock"} {
		st, e := os.Stat(filepath.Join(s.dir, file))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("private file %s: %v", file, e)
		}
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	r, e := NewStore(s.dir, true, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if !reflect.DeepEqual(r.Get(), s.Get()) {
		t.Fatal("resume changed draft")
	}
}
func TestOfflineBoundariesAndRoundTrip(t *testing.T) {
	s, e := NewServer(newTestStore(t), "127.0.0.1:18273")
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{":18273", "0.0.0.0:18273", "192.0.2.1:18273", "localhost:18273", "127.0.0.1:1053", "127.0.0.1:9099"} {
		if ListenAddress(bad) == nil {
			t.Errorf("unsafe listener accepted: %s", bad)
		}
	}
	for _, path := range []string{"/", "/app.js", "/model.js", "/presets.js", "/styles.css", "/api/v1/status"} {
		w := request(t, s, "GET", path, nil, "")
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	c := s.Store.Get().Config
	for _, format := range []string{"json", "yaml"} {
		export := request(t, s, "GET", "/api/v1/export?format="+format, nil, "")
		w := request(t, s, "POST", "/api/v1/import", importRequest{Format: format, Text: export.Body.String()}, s.token)
		var got struct {
			Config policy.Config
			Saved  bool
		}
		if e = json.Unmarshal(w.Body.Bytes(), &got); e != nil || w.Code != 200 {
			t.Fatalf("import %s: %d %s", format, w.Code, w.Body)
		}
		if got.Saved || !reflect.DeepEqual(c, got.Config) {
			t.Fatalf("%s import changed draft values/order", format)
		}
	}
	for _, path := range []string{"apply", "start", "confirm", "select"} {
		if w := request(t, s, "POST", "/api/v1/"+path, struct{}{}, s.token); w.Code != 404 {
			t.Fatal("execution endpoint exists")
		}
	}
	if w := request(t, s, "POST", "/api/v1/preview", struct{}{}, "bad"); w.Code != 403 {
		t.Fatal("session bypass")
	}
	c.Controller.Publishing.Enabled = true
	if w := request(t, s, "POST", "/api/v1/preview", configRequest{Config: &c}, s.token); w.Code != 400 {
		t.Fatal("publishing accepted")
	}
	r := httptest.NewRequest("GET", "http://127.0.0.1:18273/api/v1/status", nil)
	r.Header.Set("Origin", "https://example.org")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
}

func merge(base, patch map[string]any) map[string]any {
	for k, v := range patch {
		if p, ok := v.(map[string]any); ok {
			b, _ := base[k].(map[string]any)
			if b == nil {
				b = map[string]any{}
			}
			base[k] = merge(b, p)
		} else {
			base[k] = v
		}
	}
	return base
}
func hasDiagnostic(a Artifact, code string) bool {
	for _, d := range a.Diagnostics {
		if d.Code == code {
			return true
		}
	}
	return false
}
func TestDNSContractFixtures(t *testing.T) {
	b, e := os.ReadFile("testdata/dns-fixtures.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct {
		Base   map[string]any `json:"base_input"`
		Common []string       `json:"common_diagnostic_codes_for_non_invalid"`
		Cases  []struct {
			ID       string
			Patch    map[string]any `json:"input_patch"`
			Expected struct {
				Status   string   `json:"projection_status"`
				Fragment any      `json:"agh_fragment"`
				Codes    []string `json:"required_diagnostic_codes"`
			} `json:"expected"`
		}
	}
	if e = json.Unmarshal(b, &f); e != nil {
		t.Fatal(e)
	}
	for _, tc := range f.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			data := merge(clone(f.Base), tc.Patch)
			raw, _ := json.Marshal(data)
			var d policy.DNSPlanning
			if e = json.Unmarshal(raw, &d); e != nil {
				t.Fatal(e)
			}
			c := sample(t)
			c.Management.DNSPreview = &d
			// Fixture IDs are abstract contract references, explicitly bind their
			// context without rewriting the predicates under test.
			for _, route := range d.ManagedRoutes {
				for _, id := range route.BusinessRuleRefs {
					p := c.Policies[1]
					p.ID = id
					c.Policies = append(c.Policies, p)
				}
				for _, id := range route.SourceScopeIDs {
					c.SourceScopes = append(c.SourceScopes, policy.SourceScope{ID: id, IPv4CIDRs: []string{"192.0.2.0/24"}})
				}
			}
			a := DNSPreview(&c, Artifact{Mode: "offline", ObservedState: "unknown"})
			if a.ProjectionStatus != tc.Expected.Status {
				t.Fatalf("status %s, want %s: %+v", a.ProjectionStatus, tc.Expected.Status, a.Diagnostics)
			}
			x, _ := json.Marshal(a.AGHFragment)
			y, _ := json.Marshal(tc.Expected.Fragment)
			if !bytes.Equal(x, y) {
				t.Fatalf("fragment mismatch: %s != %s", x, y)
			}
			for _, code := range tc.Expected.Codes {
				if !hasDiagnostic(a, code) {
					t.Errorf("missing %s", code)
				}
			}
			if a.CanApply || a.ObservedState != "unknown" {
				t.Fatal("runtime claim")
			}
			if a.ProjectionStatus != "invalid" {
				for _, code := range f.Common {
					if !hasDiagnostic(a, code) {
						t.Errorf("missing common %s", code)
					}
				}
			}
		})
	}
}
func TestPreviewDigestsAndUnloweredPredicates(t *testing.T) {
	c := sample(t)
	before := clone(c)
	p := Preview(&c)
	if !p.Validation.Valid || p.Plan == nil {
		t.Fatalf("invalid sample: %+v", p.Validation)
	}
	if !reflect.DeepEqual(c, before) {
		t.Fatal("preview mutated input")
	}
	for _, a := range []Artifact{p.DNS, p.SingBox, p.Carrier} {
		if a.CanApply || a.Mode != "offline" || a.ObservedState != "unknown" || a.ConfigDigest != p.Plan.ConfigDigest || a.BusinessPlanDigest != p.Plan.Digest {
			t.Fatal("artifact lineage/boundary missing")
		}
	}
	if p.SingBox.ProjectionStatus != "intent_only" || p.Carrier.ProjectionStatus != "intent_only" {
		t.Fatal("unimplemented backend presented as rendered")
	}
	c.Management.DNSPreview.Cache.SizeBytes++
	if Preview(&c).Plan.ConfigDigest == p.Plan.ConfigDigest {
		t.Fatal("DNS edit omitted from config digest")
	}
}
func TestWireGuardReferenceImport(t *testing.T) {
	text := "[Interface]\nPrivateKey=secret://lab/private\nAddress=192.0.2.2/32\nDNS=198.51.100.53\n[Peer]\nPublicKey=secret://lab/public\nAllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.20:51820\nPersistentKeepalive=25\n"
	r := ImportWireGuard([]byte(text))
	if r.Disposition != "software_profile_only" || r.SoftwareNode == nil || r.CanApply || r.Saved {
		t.Fatalf("unexpected %v", r)
	}
	if r.SoftwareNode.WireGuard.Addresses[0] != "192.0.2.2/32" || r.SoftwareNode.WireGuard.DNS[0] != "198.51.100.53" {
		t.Fatal("WG planning lost")
	}
	for _, bad := range []string{strings.Replace(text, "secret://lab/private", "inline-private-material", 1), text + "PostUp=echo unsafe\n", text + "[Peer]\n", strings.Replace(text, "51820", "99999", 1)} {
		r = ImportWireGuard([]byte(bad))
		b, _ := json.Marshal(r)
		if r.Disposition != "rejected" || strings.Contains(string(b), "inline-private-material") {
			t.Fatal("unsafe import echoed/accepted")
		}
	}
	legacy := legacyConfig{Version: 1, Outbounds: []legacyOutbound{{ID: "wg", Type: "wireguard", WireGuard: text + "# PrivateKey=INLINE_SENTINEL\n"}}}
	b, _ := json.Marshal(legacy)
	sanitized := ImportSDWAN(b)
	output, _ := json.Marshal(sanitized)
	if sanitized.Disposition != "retained_only" || bytes.Contains(output, []byte("INLINE_SENTINEL")) {
		t.Fatal("raw WG comments echoed")
	}
	if !bytes.Contains(output, []byte("secret://lab/private")) {
		t.Fatal("WG reference planning discarded")
	}
	c := sample(t)
	c.Management.SoftwareNodes = []policy.SoftwareNode{*ImportWireGuard([]byte(text)).SoftwareNode}
	for _, mutate := range []func(*policy.WireGuardPlanning){
		func(w *policy.WireGuardPlanning) { w.Addresses = []string{"2001:db8::1/128"} },
		func(w *policy.WireGuardPlanning) { w.AllowedIPs = []string{"::/0"} },
		func(w *policy.WireGuardPlanning) { w.DNS = []string{"not-an-ip"} },
	} {
		bad := clone(c)
		mutate(bad.Management.SoftwareNodes[0].WireGuard)
		if policy.Validate(&bad).Valid {
			t.Fatal("shared WG validation bypass")
		}
	}
}

func TestDNSInvalidDraftUsesSharedValidation(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		mutate     func(*policy.DNSPlanning)
	}{
		{"mode", "dns_upstream_mode_invalid", func(d *policy.DNSPlanning) { d.UpstreamMode = "invalid" }},
		{"conflict", "dns_local_record_conflict", func(d *policy.DNSPlanning) {
			d.LocalRecords = append(d.LocalRecords, policy.DNSRecord{ID: "other", Name: "NAS.HOME.ARPA.", Type: "A", Value: "192.0.2.11"})
		}},
		{"ptr_range", "dns_local_record_invalid", func(d *policy.DNSPlanning) { d.LocalRecords[1].Name = "999.2.0.192.in-addr.arpa" }},
		{"ptr_shape", "dns_local_record_invalid", func(d *policy.DNSPlanning) { d.LocalRecords[1].Name = "host.in-addr.arpa" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := sample(t)
			tc.mutate(c.Management.DNSPreview)
			report := policy.Validate(ptr(clone(c)))
			if report.Valid {
				t.Fatal("shared validation accepted invalid DNS")
			}
			p := Preview(&c)
			if p.Plan != nil || p.DNS.ProjectionStatus != "invalid" || p.DNS.AGHFragment != nil || !hasDiagnostic(p.DNS, tc.code) {
				t.Fatalf("preview inconsistency: %+v", p.DNS)
			}
		})
	}
}
func TestLegacyImportRetainsOrderedKnownFields(t *testing.T) {
	r := ImportSDWAN([]byte(`{"version":1,"network":{"mode":"gateway","service_interface":"lab0","uplink_interface":"lab1","service_cidr":"192.0.2.1/24","dhcp":false},"dns":{"bootstrap":"198.51.100.53","direct":"198.51.100.53","remote":"203.0.113.53"},"outbounds":[{"id":"direct","type":"direct"}],"groups":[{"id":"manual","mode":"manual","members":["direct","block"],"selected":"direct"}],"rules":[{"name":"child","kind":"domain","values":["chat.example"],"target":"direct"},{"name":"parent","kind":"domain_suffix","values":["example"],"target":"block"}],"default_target":"block"}`))
	if r.Disposition != "retained_only" || r.Lossless || r.CanApply || r.Saved {
		t.Fatal("unsupported migration claimed")
	}
	v, ok := r.Retained.(legacyConfig)
	if !ok || v.DefaultTarget != "block" || len(v.Groups[0].Members) != 2 || v.Rules[0].Name != "child" {
		t.Fatal("legacy semantics dropped")
	}
}

func TestSoftwareManualAndStrictHealth(t *testing.T) {
	c := sample(t)
	c.Management.SoftwareNodes = []policy.SoftwareNode{{ID: "socks-lab", Protocol: "socks", Server: "203.0.113.20", Port: 1080}}
	for i := range c.Egresses {
		if c.Egresses[i].ID == "us-wg-01" {
			c.Egresses[i].Type = "software"
			c.Egresses[i].SoftwareNode = "socks-lab"
			c.Egresses[i].Interface = ""
		}
	}
	group := "us-ai"
	for _, tc := range []struct{ name, state, observed, want string }{
		{"fresh", "healthy", "2026-10-17T00:00:19Z", "select_egress"},
		{"down", "down", "2026-10-17T00:00:19Z", "block"},
		{"expired", "healthy", "2026-10-16T23:58:00Z", "block"},
		{"future", "healthy", "2026-10-17T00:00:21Z", "block"},
		{"unknown", "unknown", "2026-10-17T00:00:19Z", "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &policy.HealthSnapshot{SchemaVersion: 1, EvaluatedAt: "2026-10-17T00:00:20Z", MaxAgeSeconds: 30, Members: []policy.MemberHealth{{Egress: "us-wg-01", State: tc.state, ObservedAt: tc.observed}}}
			d, e := policy.SelectGroup(ptr(clone(c)), group, "ipv4", h)
			if e != nil || d.Outcome != tc.want {
				t.Fatalf("%s: %+v %v", tc.name, d, e)
			}
		})
	}
	for i := range c.EgressGroups {
		if c.EgressGroups[i].ID == group {
			c.EgressGroups[i].Selector = "manual"
			c.EgressGroups[i].Selected = "us-wg-02"
		}
	}
	h := &policy.HealthSnapshot{SchemaVersion: 1, EvaluatedAt: "2026-10-17T00:00:20Z", MaxAgeSeconds: 30, Members: []policy.MemberHealth{{Egress: "us-wg-01", State: "healthy", ObservedAt: "2026-10-17T00:00:19Z"}}}
	d, e := policy.SelectGroup(ptr(clone(c)), group, "ipv4", h)
	if e != nil || d.Outcome != "block" {
		t.Fatalf("manual silently failed over: %+v %v", d, e)
	}
	if len(d.Candidates) != 2 {
		t.Fatal("manual member inventory truncated")
	}
}
