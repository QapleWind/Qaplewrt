package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func lab(t *testing.T) *Config {
	t.Helper()
	c, e := Load("../../examples/lab.yaml")
	if e != nil {
		t.Fatal(e)
	}
	r := Validate(c)
	if !r.Valid {
		t.Fatalf("lab invalid: %+v", r)
	}
	return c
}
func healthy(t *testing.T, c *Config) *HealthSnapshot {
	t.Helper()
	s, e := LoadHealth("../../examples/health.yaml", c)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func hasCode(ds []Diagnostic, code string) bool {
	return slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == code })
}
func rule(c *Config, id string) *Policy {
	for i := range c.Policies {
		if c.Policies[i].ID == id {
			return &c.Policies[i]
		}
	}
	panic(id)
}
func egress(c *Config, id string) *Egress {
	for i := range c.Egresses {
		if c.Egresses[i].ID == id {
			return &c.Egresses[i]
		}
	}
	panic(id)
}

func TestStrictYAML(t *testing.T) {
	b, e := os.ReadFile("../../examples/lab.yaml")
	if e != nil {
		t.Fatal(e)
	}
	cases := map[string]string{
		"unknown_top":      string(b) + "\nunknown: true\n",
		"unknown_nested":   strings.Replace(string(b), "interface: wg-demo-us1", "intrface: wg-demo-us1", 1),
		"unknown_member":   strings.Replace(string(b), "egress: us-wg-01, priority: 10", "egress: us-wg-01, priority: 10, arbitrary: true", 1),
		"duplicate_key":    string(b) + "\nkind: PolicyBundle\n",
		"multi_document":   string(b) + "\n---\n{}\n",
		"trailing_invalid": string(b) + "\n---\n[\n",
		"alias":            strings.Replace(string(b), "mode: offline", "mode: &mode offline", 1),
		"bool_coercion":    strings.Replace(string(b), "read_only: true", "read_only: yes", 1),
		"string_coercion":  strings.Replace(string(b), "version: demo-v1", "version: 1", 1),
		"null_bool":        strings.Replace(string(b), "read_only: true", "read_only: null", 1),
		"missing_enabled":  strings.Replace(string(b), "enabled: true\n    priority: 200", "priority: 200", 1),
		"empty":            "",
		"oversized":        strings.Repeat(" ", MaxInputBytes+1),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			var c Config
			if DecodeStrict([]byte(s), &c) == nil {
				t.Fatal("bad YAML accepted")
			}
		})
	}
}

func TestInvalidConfigurations(t *testing.T) {
	cases := []struct {
		name, code string
		mutate     func(*Config)
	}{
		{"duplicate_id", "duplicate_or_invalid_id", func(c *Config) { c.Nodes = append(c.Nodes, c.Nodes[0]) }},
		{"invalid_reference", "invalid_reference", func(c *Config) { rule(c, "ai-to-us").Action.EgressGroup = "missing" }},
		{"domain_injection", "invalid_domain", func(c *Config) { c.Applications[0].Domains.Suffix = []string{"example.com; touch /tmp/pwned"} }},
		{"bad_prefix", "invalid_cidr", func(c *Config) { c.SourceScopes[0].IPv4CIDRs = []string{"192.0.2.1/99"} }},
		{"mapped_ipv6", "invalid_cidr", func(c *Config) { c.SourceScopes[0].IPv6CIDRs = []string{"::ffff:192.0.2.1/128"} }},
		{"cycle", "scope_cycle", func(c *Config) { c.SourceScopes[0].Includes = []string{c.SourceScopes[0].ID} }},
		{"apply_on", "offline_only", func(c *Config) { c.Controller.Publishing.Enabled = true }},
		{"node_apply", "offline_only", func(c *Config) { c.Nodes[0].EnabledForApply = true }},
		{"live_observation", "offline_only", func(c *Config) { c.Controller.DNSObservation.Enabled = true }},
		{"global_flush", "global_flush", func(c *Config) { c.Execution.Conntrack.GlobalFlushAllowed = true }},
		{"nonterminal", "nonterminal_unsupported", func(c *Config) { c.Policies[0].Terminal = false }},
		{"ambiguous_policy", "policy_conflict", func(c *Config) { rule(c, "default-preserve").Priority = 400 }},
		{"ambiguous_member", "member_priority", func(c *Config) {
			for i := range c.EgressGroups {
				if c.EgressGroups[i].ID == "us-ai" {
					c.EgressGroups[i].Members[1].Priority = 10
				}
			}
		}},
		{"direct_fallback", "direct_fallback", func(c *Config) {
			for i := range c.EgressGroups {
				if c.EgressGroups[i].ID == "us-ai" {
					c.EgressGroups[i].FailAction = "legacy_default"
				}
			}
		}},
		{"mask_overlap", "mark_conflict", func(c *Config) {
			m := uint32(0xff00)
			c.Execution.ResourceLease.MarkMask = &m
			c.Execution.ResourceLease.MarkValues = map[string]uint32{"us-wg-01": 1}
		}},
		{"duplicate_encoding", "mark_conflict", func(c *Config) {
			m := uint32(0xff00)
			c.Execution.ResourceLease.MarkMask = &m
			c.Execution.ResourceLease.MarkValues = map[string]uint32{"us-wg-01": 0x100, "us-wg-02": 0x100}
		}},
		{"reserved_table", "route_table", func(c *Config) { c.Execution.ResourceLease.RouteTableIDs = []int{254} }},
		{"empty_data", "data_provenance", func(c *Config) { c.DataSets[0].Entries = nil }},
		{"data_conflict", "data_conflict", func(c *Config) {
			c.DataSets[0].Entries = append(c.DataSets[0].Entries, DataEntry{CIDR: c.DataSets[0].Entries[0].CIDR, ASN: 100})
		}},
		{"zero_asn", "invalid_asn", func(c *Config) { c.Applications[0].ASNs = []uint32{0} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := lab(t)
			tc.mutate(c)
			r := Validate(c)
			if r.Valid || !hasCode(r.Diagnostics, tc.code) {
				t.Fatalf("expected %s, got %+v", tc.code, r)
			}
		})
	}
}

func TestDomainNormalization(t *testing.T) {
	for _, tc := range []struct{ input, want string }{{"AI.Example.COM.", "ai.example.com"}, {"例子.测试", "xn--fsqu00a.xn--0zwm56d"}} {
		got, e := NormalizeDomain(tc.input)
		if e != nil || got != tc.want {
			t.Fatalf("%s: %s, %v", tc.input, got, e)
		}
	}
	for _, s := range []string{"*.example.com", "https://example.com", "a..com", "-a.com", "example.com..", "198.51.100.1"} {
		if _, e := NormalizeDomain(s); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestDecisionTable(t *testing.T) {
	c := lab(t)
	s := healthy(t, c)
	for _, tc := range []struct{ name, source, dst, domain, outcome, policy, member string }{
		{"suffix", "192.0.2.20", "", "api.ai.example.com", "select_egress", "ai-to-us", "us-wg-01"},
		{"exact", "192.0.2.20", "", "login.ai.example.com", "select_egress", "ai-to-us", "us-wg-01"},
		{"boundary", "192.0.2.20", "", "notai.example.com", "preserve_existing_behavior", "default-preserve", "existing-default"},
		{"excluded", "192.0.2.20", "", "ads.ai.example.com", "preserve_existing_behavior", "default-preserve", "existing-default"},
		{"excluded_child", "192.0.2.20", "", "x.ads.ai.example.com", "preserve_existing_behavior", "default-preserve", "existing-default"},
		{"override", "192.0.2.10", "", "ai.example.com", "preserve_existing_behavior", "client-override", "existing-default"},
		{"static", "192.0.2.20", "198.51.100.9", "", "select_egress", "ai-to-us", "us-wg-01"},
		{"static_excluded_name", "192.0.2.20", "198.51.100.9", "ads.ai.example.com", "select_egress", "ai-to-us", "us-wg-01"},
		{"idna", "192.0.2.20", "", "www.例子.测试", "select_egress", "ai-to-us", "us-wg-01"},
		{"ipv6", "2001:db8:46::20", "2001:db8:100::2", "", "select_egress", "ai-to-us", "us-wg-01"},
		{"carrier_delegation", "192.0.2.20", "203.0.113.1", "", "delegate_dwsplit", "domestic-label", "existing-domestic"},
		{"lpm_specific_jp", "192.0.2.20", "203.0.113.200", "", "preserve_existing_behavior", "default-preserve", "existing-default"},
		{"outside_scope", "192.0.3.20", "198.51.100.9", "", "preserve_existing_behavior", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, e := Explain(c, Query{SourceIP: tc.source, DestinationIP: tc.dst, Domain: tc.domain}, s)
			if e != nil || d.Outcome != tc.outcome || d.Policy != tc.policy || d.Egress != tc.member {
				t.Fatalf("decision: %+v, %v", d, e)
			}
		})
	}
}

func TestHealthAndFamilyFailure(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		mutate     func(*Config, *HealthSnapshot)
	}{
		{"all_down", "", func(_ *Config, s *HealthSnapshot) {
			for i := range s.Members {
				s.Members[i].State = "down"
			}
		}},
		{"primary_down", "us-wg-02", func(_ *Config, s *HealthSnapshot) { s.Members[0].State = "down" }},
		{"primary_disabled", "us-wg-02", func(c *Config, _ *HealthSnapshot) { egress(c, "us-wg-01").Enabled = false }},
		{"primary_stale", "us-wg-02", func(_ *Config, s *HealthSnapshot) { s.Members[0].ObservedAt = "2026-10-16T09:59:00+08:00" }},
		{"future_health", "us-wg-02", func(_ *Config, s *HealthSnapshot) { s.Members[0].ObservedAt = "2026-10-16T11:00:00+08:00" }},
		{"unknown_health", "us-wg-02", func(_ *Config, s *HealthSnapshot) { s.Members[0].State = "unknown" }},
		{"recovering_health", "us-wg-02", func(_ *Config, s *HealthSnapshot) { s.Members[0].State = "recovering" }},
		{"ipv6_absent", "", func(c *Config, _ *HealthSnapshot) {
			egress(c, "us-wg-01").AddressFamilies = []string{"ipv4"}
			egress(c, "us-wg-02").AddressFamilies = []string{"ipv4"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := lab(t)
			s := healthy(t, c)
			tc.mutate(c, s)
			d, e := Explain(c, Query{SourceIP: "2001:db8:46::20", Domain: "ai.example.com"}, s)
			if e != nil || d.Egress != tc.want || tc.want == "" && d.Outcome != "block" {
				t.Fatalf("decision: %+v, %v", d, e)
			}
		})
	}
	c := lab(t)
	d, e := Explain(c, Query{SourceIP: "192.0.2.20", Domain: "ai.example.com"}, nil)
	if e != nil || d.Outcome != "block" {
		t.Fatalf("unknown health: %+v %v", d, e)
	}
}

func TestUnavailableInputsAndDraft(t *testing.T) {
	c, e := Load("../../examples/draft.yaml")
	if e != nil {
		t.Fatal(e)
	}
	p, r := Compile(c)
	if !r.Valid || p.CanApply || !hasCode(p.Blockers, "source_unresolved") || !hasCode(p.Blockers, "resource_lease_missing") {
		t.Fatalf("draft: %+v %+v", p, r)
	}
	d, e := Explain(c, Query{SourceIP: "192.0.2.20", Domain: "chatgpt.com"}, nil)
	if e != nil || d.Outcome != "indeterminate" {
		t.Fatalf("unresolved source: %+v %v", d, e)
	}
	c = lab(t)
	c.DataSets = nil
	d, e = Explain(c, Query{SourceIP: "192.0.2.20", DestinationIP: "203.0.113.1"}, nil)
	if e != nil || d.Outcome != "indeterminate" {
		t.Fatalf("missing data: %+v %v", d, e)
	}
	for _, q := range []Query{{SourceIP: "bad", Domain: "ai.example.com"}, {SourceIP: "192.0.2.20"}, {SourceIP: "192.0.2.20", DestinationIP: "2001:db8::1"}, {SourceIP: "192.0.2.20", Domain: "ai.example.com", AddressFamily: "ipv6"}} {
		if _, e := Explain(c, q, nil); e == nil {
			t.Fatalf("bad query accepted: %+v", q)
		}
	}
}

func TestConflictUsesFamilyAndNotFileOrder(t *testing.T) {
	c := lab(t)
	a := rule(c, "ai-to-us")
	b := rule(c, "default-preserve")
	b.Priority = a.Priority
	b.Match.AddressFamilies = []string{"ipv6"}
	a.Match.AddressFamilies = []string{"ipv4"}
	if r := Validate(c); !r.Valid {
		t.Fatalf("disjoint families conflict: %+v", r)
	}
	b = rule(c, "default-preserve")
	b.Match.AddressFamilies = []string{"ipv4"}
	b.Match.SourceScope = "unresolved"
	c.SourceScopes = append(c.SourceScopes, SourceScope{ID: "unresolved", IPv6CIDRs: []string{"2001:db8:999::/64"}})
	if r := Validate(c); r.Valid || !hasCode(r.Diagnostics, "policy_conflict") {
		t.Fatalf("unknown IPv4 scope must conflict: %+v", r)
	}
}

func TestPartialScopeCannotHideUnknownRanges(t *testing.T) {
	c := lab(t)
	c.SourceScopes = append(c.SourceScopes, SourceScope{ID: "unknown-vlan", VLANIDs: []int{87}})
	for i := range c.SourceScopes {
		if c.SourceScopes[i].ID == "all-managed" {
			c.SourceScopes[i].Includes = append(c.SourceScopes[i].Includes, "unknown-vlan")
		}
	}
	p, r := Compile(c)
	if !r.Valid || !hasCode(p.Blockers, "source_unresolved") {
		t.Fatalf("partial scope: %+v %+v", p, r)
	}
	d, e := Explain(c, Query{SourceIP: "192.0.3.20", Domain: "ai.example.com"}, nil)
	if e != nil || d.Outcome != "indeterminate" {
		t.Fatalf("partial outside known scope: %+v %v", d, e)
	}
	d, e = Explain(c, Query{SourceIP: "192.0.2.20", Domain: "ai.example.com"}, nil)
	if e != nil || d.Outcome != "block" {
		t.Fatalf("known scope member: %+v %v", d, e)
	}
}

func TestCompileDeterminismAndDiff(t *testing.T) {
	c := lab(t)
	a, r := Compile(c)
	if !r.Valid {
		t.Fatal(r)
	}
	slices.Reverse(c.Nodes)
	slices.Reverse(c.Policies)
	slices.Reverse(c.EgressGroups)
	slices.Reverse(c.Applications)
	slices.Reverse(c.SourceScopes)
	slices.Reverse(c.DataSets[0].Entries)
	for i := range c.EgressGroups {
		slices.Reverse(c.EgressGroups[i].Members)
	}
	b, r := Compile(c)
	if !r.Valid || a.Digest != b.Digest || len(Diff(a, b).Changes) != 0 {
		t.Fatalf("unstable: %s %s %+v", a.Digest, b.Digest, r)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	encoded, _ := json.MarshalIndent(a, "", "  ")
	if e := os.WriteFile(path, encoded, 0600); e != nil {
		t.Fatal(e)
	}
	loaded, e := LoadPlan(path)
	if e != nil || loaded.Digest != a.Digest {
		t.Fatalf("load: %+v %v", loaded, e)
	}
	c.Metadata.Version = "demo-v2"
	rule(c, "ai-to-us").Priority = 350
	changed, r := Compile(c)
	if !r.Valid {
		t.Fatal(r)
	}
	diff := Diff(a, changed)
	if len(diff.Changes) != 1 || diff.Changes[0].Kind != "policy_rule" || diff.Changes[0].Operation != "update" {
		t.Fatalf("unexpected diff: %+v", diff)
	}
	encoded = []byte(strings.Replace(string(encoded), "demo-v1", "tampered", 1))
	_ = os.WriteFile(path, encoded, 0600)
	if _, e = LoadPlan(path); e == nil {
		t.Fatal("tampered plan accepted")
	}
}

func TestHealthValidation(t *testing.T) {
	for _, mutate := range []func(*HealthSnapshot){func(s *HealthSnapshot) { s.Members[0].Egress = "unknown" }, func(s *HealthSnapshot) { s.Members = append(s.Members, s.Members[0]) }, func(s *HealthSnapshot) { s.Members[0].ObservedAt = "bad" }, func(s *HealthSnapshot) { s.MaxAgeSeconds = 0 }} {
		c := lab(t)
		s := healthy(t, c)
		mutate(s)
		if ValidateHealth(s, c) == nil {
			t.Fatal("bad health accepted")
		}
	}
}

func FuzzDecodeStrict(f *testing.F) {
	b, _ := os.ReadFile("../../examples/lab.yaml")
	f.Add(b)
	f.Add([]byte("{}"))
	f.Add([]byte("a: &x [*x]"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var c Config
		if DecodeStrict(b, &c) == nil {
			r := Validate(&c)
			if r.Valid {
				Compile(&c)
			}
		}
	})
}
