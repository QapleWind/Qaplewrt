package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

type HealthSnapshot struct {
	SchemaVersion int            `yaml:"schema_version" json:"schema_version"`
	EvaluatedAt   string         `yaml:"evaluated_at" json:"evaluated_at"`
	MaxAgeSeconds int            `yaml:"max_age_seconds" json:"max_age_seconds"`
	Members       []MemberHealth `yaml:"members" json:"members"`
}
type MemberHealth struct {
	Egress     string `yaml:"egress" json:"egress"`
	State      string `yaml:"state" json:"state"`
	ObservedAt string `yaml:"observed_at" json:"observed_at"`
	Reason     string `yaml:"reason" json:"reason"`
}

func LoadHealth(path string, c *Config) (*HealthSnapshot, error) {
	b, err := ReadLocal(path)
	if err != nil {
		return nil, err
	}
	var s HealthSnapshot
	if err = DecodeStrict(b, &s); err != nil {
		return nil, err
	}
	if err = ValidateHealth(&s, c); err != nil {
		return nil, err
	}
	return &s, nil
}
func ValidateHealth(s *HealthSnapshot, c *Config) error {
	if s.SchemaVersion != 1 || s.MaxAgeSeconds < 1 || s.MaxAgeSeconds > 86400 {
		return fmt.Errorf("health requires schema_version=1 and max_age_seconds=1..86400")
	}
	if _, err := time.Parse(time.RFC3339, s.EvaluatedAt); err != nil {
		return fmt.Errorf("health evaluated_at: %w", err)
	}
	seen := map[string]bool{}
	for _, m := range s.Members {
		if !slices.ContainsFunc(c.Egresses, func(e Egress) bool { return e.ID == m.Egress }) || seen[m.Egress] {
			return fmt.Errorf("unknown/duplicate health member %s", m.Egress)
		}
		seen[m.Egress] = true
		if !slices.Contains([]string{"unknown", "healthy", "degraded", "down", "recovering"}, m.State) {
			return fmt.Errorf("invalid health state %s", m.State)
		}
		if _, err := time.Parse(time.RFC3339, m.ObservedAt); err != nil {
			return fmt.Errorf("health observed_at: %w", err)
		}
	}
	return nil
}
func healthState(snapshot *HealthSnapshot, id string) string {
	if snapshot == nil {
		return "unknown"
	}
	at, _ := time.Parse(time.RFC3339, snapshot.EvaluatedAt)
	for _, m := range snapshot.Members {
		if m.Egress == id {
			observed, _ := time.Parse(time.RFC3339, m.ObservedAt)
			age := at.Sub(observed)
			if age < 0 || age > time.Duration(snapshot.MaxAgeSeconds)*time.Second {
				return "unknown"
			}
			return m.State
		}
	}
	return "unknown"
}

type Query struct {
	SourceIP      string `yaml:"source_ip" json:"source_ip"`
	DestinationIP string `yaml:"destination_ip" json:"destination_ip"`
	Domain        string `yaml:"domain" json:"domain"`
	AddressFamily string `yaml:"address_family" json:"address_family"`
}
type Evidence struct {
	Application string `json:"application,omitempty"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	Source      string `json:"source,omitempty"`
	Version     string `json:"version,omitempty"`
	Confidence  string `json:"confidence"`
}
type Trace struct {
	Policy   string `json:"policy"`
	Priority int    `json:"priority"`
	Result   string `json:"result"`
	Reason   string `json:"reason"`
}
type Candidate struct {
	Egress   string `json:"egress"`
	Priority int    `json:"priority"`
	State    string `json:"state"`
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason"`
}
type Decision struct {
	Mode           string          `json:"mode"`
	ConfigVersion  string          `json:"config_version"`
	Query          Query           `json:"query"`
	Outcome        string          `json:"outcome"`
	SourceScope    string          `json:"source_scope,omitempty"`
	Policy         string          `json:"policy,omitempty"`
	Priority       int             `json:"priority,omitempty"`
	EgressGroup    string          `json:"egress_group,omitempty"`
	Egress         string          `json:"egress,omitempty"`
	Underlay       string          `json:"underlay,omitempty"`
	FailAction     string          `json:"fail_action,omitempty"`
	Evidence       []Evidence      `json:"evidence"`
	Trace          []Trace         `json:"trace"`
	Candidates     []Candidate     `json:"candidates"`
	HealthSnapshot *HealthSnapshot `json:"health_snapshot"`
	Limitations    []string        `json:"limitations"`
}

func Explain(c *Config, q Query, snapshot *HealthSnapshot) (Decision, error) {
	d := Decision{Mode: "offline_simulation", ConfigVersion: c.Metadata.Version, Query: q, Outcome: "preserve_existing_behavior", Evidence: []Evidence{}, Trace: []Trace{}, Candidates: []Candidate{}, HealthSnapshot: snapshot,
		Limitations: []string{"模拟结果未由设备、连接或出口观测验证；不改变防火墙访问权限。", "域名由调用方提供，未执行 DNS 查询，也不证明目标 IP 与该域名有关。", "DNS 共享 IP、DoH/DoT、直接 IP 及进程身份不在此解释的识别保证内。", "仅模拟新连接；已有连接的 conntrack、NAT 与 NSS 状态未被读取。"}}
	if r := Validate(c); !r.Valid {
		return d, fmt.Errorf("invalid config: %+v", r.Diagnostics)
	}
	src, err := netip.ParseAddr(q.SourceIP)
	if err != nil || src.Is4In6() || src.Zone() != "" {
		return d, fmt.Errorf("source must be a valid IPv4/IPv6 address without zone")
	}
	var dst netip.Addr
	if q.DestinationIP != "" {
		dst, err = netip.ParseAddr(q.DestinationIP)
		if err != nil || dst.Is4In6() || dst.Zone() != "" {
			return d, fmt.Errorf("invalid destination IP")
		}
	}
	if q.Domain != "" {
		q.Domain, err = NormalizeDomain(q.Domain)
		if err != nil {
			return d, err
		}
	}
	if !dst.IsValid() && q.Domain == "" {
		return d, fmt.Errorf("destination IP or domain is required")
	}
	if q.AddressFamily == "" {
		if dst.Is6() || (!dst.IsValid() && src.Is6()) {
			q.AddressFamily = "ipv6"
		} else {
			q.AddressFamily = "ipv4"
		}
	}
	if q.AddressFamily != "ipv4" && q.AddressFamily != "ipv6" {
		return d, fmt.Errorf("address family must be ipv4 or ipv6")
	}
	if (q.AddressFamily == "ipv4") != src.Is4() || dst.IsValid() && dst.Is4() != src.Is4() {
		return d, fmt.Errorf("source, destination and address family must agree")
	}
	q.SourceIP = src.String()
	if dst.IsValid() {
		q.DestinationIP = dst.String()
	}
	d.Query = q
	if snapshot != nil {
		if err := ValidateHealth(snapshot, c); err != nil {
			return d, err
		}
	}
	scopes := map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = s
	}
	for _, p := range c.Policies {
		if !p.Enabled {
			continue
		}
		trace := Trace{Policy: p.ID, Priority: p.Priority, Result: "no_match"}
		if !slices.Contains(families(p.Match.AddressFamilies), q.AddressFamily) {
			trace.Reason = "address family excluded"
			d.Trace = append(d.Trace, trace)
			continue
		}
		v4, v6, scopeErr := expandScope(scopes, p.Match.SourceScope, map[string]bool{})
		if scopeErr != nil {
			return d, scopeErr
		}
		prefixes := v4
		if q.AddressFamily == "ipv6" {
			prefixes = v6
		}
		sourceMatch := inCIDRs(src, prefixes)
		sourceUnknown := !sourceMatch && !scopeComplete(scopes, p.Match.SourceScope, q.AddressFamily)
		if !sourceUnknown && !sourceMatch {
			trace.Reason = "source IP outside scope"
			d.Trace = append(d.Trace, trace)
			continue
		}
		evidence, targetUnknown := matchTarget(c, p.Match, q, dst)
		if len(evidence) == 0 && !targetUnknown {
			trace.Reason = "no target evidence matched"
			d.Trace = append(d.Trace, trace)
			continue
		}
		if sourceUnknown || len(evidence) == 0 && targetUnknown {
			trace.Result = "indeterminate"
			trace.Reason = "source prefixes or classification data unavailable; a lower-priority result cannot be asserted"
			d.Trace = append(d.Trace, trace)
			d.Outcome = "indeterminate"
			d.Policy = p.ID
			d.Priority = p.Priority
			d.SourceScope = p.Match.SourceScope
			return d, nil
		}
		trace.Result = "selected"
		trace.Reason = "source and destination evidence matched terminal policy"
		d.Trace = append(d.Trace, trace)
		d.Policy = p.ID
		d.Priority = p.Priority
		d.SourceScope = p.Match.SourceScope
		d.EgressGroup = p.Action.EgressGroup
		d.Evidence = evidence
		for _, g := range c.EgressGroups {
			if g.ID == d.EgressGroup {
				chooseEgress(c, g, q.AddressFamily, snapshot, &d)
				return d, nil
			}
		}
		return d, fmt.Errorf("unknown egress group")
	}
	return d, nil
}

func inCIDRs(addr netip.Addr, cidrs []string) bool {
	if !addr.IsValid() {
		return false
	}
	for _, s := range cidrs {
		if prefix(s).Contains(addr) {
			return true
		}
	}
	return false
}
func excluded(domain string, ds []string) bool {
	for _, s := range ds {
		if domainWithin(domain, s) {
			return true
		}
	}
	return false
}

func lookupData(c *Config, dst netip.Addr) (DataEntry, *DataSet) {
	best := -1
	var entry DataEntry
	var dataset *DataSet
	if !dst.IsValid() {
		return entry, nil
	}
	for i := range c.DataSets {
		for _, e := range c.DataSets[i].Entries {
			p := prefix(e.CIDR)
			if p.Contains(dst) && p.Bits() > best {
				best = p.Bits()
				entry = e
				dataset = &c.DataSets[i]
			}
		}
	}
	return entry, dataset
}
func matchTarget(c *Config, m Match, q Query, dst netip.Addr) ([]Evidence, bool) {
	result := []Evidence{}
	unknown := false
	if m.AnyDestination {
		return []Evidence{{Kind: "any_destination", Value: "*", Confidence: "explicit_policy"}}, false
	}
	entry, data := lookupData(c, dst)
	add := func(app, kind, value, source, version, confidence string) {
		result = append(result, Evidence{app, kind, value, source, version, confidence})
	}
	for _, app := range c.Applications {
		if !slices.Contains(m.Applications, app.ID) {
			continue
		}
		if q.Domain != "" && !excluded(q.Domain, app.Domains.Exclude) {
			for _, d := range app.Domains.Exact {
				if d == q.Domain {
					add(app.ID, "domain_exact", d, app.Source, c.Metadata.Version, "user_supplied_domain")
				}
			}
			for _, d := range app.Domains.Suffix {
				if domainWithin(q.Domain, d) {
					add(app.ID, "domain_suffix", d, app.Source, c.Metadata.Version, "user_supplied_domain")
				}
			}
		}
		for _, p := range append(slices.Clone(app.IPv4CIDRs), app.IPv6CIDRs...) {
			if inCIDRs(dst, []string{p}) {
				add(app.ID, "application_cidr", p, app.Source, c.Metadata.Version, "static_target_membership")
			}
		}
		if data != nil && entry.ASN != 0 && slices.Contains(app.ASNs, entry.ASN) {
			add(app.ID, "application_asn", fmt.Sprint(entry.ASN), data.Source, data.Version, "broad_asn_membership")
		}
		if len(app.ASNs) > 0 && len(c.DataSets) == 0 {
			unknown = true
		}
	}
	for _, p := range append(slices.Clone(m.IPv4CIDRs), m.IPv6CIDRs...) {
		if inCIDRs(dst, []string{p}) {
			add("", "destination_cidr", p, "config", c.Metadata.Version, "static_target_membership")
		}
	}
	if data != nil {
		if entry.ASN != 0 && slices.Contains(m.ASNs, entry.ASN) {
			add("", "asn", fmt.Sprint(entry.ASN), data.Source, data.Version, "offline_dataset")
		}
		if entry.Region != "" && slices.Contains(m.Regions, entry.Region) {
			add("", "region", entry.Region, data.Source, data.Version, "offline_dataset_label")
		}
		if entry.Carrier != "" && slices.Contains(m.Carriers, entry.Carrier) {
			add("", "carrier", entry.Carrier, data.Source, data.Version, "offline_dataset_label")
		}
	}
	if len(m.ASNs)+len(m.Regions)+len(m.Carriers) > 0 && len(c.DataSets) == 0 {
		unknown = true
	}
	return result, unknown
}
func chooseEgress(c *Config, g EgressGroup, family string, s *HealthSnapshot, d *Decision) {
	d.FailAction = g.FailAction
	for _, m := range g.Members {
		var e Egress
		for _, x := range c.Egresses {
			if x.ID == m.Egress {
				e = x
				break
			}
		}
		candidate := Candidate{Egress: e.ID, Priority: m.Priority, State: healthState(s, e.ID)}
		if g.Selector == "manual" && e.ID != g.Selected {
			candidate.Reason = "not the explicitly selected manual member"
		} else if e.Type == "block" {
			candidate.State = "explicit_block"
			candidate.Reason = "explicit reject target"
			candidate.Eligible = true
		} else if e.Type == "legacy_default" || e.Type == "delegated" {
			candidate.State = "external_owner"
			candidate.Eligible = true
			candidate.Reason = "preserve/delegate existing execution; no external health claim"
		} else if !e.Enabled {
			candidate.Reason = "disabled member"
		} else if !slices.Contains(e.AddressFamilies, family) {
			candidate.Reason = "address family unsupported or undeclared"
		} else if candidate.State != "healthy" {
			candidate.Reason = "only fresh healthy snapshots are eligible"
		} else if (e.Interface == "" && e.Type != "software") || e.Underlay == "" {
			candidate.Reason = "interface/underlay missing"
		} else {
			for _, u := range c.Underlays {
				if u.ID == e.Underlay && u.Interface != "" {
					candidate.Eligible = true
				}
			}
			if candidate.Eligible {
				candidate.Reason = "eligible in supplied offline snapshot"
			} else {
				candidate.Reason = "underlay interface missing"
			}
		}
		d.Candidates = append(d.Candidates, candidate)
		if d.Egress == "" && candidate.Eligible {
			d.Egress = e.ID
			d.Underlay = e.Underlay
			d.Outcome = "select_egress"
			if e.Type == "block" {
				d.Outcome = "block"
			}
			if e.Type == "delegated" {
				d.Outcome = "delegate_dwsplit"
			}
			if e.Type == "legacy_default" {
				d.Outcome = "preserve_existing_behavior"
			}
		}
	}
	if d.Egress == "" {
		switch g.FailAction {
		case "block":
			d.Outcome = "block"
		case "legacy_default":
			d.Outcome = "legacy_default_fallback"
		default:
			d.Outcome = "preserve_existing_behavior"
		}
	}
}

// SelectGroup shares offline member selection with the laboratory executor.
// It performs no DNS, probe or device access.
func SelectGroup(c *Config, id, family string, s *HealthSnapshot) (Decision, error) {
	d := Decision{Mode: "offline_simulation", EgressGroup: id, Candidates: []Candidate{}}
	if r := Validate(c); !r.Valid {
		return d, fmt.Errorf("invalid configuration")
	}
	if family != "ipv4" && family != "ipv6" {
		return d, fmt.Errorf("invalid address family")
	}
	if s != nil {
		if err := ValidateHealth(s, c); err != nil {
			return d, err
		}
	}
	for _, g := range c.EgressGroups {
		if g.ID == id {
			chooseEgress(c, g, family, s, &d)
			return d, nil
		}
	}
	return d, fmt.Errorf("unknown egress group %s", id)
}
