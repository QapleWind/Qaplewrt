package unified

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DomainGroupOption describes an egress group option exposed to the manual domain routing UI.
type DomainGroupOption struct {
	ID            string   `json:"id"`
	ActiveMember  string   `json:"active_member,omitempty"`
	PrimaryMember string   `json:"primary_member,omitempty"`
	Members       []string `json:"members,omitempty"`
}

// DomainRuleItem represents one user-managed domain routing policy in policy.yaml.
type DomainRuleItem struct {
	ID           string   `json:"id"`
	Enabled      bool     `json:"enabled"`
	Priority     int      `json:"priority"`
	MatchType    string   `json:"match_type"` // suffix | exact
	Domains      []string `json:"domains"`
	Exclude      []string `json:"exclude,omitempty"`
	DNSUpstream  string   `json:"dns_upstream"` // auto | remote | domestic
	EgressGroup  string   `json:"egress_group"`
	SourceScopes []string `json:"source_scopes,omitempty"`
	ResolvedIPs  []string `json:"resolved_ips,omitempty"`
}

// DomainRulesView is the JSON payload returned by GET /api/v1/domain-rules.
type DomainRulesView struct {
	DNSRouterEnabled bool                `json:"dns_router_enabled"`
	CNIPSplit        bool                `json:"cn_ip_split"`
	Rules            []DomainRuleItem    `json:"rules"`
	EgressGroups     []DomainGroupOption `json:"egress_groups"`
	SourceScopes     []string            `json:"source_scopes"`
}

// DomainRulesUpdate is the JSON request accepted by PUT /api/v1/domain-rules.
type DomainRulesUpdate struct {
	Rules []DomainRuleItem `json:"rules"`
}

func isManagedDomainPolicy(p Policy) bool {
	return (len(p.Match.Domains.Exact) > 0 || len(p.Match.Domains.Suffix) > 0) &&
		len(p.Match.Applications) == 0 &&
		len(p.Match.CarrierSets) == 0 &&
		len(p.Match.DestCIDRs) == 0 &&
		len(p.Match.Countries) == 0 &&
		len(p.Match.Regions) == 0 &&
		len(p.Match.ASNs) == 0 &&
		len(p.Match.Protocols) == 0 &&
		len(p.Match.SourcePorts) == 0 &&
		len(p.Match.DestPorts) == 0 &&
		len(p.Match.SourceCIDRs) == 0 &&
		len(p.Match.SourceMACs) == 0 &&
		len(p.Match.IIFNames) == 0 &&
		!p.Match.AnyDestination &&
		!p.Action.Block
}

// cleanDomainInput strips scheme, userinfo, path/query/fragment, port, wildcard prefix,
// and trailing dot from a pasted URL or domain, then validates it as a DNS domain name.
func cleanDomainInput(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty domain")
	}
	if idx := strings.Index(s, "://"); idx > 0 {
		scheme := s[:idx]
		validScheme := true
		for i := 0; i < len(scheme); i++ {
			c := scheme[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
				validScheme = false
				break
			}
		}
		if validScheme {
			s = s[idx+3:]
		}
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndexByte(s, '@'); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.Trim(s, ".")
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || strings.ContainsAny(s, " \t\r\n*") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	if _, err := dnsmessage.NewName(s + "."); err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", raw, err)
	}
	return s, nil
}

func patchPoliciesInYAML(rawYAML []byte, policies []Policy) ([]byte, error) {
	return patchTopLevelYAMLKey(rawYAML, "policies", policies)
}

func normalizeDomainList(raw []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		d, err := cleanDomainInput(item)
		if err != nil {
			return nil, err
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func generateDomainPolicyID(firstDomain string, used map[string]bool) string {
	var b strings.Builder
	b.WriteString("dom_")
	for _, r := range firstDomain {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 52 {
			break
		}
	}
	base := b.String()
	if base == "dom_" {
		base = "dom_rule"
	}
	candidate := base
	for n := 2; used[candidate]; n++ {
		suffix := fmt.Sprintf("_%d", n)
		trimBase := base
		if len(trimBase)+len(suffix) > 62 {
			trimBase = trimBase[:62-len(suffix)]
		}
		candidate = trimBase + suffix
	}
	used[candidate] = true
	return candidate
}

// DomainRulesView returns user-managed domain routing rules and available groups/scopes.
func (e *Engine) DomainRulesView() DomainRulesView {
	view := DomainRulesView{
		Rules:        []DomainRuleItem{},
		EgressGroups: []DomainGroupOption{},
		SourceScopes: []string{},
	}
	if e == nil {
		return view
	}

	e.mu.Lock()
	cfg := e.cfg
	dr := e.dnsRouter
	active := map[string]string{}
	for k, v := range e.snap.ActiveMember {
		active[k] = v
	}
	e.mu.Unlock()

	if cfg == nil {
		return view
	}

	view.DNSRouterEnabled = cfg.DNSRouter.Enabled
	view.CNIPSplit = cfg.DNSRouter.CNIPSplit

	resolvedByPolicy := map[string][]string{}
	if dr != nil {
		resolvedByPolicy = dr.ResolvedIPsByPolicy()
	}

	for _, s := range cfg.SourceScopes {
		view.SourceScopes = append(view.SourceScopes, s.ID)
	}
	for _, g := range cfg.EgressGroups {
		primary := ""
		if len(g.Members) > 0 {
			primary = g.Members[0]
		}
		view.EgressGroups = append(view.EgressGroups, DomainGroupOption{
			ID:            g.ID,
			ActiveMember:  active[g.ID],
			PrimaryMember: primary,
			Members:       slices.Clone(g.Members),
		})
	}

	for _, p := range cfg.Policies {
		if !isManagedDomainPolicy(p) {
			continue
		}
		matchType := "suffix"
		var domains []string
		if len(p.Match.Domains.Exact) > 0 && len(p.Match.Domains.Suffix) == 0 {
			matchType = "exact"
			domains = slices.Clone(p.Match.Domains.Exact)
		} else {
			domains = append(slices.Clone(p.Match.Domains.Suffix), p.Match.Domains.Exact...)
		}
		dnsUp := strings.ToLower(strings.TrimSpace(p.Action.DNSUpstream))
		if dnsUp == "" {
			dnsUp = "auto"
		}
		view.Rules = append(view.Rules, DomainRuleItem{
			ID:           p.ID,
			Enabled:      p.Enabled,
			Priority:     p.Priority,
			MatchType:    matchType,
			Domains:      domains,
			Exclude:      slices.Clone(p.Match.Domains.Exclude),
			DNSUpstream:  dnsUp,
			EgressGroup:  p.Action.EgressGroup,
			SourceScopes: slices.Clone(p.Match.SourceScopes),
			ResolvedIPs:  slices.Clone(resolvedByPolicy[p.ID]),
		})
	}
	slices.SortStableFunc(view.Rules, func(a, b DomainRuleItem) int {
		if x := cmp.Compare(a.Priority, b.Priority); x != 0 {
			return x
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return view
}

// SaveDomainRules validates, persists, hot-reloads, and warms up user-managed domain routing rules
// without altering non-domain carrier or default routing policies.
func (e *Engine) SaveDomainRules(ctx context.Context, upd DomainRulesUpdate) (DomainRulesView, EngineStatus, error) {
	e.mu.Lock()
	cfg := e.cfg
	cfgPath := e.cfgPath
	e.mu.Unlock()

	if cfg == nil {
		return DomainRulesView{}, EngineStatus{}, fmt.Errorf("engine config is not initialized")
	}

	validGroups := map[string]bool{}
	for _, g := range cfg.EgressGroups {
		validGroups[g.ID] = true
	}
	validScopes := map[string]bool{}
	defaultScopes := []string{}
	for _, s := range cfg.SourceScopes {
		validScopes[s.ID] = true
		if s.ID == "lan_all" {
			defaultScopes = []string{"lan_all"}
		}
	}
	if len(defaultScopes) == 0 && len(cfg.SourceScopes) > 0 {
		defaultScopes = []string{cfg.SourceScopes[0].ID}
	}

	var nonManaged []Policy
	usedIDs := map[string]bool{}
	for _, p := range cfg.Policies {
		if isManagedDomainPolicy(p) {
			continue
		}
		nonManaged = append(nonManaged, p)
		usedIDs[p.ID] = true
	}

	managed := make([]Policy, 0, len(upd.Rules))
	for idx, r := range upd.Rules {
		domains, err := normalizeDomainList(r.Domains)
		if err != nil {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: %w", idx+1, err)
		}
		if len(domains) == 0 {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: at least one domain is required", idx+1)
		}
		excludes, err := normalizeDomainList(r.Exclude)
		if err != nil {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d exclude: %w", idx+1, err)
		}

		matchType := strings.ToLower(strings.TrimSpace(r.MatchType))
		if matchType == "" {
			matchType = "suffix"
		}
		if matchType != "suffix" && matchType != "exact" {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: invalid match_type %q", idx+1, r.MatchType)
		}

		dnsUp := strings.ToLower(strings.TrimSpace(r.DNSUpstream))
		if dnsUp == "" {
			dnsUp = "auto"
		}
		if dnsUp != "auto" && dnsUp != "remote" && dnsUp != "domestic" {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: invalid dns_upstream %q", idx+1, r.DNSUpstream)
		}

		group := strings.TrimSpace(r.EgressGroup)
		if !validGroups[group] {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: unknown egress_group %q", idx+1, r.EgressGroup)
		}

		scopes := make([]string, 0, len(r.SourceScopes))
		seenScope := map[string]bool{}
		for _, sid := range r.SourceScopes {
			sid = strings.TrimSpace(sid)
			if sid == "" {
				continue
			}
			if !validScopes[sid] {
				return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: unknown source_scope %q", idx+1, sid)
			}
			if !seenScope[sid] {
				seenScope[sid] = true
				scopes = append(scopes, sid)
			}
		}
		if len(scopes) == 0 && len(defaultScopes) > 0 {
			scopes = slices.Clone(defaultScopes)
		}

		prio := r.Priority
		if prio <= 0 {
			prio = 100 + idx
		}

		pid := strings.TrimSpace(r.ID)
		if pid == "" {
			pid = generateDomainPolicyID(domains[0], usedIDs)
		} else {
			if !idPattern.MatchString(pid) {
				return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: invalid id %q", idx+1, r.ID)
			}
			if usedIDs[pid] {
				return DomainRulesView{}, EngineStatus{}, fmt.Errorf("rule %d: duplicate or conflicting policy id %q", idx+1, pid)
			}
			usedIDs[pid] = true
		}

		var dm DomainMatch
		dm.Exclude = excludes
		if matchType == "exact" {
			dm.Exact = domains
		} else {
			dm.Suffix = domains
		}

		act := PolicyAction{EgressGroup: group}
		if dnsUp != "auto" {
			act.DNSUpstream = dnsUp
		}
		managed = append(managed, Policy{
			ID:       pid,
			Enabled:  r.Enabled,
			Priority: prio,
			Match: PolicyMatch{
				SourceScopes: scopes,
				Domains:      dm,
			},
			Action: act,
		})
	}

	nextPolicies := make([]Policy, 0, len(managed)+len(nonManaged))
	nextPolicies = append(nextPolicies, managed...)
	nextPolicies = append(nextPolicies, nonManaged...)

	rawYAML, err := e.ReadConfigYAML()
	if err != nil {
		return DomainRulesView{}, EngineStatus{}, fmt.Errorf("read current config: %w", err)
	}
	patchedYAML, err := patchPoliciesInYAML(rawYAML, nextPolicies)
	if err != nil {
		return DomainRulesView{}, EngineStatus{}, err
	}
	if _, err := ParseYAML(patchedYAML); err != nil {
		return DomainRulesView{}, EngineStatus{}, err
	}
	if cfgPath != "" {
		if err := atomicWriteFile(cfgPath, patchedYAML, 0644); err != nil {
			return DomainRulesView{}, EngineStatus{}, fmt.Errorf("write config: %w", err)
		}
	}
	if err := e.ReloadConfig(ctx, patchedYAML); err != nil {
		return DomainRulesView{}, EngineStatus{}, err
	}

	e.mu.Lock()
	running := e.running
	dr := e.dnsRouter
	dnsEnabled := e.cfg != nil && e.cfg.DNSRouter.Enabled
	e.mu.Unlock()
	if running && dnsEnabled && dr != nil {
		wCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		dr.WarmupPolicies(wCtx)
		cancel()
	}

	return e.DomainRulesView(), e.Status(), nil
}
