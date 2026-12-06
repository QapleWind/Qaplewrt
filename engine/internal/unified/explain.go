package unified

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ExplainQuery describes a simulated or real packet/flow for multi-dimensional routing diagnosis.
type ExplainQuery struct {
	IIFName    string `json:"iifname,omitempty"`
	SourceIP   string `json:"source_ip,omitempty"`
	SourceMAC  string `json:"source_mac,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	SourcePort int    `json:"source_port,omitempty"`
	DestPort   int    `json:"dest_port,omitempty"`
	DestIP     string `json:"dest_ip,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Country    string `json:"country,omitempty"`
	Region     string `json:"region,omitempty"`
	ASN        uint32 `json:"asn,omitempty"`
	CarrierSet string `json:"carrier_set,omitempty"`
}

// GeoLookupResult shows resolved country/region/ASN metadata used during Explain.
type GeoLookupResult struct {
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
	Carrier string `json:"carrier,omitempty"`
}

// PolicyTrace explains why a single policy matched or failed to match during Explain.
type PolicyTrace struct {
	PolicyID string `json:"policy_id"`
	Priority int    `json:"priority"`
	Matched  bool   `json:"matched"`
	Reason   string `json:"reason"`
}

// ExplainResult reports the full routing verdict for ExplainQuery.
type ExplainResult struct {
	Query                  ExplainQuery     `json:"query"`
	Matched                bool             `json:"matched"`
	MatchedPolicyID        string           `json:"matched_policy_id,omitempty"`
	Action                 string           `json:"action"` // route | block | main_fallback | unmatched
	EgressGroup            string           `json:"egress_group,omitempty"`
	SelectedEgress         string           `json:"selected_egress,omitempty"`
	SelectedEgressType     string           `json:"selected_egress_type,omitempty"`
	SelectedTier           string           `json:"selected_tier,omitempty"`
	FailoverChain          []string         `json:"failover_chain,omitempty"`
	BlockedAirportFallback bool             `json:"blocked_airport_fallback,omitempty"`
	DNSUpstreamHint        string           `json:"dns_upstream_hint,omitempty"`
	Offload                bool             `json:"offload"`
	TProxyPort             int              `json:"tproxy_port,omitempty"`
	MatchedDimensions      []string         `json:"matched_dimensions,omitempty"`
	EvaluatedPolicies      []PolicyTrace    `json:"evaluated_policies,omitempty"`
	ResolvedGeo            *GeoLookupResult `json:"resolved_geo,omitempty"`
	Reason                 string           `json:"reason,omitempty"`
}

// ExplainState holds live or loaded datasets needed to evaluate ExplainQuery accurately.
type ExplainState struct {
	Geo           *GeoIndex
	CarrierCIDRs  map[string][]netip.Prefix
	ActiveMembers map[string]string
}

// LoadCarrierPrefixesFromDir parses local carrier list files in cfg.Runtime.DataDir into netip.Prefix slices.
func LoadCarrierPrefixesFromDir(cfg *Config) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	if cfg == nil {
		return out
	}
	for name, src := range cfg.CarrierLists.Sources {
		path := filepath.Join(cfg.Runtime.DataDir, src.File)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		cidrs, err := ValidateCIDRList(raw, cfg.CarrierLists.RejectPrefixShorterThan, 0, 1.0)
		if err != nil {
			continue
		}
		var prefs []netip.Prefix
		for _, c := range cidrs {
			if p, err := netip.ParsePrefix(c); err == nil {
				prefs = append(prefs, p)
			}
		}
		out[name] = prefs
	}
	return out
}

// Explain evaluates cfg's ordered multi-dimensional policies and egress failover state against q.
func Explain(cfg *Config, st ExplainState, q ExplainQuery) ExplainResult {
	res := ExplainResult{
		Query:           q,
		Action:          "main_fallback",
		DNSUpstreamHint: "domestic",
	}

	var srcIP, dstIP netip.Addr
	if q.SourceIP != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(q.SourceIP)); err == nil {
			srcIP = a.Unmap()
		}
	}
	if q.DestIP != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(q.DestIP)); err == nil {
			dstIP = a.Unmap()
		}
	}

	resolvedCC := NormalizeCountryCode(q.Country)
	resolvedReg := NormalizeRegionCode(q.Region)
	resolvedASN := q.ASN
	if dstIP.IsValid() && st.Geo != nil {
		cc, reg, asn := st.Geo.Lookup(dstIP)
		if resolvedCC == "" {
			resolvedCC = cc
		}
		if resolvedReg == "" {
			resolvedReg = reg
		}
		if resolvedASN == 0 {
			resolvedASN = asn
		}
	}
	if resolvedReg == "" && resolvedCC != "" {
		resolvedReg = RegionForCountry(resolvedCC)
	}

	resolvedCarrier := strings.TrimSpace(q.CarrierSet)
	if resolvedCarrier == "" && dstIP.IsValid() {
		for _, name := range sortedKeys(st.CarrierCIDRs) {
			for _, p := range st.CarrierCIDRs[name] {
				if p.Contains(dstIP) {
					resolvedCarrier = name
					break
				}
			}
			if resolvedCarrier != "" {
				break
			}
		}
	}

	res.ResolvedGeo = &GeoLookupResult{
		Country: resolvedCC,
		Region:  resolvedReg,
		ASN:     resolvedASN,
		Carrier: resolvedCarrier,
	}

	// Build lookup tables.
	scopes := map[string]SourceScope{}
	for _, s := range cfg.SourceScopes {
		scopes[s.ID] = s
	}
	apps := map[string]Application{}
	for _, a := range cfg.Applications {
		apps[a.ID] = a
	}
	groups := map[string]EgressGroup{}
	for _, g := range cfg.EgressGroups {
		groups[g.ID] = g
	}
	egresses := map[string]Egress{}
	for _, e := range cfg.Egresses {
		egresses[e.ID] = e
	}

	if q.Domain != "" {
		dr := NewDNSRouter(cfg, nil)
		_, remote := dr.SelectUpstreams(q.Domain, srcIP)
		if remote {
			res.DNSUpstreamHint = "remote"
		}
	}

	policies := slices.Clone(cfg.Policies)
	slices.SortStableFunc(policies, func(a, b Policy) int {
		if x := cmp.Compare(a.Priority, b.Priority); x != 0 {
			return x
		}
		return cmp.Compare(a.ID, b.ID)
	})

	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		matched, dims, reason := matchPolicyForExplain(p, scopes, apps, st, q, srcIP, dstIP, resolvedCC, resolvedReg, resolvedASN, resolvedCarrier)
		res.EvaluatedPolicies = append(res.EvaluatedPolicies, PolicyTrace{
			PolicyID: p.ID,
			Priority: p.Priority,
			Matched:  matched,
			Reason:   reason,
		})
		if !matched {
			continue
		}

		res.Matched = true
		res.MatchedPolicyID = p.ID
		res.MatchedDimensions = dims

		if p.Action.Block {
			res.Action = "block"
			res.Reason = "matched block policy " + p.ID
			return res
		}

		g := groups[p.Action.EgressGroup]
		res.EgressGroup = g.ID
		res.FailoverChain = slices.Clone(g.Members)

		var activeID string
		if st.ActiveMembers != nil {
			activeID = st.ActiveMembers[g.ID]
			if activeID == "" && g.AllowAirportFallback != nil && !*g.AllowAirportFallback {
				for _, mid := range g.Members {
					if egresses[mid].Tier == "airport_fallback" || egresses[mid].Type == "airport_group" {
						res.BlockedAirportFallback = true
						break
					}
				}
			}
		} else if len(g.Members) > 0 {
			// Offline config evaluation: pick first permitted member.
			for _, mid := range g.Members {
				eg := egresses[mid]
				if g.AllowAirportFallback != nil && !*g.AllowAirportFallback && (eg.Tier == "airport_fallback" || eg.Type == "airport_group") {
					res.BlockedAirportFallback = true
					continue
				}
				activeID = mid
				break
			}
		}
		if activeID != "" && g.AllowAirportFallback != nil && !*g.AllowAirportFallback && (egresses[activeID].Tier == "airport_fallback" || egresses[activeID].Type == "airport_group") {
			activeID = ""
			res.BlockedAirportFallback = true
		}

		if activeID == "" {
			res.Action = "block"
			if res.BlockedAirportFallback {
				res.Reason = fmt.Sprintf("all non-airport members of %s are down and allow_airport_fallback=false", g.ID)
			} else {
				res.Reason = fmt.Sprintf("all members of %s are down", g.ID)
			}
			return res
		}

		active := egresses[activeID]
		res.Action = "route"
		res.SelectedEgress = active.ID
		res.SelectedEgressType = active.Type
		res.SelectedTier = active.Tier
		res.TProxyPort = active.TProxyPort
		allowOffload := active.Offload
		if p.Action.Offload != nil {
			allowOffload = *p.Action.Offload
		}
		if active.Type == "tun" || active.Type == "proxy_tproxy" || active.Type == "airport_group" {
			allowOffload = false
		}
		res.Offload = allowOffload && cfg.Runtime.OffloadFlowtable.Enabled
		res.Reason = fmt.Sprintf("matched policy %s -> group %s -> egress %s (%s)", p.ID, g.ID, active.ID, active.Type)
		return res
	}

	res.Reason = "no enabled policy matched; routed via kernel main table"
	return res
}

func matchPolicyForExplain(
	p Policy,
	scopes map[string]SourceScope,
	apps map[string]Application,
	st ExplainState,
	q ExplainQuery,
	srcIP, dstIP netip.Addr,
	resolvedCC, resolvedReg string,
	resolvedASN uint32,
	resolvedCarrier string,
) (bool, []string, string) {
	m := p.Match
	var dims []string

	// 1. Exclude guards first.
	if srcIP.IsValid() && len(m.Exclude.SourceCIDRs) > 0 {
		for _, raw := range m.Exclude.SourceCIDRs {
			if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Contains(srcIP) {
				return false, nil, "excluded by exclude.source_cidrs"
			}
		}
	}
	if dstIP.IsValid() && len(m.Exclude.DestCIDRs) > 0 {
		for _, raw := range m.Exclude.DestCIDRs {
			if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Contains(dstIP) {
				return false, nil, "excluded by exclude.dest_cidrs"
			}
		}
	}
	if q.DestPort > 0 && len(m.Exclude.DestPorts) > 0 && matchPortList(q.DestPort, m.Exclude.DestPorts) {
		return false, nil, "excluded by exclude.dest_ports"
	}
	if resolvedCC != "" && len(m.Exclude.Countries) > 0 {
		for _, raw := range m.Exclude.Countries {
			if NormalizeCountryCode(raw) == resolvedCC {
				return false, nil, "excluded by exclude.countries"
			}
		}
	}
	if resolvedReg != "" && len(m.Exclude.Regions) > 0 {
		for _, raw := range m.Exclude.Regions {
			if NormalizeRegionCode(raw) == resolvedReg {
				return false, nil, "excluded by exclude.regions"
			}
		}
	}

	// 2. Source dimensions (OR across source_scopes/iifnames/source_cidrs/source_macs if constrained).
	iifs := slices.Clone(m.IIFNames)
	srcCIDRs := slices.Clone(m.SourceCIDRs)
	srcMACs := slices.Clone(m.SourceMACs)
	for _, sid := range m.SourceScopes {
		if exp, err := ExpandSourceScope(scopes, sid, map[string]bool{}); err == nil {
			iifs = append(iifs, exp.IIFNames...)
			srcCIDRs = append(srcCIDRs, exp.SourceCIDRs...)
			srcMACs = append(srcMACs, exp.SourceMACs...)
		}
	}
	iifs = compactStrings(iifs)
	srcCIDRs = compactStrings(srcCIDRs)
	srcMACs = compactStrings(srcMACs)

	if len(iifs) > 0 {
		if q.IIFName == "" || !slices.Contains(iifs, q.IIFName) {
			return false, nil, "iifname mismatch"
		}
		dims = append(dims, "iifname")
	}
	if len(srcCIDRs) > 0 {
		if !srcIP.IsValid() || !ipInCIDRs(srcIP, srcCIDRs) {
			return false, nil, "source_cidr mismatch"
		}
		dims = append(dims, "source_cidr")
	}
	if len(srcMACs) > 0 {
		mac := strings.ToLower(strings.TrimSpace(q.SourceMAC))
		matchedMAC := false
		for _, candidate := range srcMACs {
			if strings.ToLower(candidate) == mac && mac != "" {
				matchedMAC = true
				break
			}
		}
		if !matchedMAC {
			return false, nil, "source_mac mismatch"
		}
		dims = append(dims, "source_mac")
	}

	// 3. Collect explicit L4/Dest + Applications dimensions.
	protos := slices.Clone(m.Protocols)
	dports := slices.Clone(m.DestPorts)
	destCIDRs := slices.Clone(m.DestCIDRs)
	countries := slices.Clone(m.Countries)
	regions := slices.Clone(m.Regions)
	asns := slices.Clone(m.ASNs)
	var domainRules []DomainMatch
	if len(m.Domains.Exact) > 0 || len(m.Domains.Suffix) > 0 {
		domainRules = append(domainRules, m.Domains)
	}
	for _, aid := range m.Applications {
		a, ok := apps[aid]
		if !ok {
			continue
		}
		protos = append(protos, a.Protocols...)
		dports = append(dports, a.DestPorts...)
		destCIDRs = append(destCIDRs, a.DestCIDRs...)
		countries = append(countries, a.Countries...)
		regions = append(regions, a.Regions...)
		asns = append(asns, a.ASNs...)
		if len(a.Domains.Exact) > 0 || len(a.Domains.Suffix) > 0 {
			domainRules = append(domainRules, a.Domains)
		}
	}

	// L4 constraints.
	if len(protos) > 0 {
		if q.Protocol == "" {
			return false, nil, "protocol required by rule"
		}
		matchedProto := false
		for _, pr := range protos {
			if strings.EqualFold(pr, q.Protocol) {
				matchedProto = true
				break
			}
		}
		if !matchedProto {
			return false, nil, "protocol mismatch"
		}
		dims = append(dims, "protocol")
	}
	if len(m.SourcePorts) > 0 {
		if q.SourcePort <= 0 || !matchPortList(q.SourcePort, m.SourcePorts) {
			return false, nil, "source_port mismatch"
		}
		dims = append(dims, "source_port")
	}
	if len(dports) > 0 {
		if q.DestPort <= 0 || !matchPortList(q.DestPort, dports) {
			return false, nil, "dest_port mismatch"
		}
		dims = append(dims, "dest_port")
	}

	// 4. Destination selector dimensions: ANY configured selector group among
	// domain, dest_cidrs, carrier_sets, countries, regions, asns can match.
	hasDestSelectors := len(domainRules) > 0 || len(destCIDRs) > 0 || len(m.CarrierSets) > 0 || len(countries) > 0 || len(regions) > 0 || len(asns) > 0
	if !hasDestSelectors {
		if len(dims) == 0 && m.AnyDestination {
			dims = append(dims, "any_destination")
		}
		return true, dims, "matched"
	}

	destMatched := false
	if q.Domain != "" && len(domainRules) > 0 {
		for _, dm := range domainRules {
			if domainMatchesRule(q.Domain, dm) {
				destMatched = true
				dims = append(dims, "domain")
				break
			}
		}
	}
	if !destMatched && dstIP.IsValid() && len(destCIDRs) > 0 && ipInCIDRs(dstIP, destCIDRs) {
		destMatched = true
		dims = append(dims, "dest_cidr")
	}
	if !destMatched && len(m.CarrierSets) > 0 {
		if resolvedCarrier != "" && slices.Contains(m.CarrierSets, resolvedCarrier) {
			destMatched = true
			dims = append(dims, "carrier_set:"+resolvedCarrier)
		} else if dstIP.IsValid() {
			for _, cs := range m.CarrierSets {
				for _, pfx := range st.CarrierCIDRs[cs] {
					if pfx.Contains(dstIP) {
						destMatched = true
						dims = append(dims, "carrier_set:"+cs)
						break
					}
				}
				if destMatched {
					break
				}
			}
		}
	}
	if !destMatched && resolvedCC != "" && len(countries) > 0 {
		for _, cc := range countries {
			if NormalizeCountryCode(cc) == resolvedCC {
				destMatched = true
				dims = append(dims, "country:"+resolvedCC)
				break
			}
		}
	}
	if !destMatched && resolvedReg != "" && len(regions) > 0 {
		for _, reg := range regions {
			if NormalizeRegionCode(reg) == resolvedReg {
				destMatched = true
				dims = append(dims, "region:"+resolvedReg)
				break
			}
		}
	}
	if !destMatched && resolvedASN != 0 && len(asns) > 0 {
		if slices.Contains(asns, resolvedASN) {
			destMatched = true
			dims = append(dims, fmt.Sprintf("asn:%d", resolvedASN))
		}
	}

	if !destMatched {
		return false, nil, "destination/domain/geo/carrier mismatch"
	}
	return true, dims, "matched"
}

func ipInCIDRs(addr netip.Addr, cidrs []string) bool {
	for _, raw := range cidrs {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

func matchPortList(port int, exprs []string) bool {
	for _, expr := range exprs {
		lo, hi, err := parsePortRange(expr)
		if err == nil && port >= lo && port <= hi {
			return true
		}
	}
	return false
}
