package policy

import (
	"cmp"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
var iface = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func NormalizeDomain(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	a, err := idna.Lookup.ToASCII(s)
	if err != nil || len(a) == 0 || len(a) > 253 {
		return "", fmt.Errorf("invalid domain %q", s)
	}
	for _, label := range strings.Split(a, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", s)
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", fmt.Errorf("invalid domain %q", s)
			}
		}
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return "", fmt.Errorf("domain cannot be an IP address")
	}
	return a, nil
}
func domainWithin(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}
func prefix(s string) netip.Prefix { p, _ := netip.ParsePrefix(s); return p }
func families(a []string) []string {
	if len(a) == 0 {
		return []string{"ipv4", "ipv6"}
	}
	return a
}
func intersects[T comparable](a, b []T) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}
func cidrsOverlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if prefix(x).Overlaps(prefix(y)) {
				return true
			}
		}
	}
	return false
}

func Validate(c *Config) Report {
	r := Report{Valid: true, Diagnostics: []Diagnostic{}}
	errAt := func(code, path, msg string) { r.add("error", code, path, msg) }
	if c.APIVersion != "hpc/v1alpha1" || c.Kind != "PolicyBundle" {
		errAt("schema_version", "$", "expected hpc/v1alpha1 PolicyBundle")
	}
	if !identifier.MatchString(c.Metadata.Name) || c.Metadata.Version == "" {
		errAt("metadata", "metadata", "name must be an ID; version is required")
	}
	if c.Metadata.Lifecycle != "draft" && c.Metadata.Lifecycle != "lab" {
		errAt("lifecycle", "metadata.lifecycle", "offline prototype accepts draft or lab")
	}
	if c.Controller.Mode != "offline" || !c.Controller.ReadOnly || c.Controller.Publishing.Enabled || c.Controller.Publishing.AutoApply || c.Controller.DNSObservation.Enabled {
		errAt("offline_only", "controller", "requires mode=offline, read_only=true, publishing and DNS observation disabled")
	}
	if c.Execution.Conntrack.GlobalFlushAllowed {
		errAt("global_flush", "execution.conntrack", "global flush must remain disabled")
	}
	for _, n := range c.Nodes {
		if n.EnabledForApply {
			errAt("offline_only", "nodes."+n.ID, "enabled_for_apply must be false")
		}
	}
	// ID namespaces are independent, but duplicates within each entity kind fail.
	v := reflect.ValueOf(c).Elem()
	for _, field := range []string{"Nodes", "SourceScopes", "Applications", "DataSets", "Underlays", "Egresses", "EgressGroups", "Policies"} {
		items := v.FieldByName(field)
		seen := map[string]bool{}
		for i := 0; i < items.Len(); i++ {
			id := items.Index(i).FieldByName("ID").String()
			if !identifier.MatchString(id) || seen[id] {
				errAt("duplicate_or_invalid_id", field+"."+id, "ID must be unique and match [a-z][a-z0-9_-]{0,62}")
			}
			seen[id] = true
		}
	}
	if len(c.Nodes) == 0 || len(c.SourceScopes) == 0 || len(c.EgressGroups) == 0 || len(c.Policies) == 0 {
		errAt("required", "$", "nodes, source_scopes, egress_groups and policies must be nonempty")
	}
	if len(c.Policies) > 2000 || len(c.Applications) > 2000 {
		errAt("capacity", "$", "at most 2000 policies and 2000 applications")
	}
	nodes := map[string]Node{}
	for _, n := range c.Nodes {
		nodes[n.ID] = n
	}
	scopes := map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = s
	}
	apps := map[string]Application{}
	for _, a := range c.Applications {
		apps[a.ID] = a
	}
	underlays := map[string]Underlay{}
	for _, u := range c.Underlays {
		underlays[u.ID] = u
	}
	egresses := map[string]Egress{}
	for _, e := range c.Egresses {
		egresses[e.ID] = e
	}
	groups := map[string]EgressGroup{}
	for _, g := range c.EgressGroups {
		groups[g.ID] = g
	}
	ref := func(ok bool, path, id string) {
		if !ok {
			errAt("invalid_reference", path, "unknown reference "+id)
		}
	}
	checkCIDRs := func(items []string, family, path string) {
		for i, s := range items {
			p, e := netip.ParsePrefix(s)
			if e != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || (family == "ipv4" && !p.Addr().Is4()) || (family == "ipv6" && !p.Addr().Is6()) {
				errAt("invalid_cidr", path, s)
				continue
			}
			items[i] = p.Masked().String()
		}
	}
	checkFamilies := func(fs []string, path string) {
		for _, f := range fs {
			if f != "ipv4" && f != "ipv6" {
				errAt("address_family", path, "expected ipv4 or ipv6")
			}
		}
	}
	checkASNs := func(as []uint32, path string) {
		for _, a := range as {
			if a == 0 {
				errAt("invalid_asn", path, "ASN must be nonzero")
			}
		}
	}
	for _, n := range c.Nodes {
		if n.Role != "edge" {
			errAt("node_role", "nodes."+n.ID, "only edge nodes are modeled")
		}
		if n.Backend != "nftables_native_candidate" && n.Backend != "nftables_native" && n.Backend != "openwrt_pbr_candidate" {
			errAt("backend", "nodes."+n.ID, "unknown backend")
		}
		for _, i := range n.LANTransitInterfaces {
			if !iface.MatchString(i) {
				errAt("interface", "nodes."+n.ID, i)
			}
		}
	}
	for _, s := range c.SourceScopes {
		checkCIDRs(s.IPv4CIDRs, "ipv4", "source_scopes."+s.ID)
		checkCIDRs(s.IPv6CIDRs, "ipv6", "source_scopes."+s.ID)
		for _, v := range s.VLANIDs {
			if v < 1 || v > 4094 {
				errAt("vlan_id", "source_scopes."+s.ID, "VLAN must be 1..4094")
			}
		}
		for _, id := range s.Includes {
			_, ok := scopes[id]
			ref(ok, "source_scopes."+s.ID, id)
		}
	}
	// Rebuild normalized scope values before expanding includes.
	scopes = map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = s
	}
	for _, s := range c.SourceScopes {
		if _, _, e := expandScope(scopes, s.ID, map[string]bool{}); e != nil {
			errAt("scope_cycle", "source_scopes."+s.ID, e.Error())
		}
	}
	domainCount, prefixCount := 0, 0
	for i := range c.Applications {
		a := &c.Applications[i]
		path := "applications." + a.ID
		for _, items := range [][]string{a.Domains.Exact, a.Domains.Suffix, a.Domains.Exclude} {
			for j, s := range items {
				d, e := NormalizeDomain(s)
				if e != nil {
					errAt("invalid_domain", path, e.Error())
				} else {
					items[j] = d
				}
				domainCount++
			}
		}
		checkCIDRs(a.IPv4CIDRs, "ipv4", path)
		checkCIDRs(a.IPv6CIDRs, "ipv6", path)
		checkASNs(a.ASNs, path)
		prefixCount += len(a.IPv4CIDRs) + len(a.IPv6CIDRs)
		if len(a.Domains.Exact)+len(a.Domains.Suffix)+len(a.IPv4CIDRs)+len(a.IPv6CIDRs)+len(a.ASNs) == 0 {
			errAt("empty_application", path, "application must contain a target matcher")
		}
		if a.Source == "" || a.Coverage == "" {
			errAt("provenance", path, "source and coverage are required")
		}
		if len(a.Domains.Exclude) > 0 {
			r.add("warning", "dns_exclusion_projection", path, "domain exclusions apply to names; shared IPs cannot preserve domain exclusions in a global target set")
		}
		if len(a.ASNs) > 0 {
			r.add("warning", "broad_asn", path, "ASN membership is broad evidence, not application identity")
		}
	}
	for i := range c.DataSets {
		d := &c.DataSets[i]
		path := "data_sets." + d.ID
		if d.Version == "" || d.Source == "" || d.License == "" || len(d.Entries) == 0 {
			errAt("data_provenance", path, "nonempty entries, version, source and license are required")
		}
		seen := map[string]DataEntry{}
		for j := range d.Entries {
			e := &d.Entries[j]
			checkCIDRs([]string{e.CIDR}, "", path)
			p, pe := netip.ParsePrefix(e.CIDR)
			if pe == nil {
				e.CIDR = p.Masked().String()
			}
			if e.ASN == 0 && e.Region == "" && e.Carrier == "" {
				errAt("empty_data_entry", path, "entry needs ASN, region or carrier")
			}
			if prior, ok := seen[e.CIDR]; ok && prior != *e {
				errAt("data_conflict", path, "conflicting metadata for "+e.CIDR)
			}
			seen[e.CIDR] = *e
			prefixCount++
		}
	}
	// Equal-prefix metadata must also agree between data sets.
	dataSeen := map[string]DataEntry{}
	for _, d := range c.DataSets {
		for _, e := range d.Entries {
			if prior, ok := dataSeen[e.CIDR]; ok && prior != e {
				errAt("data_conflict", "data_sets", "conflicting datasets for "+e.CIDR)
			}
			dataSeen[e.CIDR] = e
		}
	}
	for _, u := range c.Underlays {
		if u.Interface != "" && !iface.MatchString(u.Interface) {
			errAt("interface", "underlays."+u.ID, u.Interface)
		}
	}
	for _, e := range c.Egresses {
		path := "egresses." + e.ID
		_, ok := nodes[e.Node]
		ref(ok, path, e.Node)
		checkFamilies(e.AddressFamilies, path)
		if e.Interface != "" && !iface.MatchString(e.Interface) {
			errAt("interface", path, e.Interface)
		}
		switch e.Type {
		case "wireguard", "physical_wan":
			_, ok := underlays[e.Underlay]
			ref(ok, path, e.Underlay)
		case "delegated":
			if e.Adapter != "dwsplit" {
				errAt("adapter", path, "delegated egress requires dwsplit")
			}
		case "software":
			if c.Management == nil || !slices.ContainsFunc(c.Management.SoftwareNodes, func(n SoftwareNode) bool { return n.ID == e.SoftwareNode }) {
				errAt("invalid_reference", path, "software node reference missing")
			}
			_, ok := underlays[e.Underlay]
			ref(ok, path, e.Underlay)
		case "block", "legacy_default":
		default:
			errAt("egress_type", path, "supported: physical_wan, wireguard, software, block, delegated, legacy_default")
		}
	}
	for _, g := range c.EgressGroups {
		path := "egress_groups." + g.ID
		if len(g.Members) == 0 {
			errAt("empty_group", path, "group needs members")
		}
		if g.Selector != "fixed" && g.Selector != "priority_failover" && g.Selector != "delegate_dwsplit" && g.Selector != "manual" {
			errAt("selector", path, "unsupported selector")
		}
		if g.Selector != "priority_failover" && g.Selector != "manual" && len(g.Members) != 1 {
			errAt("selector", path, "fixed/delegated groups require exactly one member")
		}
		if !slices.Contains([]string{"block", "legacy_default", "preserve_existing_behavior"}, g.FailAction) {
			errAt("fail_action", path, "explicit fail action required")
		}
		if g.AllowDirectFallback != (g.FailAction == "legacy_default") {
			errAt("direct_fallback", path, "allow_direct_fallback must be true exactly when fail_action=legacy_default")
		}
		seen := map[string]bool{}
		ranks := map[int]bool{}
		for _, m := range g.Members {
			e, ok := egresses[m.Egress]
			ref(ok, path, m.Egress)
			if seen[m.Egress] || m.Priority < 0 || (g.Selector == "priority_failover" && ranks[m.Priority]) {
				errAt("member_priority", path, "members need unique IDs and distinct nonnegative failover priorities")
			}
			seen[m.Egress] = true
			ranks[m.Priority] = true
			if ok && ((g.Selector == "delegate_dwsplit" && e.Type != "delegated") || (g.Selector == "priority_failover" && e.Type != "wireguard" && e.Type != "software" && e.Type != "physical_wan") || (g.FailAction == "preserve_existing_behavior" && (e.Type == "wireguard" || e.Type == "software" || e.Type == "physical_wan" || e.Type == "block"))) {
				errAt("group_semantics", path, "selector/failure behavior is incompatible with member type")
			}
		}
		if g.Selector == "manual" && (g.Selected == "" || !slices.ContainsFunc(g.Members, func(m Member) bool { return m.Egress == g.Selected })) {
			errAt("manual_selection", path, "manual group requires an explicit selected member")
		}
	}
	for _, d := range validateManagement(c) {
		r.add(d.Severity, d.Code, d.Path, d.Message)
	}
	for _, p := range c.Policies {
		path := "policies." + p.ID
		_, ok := scopes[p.Match.SourceScope]
		ref(ok, path, p.Match.SourceScope)
		_, ok = groups[p.Action.EgressGroup]
		ref(ok, path, p.Action.EgressGroup)
		if p.Priority < 200 || p.Priority > 999 {
			errAt("priority", path, "priority must be 200..999; 0/100 are reserved for the execution plane")
		}
		if p.Enabled && !p.Terminal {
			errAt("nonterminal_unsupported", path, "prototype supports terminal policies only")
		}
		checkFamilies(p.Match.AddressFamilies, path)
		checkCIDRs(p.Match.IPv4CIDRs, "ipv4", path)
		checkCIDRs(p.Match.IPv6CIDRs, "ipv6", path)
		checkASNs(p.Match.ASNs, path)
		prefixCount += len(p.Match.IPv4CIDRs) + len(p.Match.IPv6CIDRs)
		n := len(p.Match.Applications) + len(p.Match.IPv4CIDRs) + len(p.Match.IPv6CIDRs) + len(p.Match.ASNs) + len(p.Match.Regions) + len(p.Match.Carriers)
		if (p.Match.AnyDestination && n > 0) || (!p.Match.AnyDestination && n == 0) {
			errAt("destination_match", path, "choose any_destination or one or more target matchers")
		}
		for _, id := range p.Match.Applications {
			_, ok := apps[id]
			ref(ok, path, id)
		}
		if p.Enabled && (len(p.Match.ASNs)+len(p.Match.Regions)+len(p.Match.Carriers) > 0) && len(c.DataSets) == 0 {
			r.add("warning", "data_unavailable", path, "classification data absent; these target matchers cannot be evaluated")
		}
	}
	if domainCount > 1000 || prefixCount > 10000 {
		errAt("capacity", "$", "prototype limits: 1000 domain entries, 10000 destination prefixes")
	}
	l := c.Execution.ResourceLease
	if len(l.IPRulePriorityRange) > 0 && (len(l.IPRulePriorityRange) != 2 || l.IPRulePriorityRange[0] < 1 || l.IPRulePriorityRange[1] < l.IPRulePriorityRange[0] || l.IPRulePriorityRange[1] >= 32766) {
		errAt("ip_rule_range", "execution.resource_lease", "expected [start,end] within 1..32765")
	}
	seenMarks := map[uint32]bool{}
	for key, val := range l.MarkValues {
		if _, ok := egresses[key]; !ok {
			errAt("invalid_reference", "execution.resource_lease.mark_values", key)
		}
		if l.MarkMask == nil || val == 0 || val & ^*l.MarkMask != 0 || seenMarks[val] {
			errAt("mark_conflict", "execution.resource_lease.mark_values", "values must be unique nonzero encodings inside mark_mask")
		}
		seenMarks[val] = true
	}
	seenTables := map[int]bool{}
	for _, id := range l.RouteTableIDs {
		if id <= 0 || uint64(id) > 4294967295 || (id >= 253 && id <= 255) || seenTables[id] {
			errAt("route_table", "execution.resource_lease", "tables must be unique uint32 IDs excluding 0 and reserved 253..255")
		}
		seenTables[id] = true
	}
	if c.Execution.ResourceNamespace != "" && !identifier.MatchString(c.Execution.ResourceNamespace) {
		errAt("namespace", "execution.resource_namespace", "invalid namespace")
	}
	for _, id := range []string{c.DNS.FrontResolverNode, c.DNS.NFTSetOwner} {
		if id != "" {
			_, ok := nodes[id]
			ref(ok, "dns", id)
		}
	}
	for _, addr := range c.DNS.FrontListenAddresses {
		if a, e := netip.ParseAddr(addr); e != nil || a.Zone() != "" || a.Is4In6() {
			errAt("dns_address", "dns.front_listen_addresses", addr)
		}
	}
	if id := c.Execution.Rollout.CanarySourceScope; id != "" {
		_, ok := scopes[id]
		ref(ok, "execution.rollout", id)
	}
	seenProbes := map[string]bool{}
	for _, p := range c.Health.Probes {
		if !identifier.MatchString(p.ID) || seenProbes[p.ID] {
			errAt("probe_id", "health.probes", p.ID)
		}
		seenProbes[p.ID] = true
		_, ok := egresses[p.Egress]
		ref(ok, "health.probes", p.Egress)
	}
	if c.Execution.DWSplitContract.ImplementationVersion == DWSplitVersion {
		_, diagnostics := dwsplitLeaseChecks(c)
		for _, d := range diagnostics {
			if d.Severity == "error" {
				r.add(d.Severity, d.Code, d.Path, d.Message)
			}
		}
	}
	if r.Valid {
		normalize(c)
		checkConflicts(c, &r)
	}
	slices.SortFunc(r.Diagnostics, func(a, b Diagnostic) int {
		if x := cmp.Compare(a.Path, b.Path); x != 0 {
			return x
		}
		if x := cmp.Compare(a.Code, b.Code); x != 0 {
			return x
		}
		return cmp.Compare(a.Message, b.Message)
	})
	return r
}

func expandScope(scopes map[string]SourceScope, id string, visiting map[string]bool) ([]string, []string, error) {
	return expandScopeCached(scopes, id, visiting, map[string][2][]string{})
}
func expandScopeCached(scopes map[string]SourceScope, id string, visiting map[string]bool, cache map[string][2][]string) ([]string, []string, error) {
	if visiting[id] {
		return nil, nil, fmt.Errorf("includes cycle at %s", id)
	}
	if len(visiting) > 40 {
		return nil, nil, fmt.Errorf("scope includes depth exceeds 40")
	}
	if found, ok := cache[id]; ok {
		return found[0], found[1], nil
	}
	s, ok := scopes[id]
	if !ok {
		return nil, nil, fmt.Errorf("unknown scope %s", id)
	}
	visiting[id] = true
	defer delete(visiting, id)
	v4 := slices.Clone(s.IPv4CIDRs)
	v6 := slices.Clone(s.IPv6CIDRs)
	for _, child := range s.Includes {
		a, b, e := expandScopeCached(scopes, child, visiting, cache)
		if e != nil {
			return nil, nil, e
		}
		v4 = sortedUnique(append(v4, a...))
		v6 = sortedUnique(append(v6, b...))
		if len(v4)+len(v6) > 10000 {
			return nil, nil, fmt.Errorf("scope expansion exceeds 10000 prefixes")
		}
	}
	v4 = sortedUnique(v4)
	v6 = sortedUnique(v6)
	cache[id] = [2][]string{v4, v6}
	return v4, v6, nil
}

func sortedUnique[T cmp.Ordered](v []T) []T {
	if v == nil {
		v = []T{}
	}
	slices.Sort(v)
	return slices.Compact(v)
}

// Explicit includes preserve incompleteness: a known VLAN46 range does not
// fill an unknown VLAN87 range merely because both belong to all-managed.
func scopeComplete(scopes map[string]SourceScope, id, family string) bool {
	cache := map[string]bool{}
	seen := map[string]bool{}
	var visit func(string, int) bool
	visit = func(id string, depth int) bool {
		if depth > 40 {
			return false
		}
		if seen[id] {
			return cache[id]
		}
		seen[id] = true
		s, ok := scopes[id]
		if !ok {
			return false
		}
		items := s.IPv4CIDRs
		if family == "ipv6" {
			items = s.IPv6CIDRs
		}
		if len(items) == 0 && len(s.Includes) == 0 {
			return false
		}
		for _, child := range s.Includes {
			if !visit(child, depth+1) {
				return false
			}
		}
		cache[id] = true
		return true
	}
	return visit(id, 0)
}
func normalize(c *Config) {
	// Canonicalize empty sequences/maps and unordered collections recursively.
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i))
			}
		case reflect.Slice:
			if v.IsNil() {
				v.Set(reflect.MakeSlice(v.Type(), 0, 0))
			}
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
			if v.Type().Elem().Kind() == reflect.String {
				a := v.Interface().([]string)
				v.Set(reflect.ValueOf(sortedUnique(a)))
			}
			if v.Type().Elem().Kind() == reflect.Int {
				a := v.Interface().([]int)
				v.Set(reflect.ValueOf(sortedUnique(a)))
			}
			if v.Type().Elem().Kind() == reflect.Uint32 {
				a := v.Interface().([]uint32)
				v.Set(reflect.ValueOf(sortedUnique(a)))
			}
		case reflect.Map:
			if v.IsNil() {
				v.Set(reflect.MakeMap(v.Type()))
			}
		}
	}
	walk(reflect.ValueOf(c).Elem())
	slices.SortFunc(c.Nodes, func(a, b Node) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.SourceScopes, func(a, b SourceScope) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.Applications, func(a, b Application) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.Underlays, func(a, b Underlay) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.Egresses, func(a, b Egress) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.EgressGroups, func(a, b EgressGroup) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(c.DataSets, func(a, b DataSet) int { return cmp.Compare(a.ID, b.ID) })
	for i := range c.DataSets {
		slices.SortFunc(c.DataSets[i].Entries, func(a, b DataEntry) int { return cmp.Compare(a.CIDR, b.CIDR) })
	}
	for i := range c.EgressGroups {
		slices.SortFunc(c.EgressGroups[i].Members, func(a, b Member) int {
			if a.Priority != b.Priority {
				return cmp.Compare(a.Priority, b.Priority)
			}
			return cmp.Compare(a.Egress, b.Egress)
		})
	}
	slices.SortFunc(c.Policies, func(a, b Policy) int {
		if a.Priority != b.Priority {
			return cmp.Compare(a.Priority, b.Priority)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	slices.SortFunc(c.Health.Probes, func(a, b Probe) int { return cmp.Compare(a.ID, b.ID) })
}

func checkConflicts(c *Config, r *Report) {
	scopes := map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = s
	}
	for i, a := range c.Policies {
		if !a.Enabled {
			continue
		}
		for _, b := range c.Policies[i+1:] {
			if !b.Enabled || a.Priority != b.Priority || a.Action.EgressGroup == b.Action.EgressGroup || !intersects(families(a.Match.AddressFamilies), families(b.Match.AddressFamilies)) {
				continue
			}
			a4, a6, _ := expandScope(scopes, a.Match.SourceScope, map[string]bool{})
			b4, b6, _ := expandScope(scopes, b.Match.SourceScope, map[string]bool{})
			sourceOverlap := false
			for _, f := range families(a.Match.AddressFamilies) {
				if !slices.Contains(families(b.Match.AddressFamilies), f) {
					continue
				}
				x, y := a4, b4
				if f == "ipv6" {
					x, y = a6, b6
				}
				sourceOverlap = sourceOverlap || len(x) == 0 || len(y) == 0 || cidrsOverlap(x, y)
			}
			if sourceOverlap && targetsMayOverlap(c, a.Match, b.Match) {
				r.add("error", "policy_conflict", "policies."+a.ID, fmt.Sprintf("same priority %d may overlap %s with different egress groups", a.Priority, b.ID))
			}
		}
	}
}

// Conservative across evidence channels: an IP can have a domain and ASN at once.
func targetsMayOverlap(c *Config, a, b Match) bool {
	if a.AnyDestination || b.AnyDestination {
		return true
	}
	if len(a.Applications)+len(a.ASNs)+len(a.Regions)+len(a.Carriers) > 0 || len(b.Applications)+len(b.ASNs)+len(b.Regions)+len(b.Carriers) > 0 {
		return true // Dynamic DNS/shared IP projection cannot prove disjointness offline.
	}
	return cidrsOverlap(a.IPv4CIDRs, b.IPv4CIDRs) || cidrsOverlap(a.IPv6CIDRs, b.IPv6CIDRs)
}
