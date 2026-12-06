package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ValidateDNSPlanning validates the shared configuration, independently of
// whether a backend can render its semantics. Unknown endpoints stay unknown.
func ValidateDNSPlanning(c *Config) []Diagnostic {
	if c.Management == nil || c.Management.DNSPreview == nil {
		return nil
	}
	d := c.Management.DNSPreview
	out := []Diagnostic{}
	add := func(code, msg string) {
		if len(out) < 2000 {
			out = append(out, Diagnostic{"error", code, "management.dns_preview", msg})
		}
	}
	if len(d.ManagedRoutes) > 1024 || len(d.LocalRecords) > 1024 || len(d.DomesticUpstreams) > 64 || len(d.LocalNamespaces) > 64 {
		add("dns_capacity", "DNS planning exceeds local draft capacity")
		return out
	}
	if d.UpstreamMode != "load_balance" && d.UpstreamMode != "parallel" {
		add("dns_upstream_mode_invalid", "Unsupported upstream mode")
	}
	if d.StrictManagedFailure && len(d.FallbackUpstreams) > 0 {
		add("dns_strict_fallback_conflict", "Strict managed DNS cannot have fallback upstreams")
	}
	if d.Cache.SizeBytes < 0 || d.Cache.SizeBytes > 64<<20 {
		add("dns_cache_invalid", "Cache size must be 0..64 MiB")
	}
	if len(d.DomesticUpstreams) == 0 {
		add("dns_domestic_upstream_missing", "Domestic default upstream is required")
	}
	for _, endpoint := range append(append(slices.Clone(d.DomesticUpstreams), d.FallbackUpstreams...), d.ServiceEndpoint) {
		if endpoint.Address == nil || endpoint.Port == nil || *endpoint.Address == "" {
			continue
		}
		ip, e := netip.ParseAddr(*endpoint.Address)
		if e != nil || ip.Is4In6() || ip.Zone() != "" || *endpoint.Port < 1 || *endpoint.Port > 65535 || endpoint.Provenance == "" {
			add("dns_endpoint_invalid", "Endpoint requires literal IP, valid port and provenance")
		}
	}
	within := func(name, parent string) bool { return name == parent || strings.HasSuffix(name, "."+parent) }
	local := []string{}
	for _, value := range d.LocalNamespaces {
		n, e := NormalizeDomain(value)
		if e != nil {
			add("dns_local_name_invalid", "Invalid local namespace")
		} else {
			local = append(local, n)
		}
	}
	rules, scopes := map[string]bool{}, map[string]bool{}
	for _, p := range c.Policies {
		rules[p.ID] = true
	}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = true
	}
	ids := map[string]bool{}
	for _, route := range d.ManagedRoutes {
		if !identifier.MatchString(route.ID) || ids[route.ID] {
			add("dns_route_id_invalid", "Missing, invalid or duplicate DNS route ID")
		}
		ids[route.ID] = true
		if len(route.BusinessRuleRefs) == 0 {
			add("dns_business_ref_invalid", "DNS routes require business rule references")
		}
		for _, id := range route.BusinessRuleRefs {
			if !rules[id] {
				add("dns_business_ref_invalid", "Unknown business rule reference")
			}
		}
		for _, id := range route.SourceScopeIDs {
			if !scopes[id] {
				add("dns_source_ref_invalid", "Unknown source scope reference")
			}
		}
		if route.BusinessPriority != 0 && (route.BusinessPriority < 200 || route.BusinessPriority > 999) {
			add("dns_business_priority_invalid", "Optional business priority must be 200..999")
		}
		for _, value := range append(append(slices.Clone(route.Domains.Exact), route.Domains.Suffix...), route.Domains.Exclude...) {
			n, e := NormalizeDomain(value)
			if e != nil {
				add("dns_domain_invalid", "Invalid DNS predicate")
				continue
			}
			for _, ns := range local {
				if within(n, ns) || within(ns, n) {
					add("dns_local_namespace_conflict", "Managed service route overlaps a protected local namespace")
				}
			}
		}
	}
	recordIDs, recordNames := map[string]bool{}, map[string]bool{}
	protected := func(name string) bool {
		return slices.ContainsFunc(local, func(ns string) bool { return within(name, ns) })
	}
	for _, rec := range d.LocalRecords {
		name, e := NormalizeDomain(rec.Name)
		if e != nil || !identifier.MatchString(rec.ID) || recordIDs[rec.ID] {
			add("dns_local_record_invalid", "Invalid or duplicate local record")
			continue
		}
		recordIDs[rec.ID] = true
		key := rec.Type + "/" + name
		if recordNames[key] {
			add("dns_local_record_conflict", "Only one local record per name and type is supported")
		}
		recordNames[key] = true
		switch rec.Type {
		case "A":
			ip, e := netip.ParseAddr(rec.Value)
			if e != nil || !ip.Is4() || !protected(name) {
				add("dns_local_record_invalid", "A record requires IPv4 and a protected local name")
			}
		case "PTR":
			target, e := NormalizeDomain(strings.TrimSuffix(rec.Value, "."))
			parts := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
			valid := strings.HasSuffix(name, ".in-addr.arpa") && len(parts) == 4
			for _, part := range parts {
				n, e := strconv.Atoi(part)
				if e != nil || n < 0 || n > 255 || strconv.Itoa(n) != part {
					valid = false
				}
			}
			if e != nil || !valid || !protected(target) {
				add("dns_local_record_invalid", "PTR requires four IPv4 reverse octets and a protected local target")
			}
		}
	}
	return out
}
