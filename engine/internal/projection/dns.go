package projection

import (
	"fmt"
	"homelab-policy-controller/internal/policy"
	"net"
	"net/netip"
	"slices"
	"strings"
)

func DNSPreview(c *policy.Config, a Artifact) Artifact {
	a.SchemaVersion = "homelab.dns-preview/v1alpha1"
	a.SemanticScope = "uniform_dns_only"
	a.AGHFragment = nil
	if c.Management == nil || c.Management.DNSPreview == nil {
		a.ProjectionStatus = "symbolic_only"
		a.Diagnostics = []policy.Diagnostic{{Severity: "blocker", Code: "dns_planning_missing", Path: "management.dns_preview", Message: "DNS planning not configured; endpoint unknown"}}
		return a
	}
	if errors := policy.ValidateDNSPlanning(c); len(errors) > 0 {
		a.ProjectionStatus = "invalid"
		a.Diagnostics = append(a.Diagnostics, errors...)
		return a
	}
	d := c.Management.DNSPreview
	invalid, unsupported, symbolic := a.ProjectionStatus == "invalid", false, false
	add := func(severity, code, msg string) {
		a.Diagnostics = append(a.Diagnostics, policy.Diagnostic{Severity: severity, Code: code, Path: "management.dns_preview", Message: msg})
		if severity == "error" {
			invalid = true
		}
	}
	bad := func(code, msg string) { unsupported = true; add("blocker", code, msg) }
	for _, code := range []string{"dns_offline_only", "dns_runtime_unverified", "dns_client_identity_not_preserved", "dns_event_binding_unimplemented", "dns_ttl_lifecycle_unimplemented", "dns_lease_binding_unimplemented", "dns_restart_restore_unimplemented", "dns_response_ack_unimplemented", "dns_fail_closed_unverified", "dns_unclassified_uses_domestic_default", "dns_illustrative_only", "dns_ipv6_data_plane_unverified"} {
		add("blocker", code, "Offline DNS fragment only; runtime capability/evidence unavailable")
	}
	if d.Scope != "uniform" || d.AddressFamily != "ipv4" || d.DefaultAction != "domestic_default" {
		bad("dns_scope_unsupported", "Only uniform IPv4 DNS planning is projected")
	}
	if d.TargetAGHVersion != "v0.107.79" {
		bad("dns_version_unverified", "Only the contracted v0.107.79 fragment is implemented")
	}
	if d.UpstreamMode != "load_balance" && d.UpstreamMode != "parallel" {
		add("error", "dns_upstream_mode_invalid", "Unsupported upstream mode")
	}
	if d.StrictManagedFailure && len(d.FallbackUpstreams) > 0 {
		add("error", "dns_strict_fallback_conflict", "Strict managed DNS cannot have fallback upstreams")
	}
	if len(d.FallbackUpstreams) > 0 {
		bad("dns_fallback_projection_unsupported", "Fallback semantics are not projected")
	}
	if d.Cache.ServeStale || d.Cache.TTLPolicy != "respect_upstream" {
		bad("dns_ttl_override_unsupported", "TTL overrides/stale cache are not equivalent to upstream TTL")
	}
	if d.Cache.SizeBytes < 0 || d.Cache.SizeBytes > 64<<20 {
		add("error", "dns_cache_invalid", "Cache size must be 0..64 MiB")
	}
	r := d.Requirements
	if r.OriginalClientIdentity || r.ResponseACK || r.RestartRestore || r.DHCPLeaseBinding || r.DynamicIPBindings || r.SharedIPDistinctActions {
		bad("dns_required_capability_unimplemented", "Required dynamic DNS capabilities are not implemented")
	}
	if r.SharedIPDistinctActions {
		bad("dns_shared_ip_ambiguity_unsupported", "No dynamic source/domain binding or shared-IP arbitration")
	}
	if d.UnknownLocalAction != "nxdomain" || d.PrivatePTRMode != "local_only" {
		bad("dns_local_mode_unsupported", "Only NXDOMAIN for unknown local names and local-only private PTR are supported")
	}
	endpoint := func(e policy.DNSEndpoint) string {
		if e.Address == nil || e.Port == nil || *e.Address == "" {
			symbolic = true
			add("blocker", "dns_endpoint_unresolved", "Endpoint remains unknown; no historical address substituted")
			return ""
		}
		ip, err := netip.ParseAddr(*e.Address)
		if err != nil || ip.Is4In6() || ip.Zone() != "" || *e.Port < 1 || *e.Port > 65535 || e.Provenance == "" {
			add("error", "dns_endpoint_invalid", "Endpoint requires literal IP, valid port and provenance")
			return ""
		}
		if e.Transport != "udp" && e.Transport != "tcp" {
			bad("dns_transport_unsupported", "Only explicit UDP/TCP endpoints are supported")
			return ""
		}
		if e.Transport == "udp" && *e.Port == 53 {
			return ip.String()
		}
		v := net.JoinHostPort(ip.String(), fmt.Sprint(*e.Port))
		if e.Transport == "tcp" {
			return "tcp://" + v
		}
		return v
	}
	upstreams := []string{}
	for _, e := range d.DomesticUpstreams {
		upstreams = append(upstreams, endpoint(e))
	}
	if len(upstreams) == 0 {
		add("error", "dns_domestic_upstream_missing", "Domestic default upstream is required")
	}
	service := endpoint(d.ServiceEndpoint)
	ids := map[string]bool{}
	suffixes := []string{}
	ruleIDs := map[string]bool{}
	for _, p := range c.Policies {
		ruleIDs[p.ID] = true
	}
	scopeIDs := map[string]bool{}
	for _, s := range c.SourceScopes {
		scopeIDs[s.ID] = true
	}
	local := []string{}
	for _, s := range d.LocalNamespaces {
		n, e := policy.NormalizeDomain(s)
		if e != nil {
			add("error", "dns_local_name_invalid", "Invalid local namespace")
		} else {
			local = append(local, n)
		}
	}
	for _, route := range d.ManagedRoutes {
		if route.ID == "" || ids[route.ID] {
			add("error", "dns_route_id_invalid", "Missing or duplicate DNS route ID")
		}
		ids[route.ID] = true
		if len(route.BusinessRuleRefs) == 0 {
			add("error", "dns_business_ref_invalid", "DNS routes require business rule references")
		}
		for _, id := range route.BusinessRuleRefs {
			if !ruleIDs[id] {
				add("error", "dns_business_ref_invalid", "Unknown business rule reference")
			}
		}
		for _, id := range route.SourceScopeIDs {
			if !scopeIDs[id] {
				add("error", "dns_source_ref_invalid", "Unknown source scope reference")
			}
		}
		if len(route.Domains.Exact) > 0 {
			bad("dns_exact_projection_unsupported", "AGH suffix forwarding cannot preserve exact-only names")
		}
		if len(route.Domains.Exclude) > 0 {
			bad("dns_exclusion_projection_unsupported", "Domain exclusions cannot be silently removed")
		}
		if len(route.SourceScopeIDs) > 0 {
			bad("dns_source_domain_projection_unsupported", "Uniform AGH forwarding does not preserve source AND domain")
		}
		q := route.QueryConditions
		if len(q.DestinationCIDRs)+len(q.ASNs)+len(q.Regions) > 0 {
			bad("dns_query_attributes_unknown", "Destination attributes are not known at DNS query time")
		}
		if route.ResolverRef != d.ServiceEndpoint.ID {
			bad("dns_service_endpoint_projection_unsupported", "Only a single managed service endpoint is projected")
		}
		for _, v := range append(append(slices.Clone(route.Domains.Exact), route.Domains.Suffix...), route.Domains.Exclude...) {
			n, e := policy.NormalizeDomain(v)
			if e != nil {
				add("error", "dns_domain_invalid", "Invalid DNS predicate")
				continue
			}
			for _, ns := range local {
				if within(n, ns) || within(ns, n) {
					add("error", "dns_local_namespace_conflict", "Managed service route overlaps a protected local namespace")
				}
			}
		}
		for _, s := range route.Domains.Suffix {
			n, _ := policy.NormalizeDomain(s)
			suffixes = append(suffixes, n)
		}
	}
	for i, x := range d.ManagedRoutes {
		for _, y := range d.ManagedRoutes[i+1:] {
			if x.ResolverRef == y.ResolverRef {
				continue
			}
			for _, p := range x.Domains.Suffix {
				for _, q := range y.Domains.Suffix {
					if within(p, q) || within(q, p) {
						bad("dns_order_projection_unsupported", "First-match parent/child intent cannot become longest-suffix selection")
					}
				}
			}
		}
	}
	userRules := []string{}
	for _, ns := range local {
		userRules = append(userRules, "||"+ns+"^")
	}
	rewrites := []map[string]any{}
	recordIDs := map[string]bool{}
	for _, rec := range d.LocalRecords {
		name, e := policy.NormalizeDomain(rec.Name)
		if e != nil || rec.ID == "" || recordIDs[rec.ID] {
			add("error", "dns_local_record_invalid", "Invalid or duplicate local record")
			continue
		}
		recordIDs[rec.ID] = true
		if rec.Type == "A" {
			ip, e := netip.ParseAddr(rec.Value)
			if e != nil || !ip.Is4() || !slices.ContainsFunc(local, func(ns string) bool { return within(name, ns) }) {
				add("error", "dns_local_record_invalid", "A record requires IPv4 and a protected local name")
				continue
			}
			userRules = append(userRules, "@@||"+name+"^")
			rewrites = append(rewrites, map[string]any{"domain": name, "answer": ip.String(), "enabled": true})
		} else if rec.Type == "PTR" {
			target, e := policy.NormalizeDomain(strings.TrimSuffix(rec.Value, "."))
			if e != nil || !strings.HasSuffix(name, ".in-addr.arpa") || !slices.ContainsFunc(local, func(ns string) bool { return within(target, ns) }) {
				add("error", "dns_local_record_invalid", "PTR requires explicit IPv4 reverse name and protected local target")
				continue
			}
			userRules = append(userRules, "||"+name+"^$dnsrewrite=NOERROR;PTR;"+target+".")
		} else {
			bad("dns_record_type_unsupported", "Only local A and explicit PTR records are projected")
		}
	}
	switch {
	case invalid:
		a.ProjectionStatus = "invalid"
	case unsupported:
		a.ProjectionStatus = "unsupported"
	case symbolic:
		a.ProjectionStatus = "symbolic_only"
	default:
		a.ProjectionStatus = "rendered"
		slices.Sort(suffixes)
		suffixes = slices.Compact(suffixes)
		if len(suffixes) > 0 {
			upstreams = append(upstreams, "[/"+strings.Join(suffixes, "/")+"/]"+service)
		}
		a.AGHFragment = map[string]any{"dns": map[string]any{"upstream_dns": upstreams, "fallback_dns": []string{}, "upstream_mode": d.UpstreamMode, "cache_enabled": d.Cache.Enabled, "cache_size": d.Cache.SizeBytes, "cache_ttl_min": 0, "cache_ttl_max": 0, "cache_optimistic": false, "use_private_ptr_resolvers": false, "hostsfile_enabled": false}, "user_rules": userRules, "filtering": map[string]any{"rewrites": rewrites}}
	}
	return a
}
func within(name, parent string) bool { return name == parent || strings.HasSuffix(name, "."+parent) }
