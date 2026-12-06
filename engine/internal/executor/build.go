package executor

import (
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"homelab-policy-controller/internal/policy"
)

func Build(c *policy.Config, source *policy.DWSplitSource, s *State, health *policy.HealthSnapshot, at time.Time) (*Plan, error) {
	return build(c, source, s, health, at, false)
}

// BuildComponents preserves software profile types and binds their handoff to
// the explicit synthetic namespace interface allocation. It is not a device adapter.
func BuildComponents(c *policy.Config, source *policy.DWSplitSource, s *State, health *policy.HealthSnapshot, at time.Time) (*Plan, error) {
	return build(c, source, s, health, at, true)
}
func build(c *policy.Config, source *policy.DWSplitSource, s *State, health *policy.HealthSnapshot, at time.Time, components bool) (*Plan, error) {
	if s.current() != nil || s.RecoveryRequired {
		return nil, invalid("finish pending transaction/recovery before building")
	}
	if err := validateEnvironment(s.Environment); err != nil {
		return nil, err
	}
	if source == nil || !source.MatchesReviewedSource || source.ObservedDigest != s.Environment.DWSplitSourceDigest {
		return nil, invalid("simulated environment must match reviewed dwsplit source")
	}
	controller, report := policy.CompileWithDWSplit(c, source)
	if controller == nil {
		return nil, invalid("controller rejected configuration: %+v", report.Diagnostics)
	}
	e := s.Environment
	l := e.Lease
	leaseEnd, _ := instant(l.ExpiresAt)
	last, _ := instant(s.LastClock)
	if at.Before(last) {
		return nil, invalid("laboratory clock cannot move backwards")
	}
	if !at.Before(leaseEnd) {
		return nil, invalid("laboratory lease expired")
	}
	if c.Execution.ResourceNamespace != l.Namespace || c.Execution.ResourceLease.MarkMask == nil || *c.Execution.ResourceLease.MarkMask != l.MarkMask || c.Execution.ResourceLease.NFTHookPriority == nil || *c.Execution.ResourceLease.NFTHookPriority != l.HookPriority {
		return nil, invalid("config does not match the simulated namespace/mask/hook lease")
	}
	if !slices.Equal(c.Execution.ResourceLease.RouteTableIDs, l.TableIDs) || !slices.Equal(c.Execution.ResourceLease.IPRulePriorityRange, l.RulePriorityRange) {
		return nil, invalid("config tables/rule range differ from simulated lease")
	}
	bindings := map[string]Binding{}
	for _, b := range e.Bindings {
		bindings[b.Egress] = b
		if c.Execution.ResourceLease.MarkValues[b.Egress] != b.Mark {
			return nil, invalid("missing/mismatched explicit mark binding %s", b.Egress)
		}
	}
	for id := range c.Execution.ResourceLease.MarkValues {
		if _, ok := bindings[id]; !ok {
			return nil, invalid("config has an unleased member mark %s", id)
		}
	}
	for _, n := range c.Nodes {
		if n.ID != e.NodeID {
			return nil, invalid("prototype supports exactly the simulated node %s", e.NodeID)
		}
	}
	apps := map[string]policy.Application{}
	for _, a := range c.Applications {
		apps[a.ID] = a
	}
	if health != nil {
		evaluated, err := instant(health.EvaluatedAt)
		if err != nil || evaluated.After(at) {
			return nil, invalid("health snapshot is invalid or from the future")
		}
		health = clone(health)
		health.EvaluatedAt = stamp(at)
		for i := range health.Members {
			b, ok := bindings[health.Members[i].Egress]
			if ok {
				v, _ := iface(e, b.Interface)
				if !v.Up {
					health.Members[i].State = "down"
				}
			}
		}
	}
	groups := map[string]policy.EgressGroup{}
	for _, g := range c.EgressGroups {
		groups[g.ID] = g
	}
	egresses := map[string]policy.Egress{}
	for _, v := range c.Egresses {
		egresses[v.ID] = v
	}
	compiled := map[string]policy.CompiledRule{}
	for _, r := range controller.Resources {
		if r.Kind == "policy_rule" {
			var v policy.CompiledRule
			if err := json.Unmarshal(r.Desired, &v); err != nil {
				return nil, err
			}
			compiled[r.ID] = v
		}
	}
	matches := []Match{}
	used := map[string]bool{}
	for _, r := range c.Policies {
		if !r.Enabled {
			continue
		}
		cr := compiled[r.ID]
		if !slices.Equal(r.Match.AddressFamilies, []string{"ipv4"}) || len(cr.SourceIPv4) == 0 {
			return nil, invalid("lab executor requires explicit IPv4-only policy and resolved sources: %s", r.ID)
		}
		if len(r.Match.ASNs)+len(r.Match.Regions)+len(r.Match.Carriers) > 0 {
			return nil, invalid("lab executor supports static CIDRs, not metadata classifiers")
		}
		dests := slices.Clone(r.Match.IPv4CIDRs)
		for _, id := range r.Match.Applications {
			a := apps[id]
			if len(a.ASNs) > 0 || (len(a.Domains.Exact)+len(a.Domains.Suffix)+len(a.Domains.Exclude) > 0 && !(components && c.DNS.Mode == "source_ttl_front")) {
				return nil, invalid("dynamic DNS/domain/ASN application %s is not executable in this static laboratory", id)
			}
			dests = append(dests, a.IPv4CIDRs...)
		}
		if r.Match.AnyDestination {
			dests = []string{"0.0.0.0/0"}
		}
		slices.Sort(dests)
		dests = slices.Compact(dests)
		if len(dests) == 0 && !(components && c.DNS.Mode == "source_ttl_front") {
			return nil, invalid("policy has no supported static IPv4 target")
		}
		m := Match{PolicyID: r.ID, Priority: r.Priority, Sources: cr.SourceIPv4, Destinations: dests, Action: "delegate", AllowedInterfaces: []string{}}
		g := groups[r.Action.EgressGroup]
		if g.Selector == "priority_failover" || (components && (g.Selector == "manual" || (g.Selector == "fixed" && egresses[g.Members[0].Egress].Type == "software"))) {
			if g.FailAction != "block" || g.AllowDirectFallback {
				return nil, invalid("lab tunnel groups require explicit block failure action")
			}
			for _, member := range g.Members {
				b, ok := bindings[member.Egress]
				v := egresses[member.Egress]
				if !ok || (v.Type != "wireguard" && !(components && v.Type == "software")) || (v.Type == "wireguard" && b.Interface != v.Interface) {
					return nil, invalid("tunnel member lacks stable simulated binding")
				}
				m.AllowedInterfaces = append(m.AllowedInterfaces, b.Interface)
				used[member.Egress] = true
			}
			decision, err := policy.SelectGroup(c, g.ID, "ipv4", health)
			if err != nil {
				return nil, err
			}
			if decision.Egress == "" {
				m.Action = "block"
			} else {
				m.Action = "select"
				m.Mark = bindings[decision.Egress].Mark
			}
		} else {
			if g.Selector != "fixed" && g.Selector != "delegate_dwsplit" {
				return nil, invalid("group selector %s has no static laboratory adapter", g.Selector)
			}
			for _, member := range g.Members {
				typ := egresses[member.Egress].Type
				if typ != "legacy_default" && typ != "delegated" {
					return nil, invalid("egress type %s cannot be lowered to domestic delegation", typ)
				}
			}
		}
		// Runtime-only domains are installed by the source/TTL evidence adapter.
		// The base classifier grants no access for an unresolved domain.
		if len(dests) > 0 {
			matches = append(matches, m)
		}
	}
	if len(used) == 0 {
		return nil, invalid("lab plan needs at least one explicitly protected tunnel policy")
	}
	end := at.Add(5 * time.Minute)
	if leaseEnd.Before(end) {
		end = leaseEnd
	}
	timeout := c.Controller.Publishing.ConfirmationTimeoutSeconds
	if timeout == 0 {
		timeout = 60
	}
	if timeout < 1 || timeout > 300 {
		return nil, invalid("confirmation timeout must be 1..300 seconds")
	}
	if !at.Add(time.Duration(timeout) * time.Second).Before(end) {
		return nil, invalid("lease/plan expiry does not cover the confirmation window")
	}
	p := &Plan{SchemaVersion: PlanSchema, Mode: Mode, CanApply: false, ControllerPlanDigest: controller.Digest, ControllerBlockers: controller.Blockers, NodeID: e.NodeID, BootID: e.BootID, EnvironmentDigest: hash(e), ExpectedGeneration: s.Generation, ExpectedStateDigest: s.baselineDigest(), LeaseID: l.ID, FencingToken: l.FencingToken, CreatedAt: stamp(at), ExpiresAt: stamp(end), ConfirmationTimeoutSeconds: timeout, Operations: []Operation{}, Limitations: []string{
		"Only local simulated JSON resources change. No device transport, shell, nft or netlink backend exists.",
		"Only explicit IPv4 static CIDR forwarding is supported; DNS, IPv6 and local output are rejected or reported unsupported.",
		"Source and health evidence are synthetic. Controller publication blockers remain intact; this plan cannot apply to a real device.",
		"Rollback keeps protective guards and old route/rule resources; conflicting historical guards may block traffic until a future explicit retirement workflow.",
		"The routing/conntrack reference model does not validate Linux NAT, rp_filter, fw4, NSS or actual connectivity.",
	}}
	if components && c.DNS.Mode == "source_ttl_front" {
		p.RuntimeSources = slices.Clone(l.SourceCIDRs)
	}
	guard := Guard{Ingresses: slices.Clone(l.Ingresses), Matches: guardProjection(matches), ProtectReturn: true}
	p.HealthSnapshot = clone(health)
	p.Operations = append(p.Operations, Operation{"guard", Resource{ID: "guard:" + l.Namespace + "/" + hash(guard)[7:23], Kind: "guard", Owner: Owner, Guard: &guard}})
	for _, b := range e.Bindings {
		if !used[b.Egress] {
			continue
		}
		routes := append(clone(e.InternalRoutes), Route{"0.0.0.0/0", "unicast", b.Interface, 10}, Route{"0.0.0.0/0", "unreachable", "", 32760})
		p.Operations = append(p.Operations, Operation{"table", Resource{ID: resourceID("table", b.TableID), Kind: "table", Owner: Owner, Table: &Table{b.TableID, routes}}})
	}
	for _, b := range e.Bindings {
		if !used[b.Egress] {
			continue
		}
		sources := slices.Clone(p.RuntimeSources)
		for _, m := range matches {
			if slices.Contains(m.AllowedInterfaces, b.Interface) {
				sources = append(sources, m.Sources...)
			}
		}
		slices.Sort(sources)
		sources = slices.Compact(sources)
		p.Operations = append(p.Operations, Operation{"rule", Resource{ID: resourceID("rule", b.RulePriority), Kind: "rule", Owner: Owner, Rule: &Rule{b.RulePriority, b.TableID, b.Mark, l.MarkMask, slices.Clone(l.Ingresses), sources}}})
	}
	cl := Classifier{l.MarkMask, slices.Clone(l.Ingresses), matches}
	p.Operations = append(p.Operations, Operation{"classifier", Resource{ID: "classifier:" + l.Namespace, Kind: "classifier", Owner: Owner, Classifier: &cl}})
	p.Digest = hash(*p)
	if err := validateOperations(p, e); err != nil {
		return nil, err
	}
	return p, nil
}

func validateOperations(p *Plan, e Environment) error {
	if len(p.RuntimeSources) > 0 && !slices.Equal(p.RuntimeSources, e.Lease.SourceCIDRs) {
		return invalid("runtime source contract differs from leased scope")
	}
	if len(p.Operations) == 0 || len(p.Operations) > 128 {
		return invalid("empty/oversized laboratory plan")
	}
	rank := map[string]int{"guard": 1, "table": 2, "rule": 3, "classifier": 4}
	last := 0
	seen := map[string]bool{}
	guards, classifiers := 0, 0
	for _, op := range p.Operations {
		r := op.Resource
		n, ok := rank[op.Stage]
		if !ok || n < last || r.Owner != Owner || r.Kind != op.Stage || seen[r.ID] {
			return invalid("invalid stage/order/owner or duplicate resource")
		}
		last = n
		seen[r.ID] = true
		variants := 0
		for _, present := range []bool{r.Table != nil, r.Rule != nil, r.Guard != nil, r.Classifier != nil, len(r.Foreign) > 0} {
			if present {
				variants++
			}
		}
		if variants != 1 {
			return invalid("resource must contain exactly one typed payload")
		}
		switch op.Stage {
		case "guard":
			guards++
			if r.Guard == nil || !stringsPrefix(r.ID, "guard:"+e.Lease.Namespace+"/") || !r.Guard.ProtectReturn || !slices.Equal(r.Guard.Ingresses, e.Lease.Ingresses) {
				return invalid("invalid independent protective guard")
			}
			if err := validateMatches(r.Guard.Matches, e, true); err != nil {
				return err
			}
		case "classifier":
			classifiers++
			if r.Classifier == nil || r.ID != "classifier:"+e.Lease.Namespace || r.Classifier.Mask != e.Lease.MarkMask || !slices.Equal(r.Classifier.Ingresses, e.Lease.Ingresses) {
				return invalid("invalid classifier")
			}
			if err := validateMatches(r.Classifier.Matches, e, false); err != nil {
				return err
			}
		case "table":
			if r.Table == nil || !slices.Contains(e.Lease.TableIDs, r.Table.ID) || r.ID != resourceID("table", r.Table.ID) {
				return invalid("table outside lease")
			}
			fallback := false
			for _, route := range r.Table.Routes {
				if route.Prefix != "0.0.0.0/0" && !slices.Contains(e.InternalRoutes, route) {
					return invalid("nondefault route is outside the confirmed laboratory return inventory")
				}
				if !ipv4CIDR(route.Prefix) || route.Metric < 0 || !slices.Contains([]string{"unicast", "unreachable"}, route.Type) {
					return invalid("invalid route")
				}
				if route.Type == "unicast" {
					i, ok := iface(e, route.Interface)
					if !ok || (route.Prefix == "0.0.0.0/0" && i.Role != "tunnel") {
						return invalid("default route cannot use a direct WAN")
					}
				}
				if route.Prefix == "0.0.0.0/0" && route.Type == "unreachable" {
					fallback = true
				}
			}
			for _, route := range r.Table.Routes {
				if route.Prefix == "0.0.0.0/0" && route.Type == "unicast" {
					ok := false
					for _, b := range e.Bindings {
						if b.TableID == r.Table.ID && b.Interface == route.Interface {
							ok = true
						}
					}
					if !ok {
						return invalid("table default differs from its stable binding")
					}
				}
			}
			if !fallback {
				return invalid("missing persistent unreachable default")
			}
			for _, route := range e.InternalRoutes {
				if !slices.Contains(r.Table.Routes, route) {
					return invalid("missing internal return route")
				}
			}
		case "rule":
			if r.Rule == nil || r.ID != resourceID("rule", r.Rule.Priority) || !slices.Equal(r.Rule.Ingresses, e.Lease.Ingresses) || r.Rule.Mask != e.Lease.MarkMask || len(r.Rule.Sources) == 0 {
				return invalid("rule must have trusted source/ingress selectors")
			}
			b, ok := binding(e, r.Rule.Mark)
			if !ok || b.RulePriority != r.Rule.Priority || b.TableID != r.Rule.TableID {
				return invalid("unleased rule binding")
			}
			for _, src := range r.Rule.Sources {
				if !ipv4CIDR(src) {
					return invalid("invalid rule source")
				}
			}
		}
	}
	if guards != 1 || classifiers != 1 {
		return invalid("lab plan must contain one complete guard and classifier")
	}
	if hash(p.Operations[0].Resource.Guard.Matches) != hash(guardProjection(p.Operations[len(p.Operations)-1].Resource.Classifier.Matches)) {
		return invalid("guard and classifier policies differ")
	}
	cl := p.Operations[len(p.Operations)-1].Resource.Classifier
	for _, m := range cl.Matches {
		for _, iface := range m.AllowedInterfaces {
			var b Binding
			ok := false
			for _, candidate := range e.Bindings {
				if candidate.Interface == iface {
					b = candidate
					ok = true
					break
				}
			}
			if !ok || !seen[resourceID("table", b.TableID)] || !seen[resourceID("rule", b.RulePriority)] {
				return invalid("strict member is missing a complete leased table/rule pair")
			}
		}
	}
	for _, op := range p.Operations {
		if op.Resource.Rule != nil {
			r := op.Resource.Rule
			b, _ := binding(e, r.Mark)
			expected := slices.Clone(p.RuntimeSources)
			for _, m := range cl.Matches {
				if slices.Contains(m.AllowedInterfaces, b.Interface) {
					expected = append(expected, m.Sources...)
				}
			}
			slices.Sort(expected)
			expected = slices.Compact(expected)
			if !slices.Equal(r.Sources, expected) {
				return invalid("rule selectors differ from the protected policy scope")
			}
		}
	}
	return nil
}
func guardProjection(ms []Match) []Match {
	out := clone(ms)
	for i := range out {
		if out[i].Action == "select" || out[i].Action == "block" {
			out[i].Action = "protect"
			out[i].Mark = 0
		}
	}
	return out
}
func validateMatches(ms []Match, e Environment, isGuard bool) error {
	if len(ms) == 0 || len(ms) > 200 {
		return invalid("empty policy matches")
	}
	seen := map[string]bool{}
	priority := -1
	for _, m := range ms {
		actions := []string{"delegate", "select", "block"}
		if isGuard {
			actions = []string{"delegate", "protect"}
		}
		if !namePattern.MatchString(m.PolicyID) || seen[m.PolicyID] || m.Priority < priority || len(m.Sources) == 0 || len(m.Destinations) == 0 || !slices.Contains(actions, m.Action) {
			return invalid("invalid ordered static policy")
		}
		seen[m.PolicyID] = true
		priority = m.Priority
		for _, p := range append(slices.Clone(m.Sources), m.Destinations...) {
			if !ipv4CIDR(p) {
				return invalid("invalid policy CIDR")
			}
		}
		for _, src := range m.Sources {
			covered := false
			p, _ := netip.ParsePrefix(src)
			for _, scope := range e.Lease.SourceCIDRs {
				q, _ := netip.ParsePrefix(scope)
				if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
					covered = true
				}
			}
			if !covered {
				return invalid("policy source exceeds leased scope")
			}
		}
		for _, i := range m.AllowedInterfaces {
			v, ok := iface(e, i)
			if !ok || v.Role != "tunnel" {
				return invalid("strict guard can only allow declared tunnels")
			}
		}
		if m.Action == "select" {
			b, ok := binding(e, m.Mark)
			if !ok || !slices.Contains(m.AllowedInterfaces, b.Interface) {
				return invalid("selection does not match allowed member binding")
			}
		} else if m.Mark != 0 {
			return invalid("delegated/block policy must not encode an exit")
		}
		if m.Action == "delegate" && len(m.AllowedInterfaces) > 0 {
			return invalid("delegated rule cannot carry a strict egress")
		}
		if m.Action == "protect" && len(m.AllowedInterfaces) == 0 {
			return invalid("guard requires an explicit allowed tunnel set")
		}
	}
	return nil
}
func stringsPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

// ParsePacketAddr keeps family/zone handling explicit for the laboratory model.
func parsePacketAddr(s string) (netip.Addr, error) {
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is4() {
		return netip.Addr{}, invalid("laboratory packet addresses must be IPv4")
	}
	return a, nil
}
