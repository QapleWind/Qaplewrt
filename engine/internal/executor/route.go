package executor

import (
	"net/netip"
	"slices"
)

type Packet struct {
	Direction           string `yaml:"direction" json:"direction"`
	Ingress             string `yaml:"ingress" json:"ingress"`
	Source              string `yaml:"source" json:"source"`
	Destination         string `yaml:"destination" json:"destination"`
	PostDNATDestination string `yaml:"post_dnat_destination" json:"post_dnat_destination"`
	State               string `yaml:"state" json:"state"`
	Protocol            string `yaml:"protocol" json:"protocol"`
	Mark                uint32 `yaml:"mark" json:"mark"`
	CTMark              uint32 `yaml:"ct_mark" json:"ct_mark"`
}
type RouteDecision struct {
	Mode              string   `json:"mode"`
	CanApply          bool     `json:"can_apply"`
	Outcome           string   `json:"outcome"`
	Packet            Packet   `json:"packet"`
	LookupDestination string   `json:"lookup_destination"`
	TableID           int      `json:"table_id,omitempty"`
	Interface         string   `json:"interface,omitempty"`
	Trace             []string `json:"trace"`
	Limitations       []string `json:"limitations"`
}

func firstMatch(ms []Match, src, dst netip.Addr) *Match {
	for _, m := range ms {
		if containsIP(src, m.Sources) && containsIP(dst, m.Destinations) {
			copy := m
			return &copy
		}
	}
	return nil
}
func protected(e Environment, dst netip.Addr) bool {
	if containsIP(dst, e.ProtectedDestinations) {
		return true
	}
	for _, r := range e.InternalRoutes {
		p, _ := netip.ParsePrefix(r.Prefix)
		if p.Contains(dst) {
			return true
		}
	}
	return false
}
func hasDWSplit(s *State) bool {
	for _, r := range s.Resources {
		if r.ID == "nft:dwsplit" && r.Owner == "dwsplit" {
			return true
		}
	}
	return false
}
func routeTable(s *State, id int, dst netip.Addr) (Route, bool) {
	var table *Table
	for _, r := range s.Resources {
		if r.Table != nil && r.Table.ID == id {
			table = r.Table
			break
		}
	}
	if table == nil {
		return Route{}, false
	}
	best := -1
	metric := int(^uint(0) >> 1)
	var selected Route
	found := false
	for _, r := range table.Routes {
		p, e := netip.ParsePrefix(r.Prefix)
		if e != nil || !p.Contains(dst) {
			continue
		}
		if r.Type == "unicast" {
			i, ok := iface(s.Environment, r.Interface)
			if !ok || !i.Up {
				continue
			}
		}
		if p.Bits() > best || p.Bits() == best && r.Metric < metric {
			best = p.Bits()
			metric = r.Metric
			selected = r
			found = true
		}
	}
	return selected, found
}

// Evaluate is a small, explicit IPv4 forwarding reference model. It models
// dwsplit restoring ct marks on reply packets before the RPDB lookup, and a
// separately retained mark-independent strict guard. It is not a kernel backend.
func Evaluate(s *State, p Packet) (RouteDecision, error) {
	d := RouteDecision{Mode: Mode, CanApply: false, Packet: p, Trace: []string{}, Limitations: []string{"synthetic packet/conntrack/interface inputs; no packet was sent", "finite IPv4 static forwarding model; output, real NAT, rp_filter and NSS are unverified"}}
	if p.Direction == "local_output" {
		d.Outcome = "unsupported_output"
		return d, nil
	}
	if p.State == "related" {
		d.Outcome = "unsupported_related_connection"
		return d, nil
	}
	if p.Protocol != "tcp" && p.Protocol != "udp" {
		d.Outcome = "unsupported_protocol"
		return d, nil
	}
	if p.Direction != "original" && p.Direction != "reply" {
		return d, invalid("direction must be original/reply/local_output")
	}
	if !slices.Contains([]string{"new", "established", "related"}, p.State) {
		return d, invalid("unsupported conntrack state")
	}
	src, e := parsePacketAddr(p.Source)
	if e != nil {
		return d, e
	}
	dst, e := parsePacketAddr(p.Destination)
	if e != nil {
		return d, e
	}
	lookup := dst
	if p.PostDNATDestination != "" {
		lookup, e = parsePacketAddr(p.PostDNATDestination)
		if e != nil {
			return d, e
		}
	}
	i, ok := iface(s.Environment, p.Ingress)
	if !ok {
		return d, invalid("unknown simulated ingress")
	}
	if !i.Up {
		return d, invalid("ingress interface is down")
	}
	effective := p
	if p.Direction == "original" && protected(s.Environment, dst) {
		d.Trace = append(d.Trace, "explicit internal/endpoint exception; no new HPC selection")
		if p.CTMark&s.Environment.Lease.MarkMask != 0 {
			d.Outcome = "unsupported_protected_flow_binding"
			return d, nil
		}
	}
	if p.Direction == "original" && !protected(s.Environment, dst) {
		for _, r := range s.Resources {
			if r.Classifier == nil || !slices.Contains(r.Classifier.Ingresses, p.Ingress) {
				continue
			}
			cl := r.Classifier
			// A previous dwsplit selection is preserved before new policy selection.
			if p.CTMark >= 100 && p.CTMark <= 104 {
				if p.Mark != 0 && p.Mark != p.CTMark {
					d.Outcome = "unsupported_foreign_mark_delegation"
					d.Trace = append(d.Trace, "foreign packet mark conflicts with full-value delegated routing")
					return d, nil
				}
				effective.Mark = p.CTMark
				d.Trace = append(d.Trace, "HPC preserves an existing delegated dwsplit selection")
				break
			}
			if _, ok := binding(s.Environment, p.CTMark&cl.Mask); ok {
				effective.Mark = (effective.Mark & ^cl.Mask) | (p.CTMark & cl.Mask)
				d.Trace = append(d.Trace, "HPC restores its ct field, including packets still in state new")
				break
			}
			if p.State != "new" {
				d.Trace = append(d.Trace, "HPC does not classify an unknown established/related connection")
				break
			}
			if m := firstMatch(cl.Matches, src, dst); m != nil {
				switch m.Action {
				case "select":
					effective.Mark = (effective.Mark & ^cl.Mask) | (m.Mark & cl.Mask)
					effective.CTMark = (effective.CTMark & ^cl.Mask) | (effective.Mark & cl.Mask)
					d.Trace = append(d.Trace, "HPC selected "+m.PolicyID)
				case "block":
					d.Outcome = "blocked_policy"
					d.Packet = effective
					return d, nil
				case "delegate":
					d.Trace = append(d.Trace, "HPC delegates without adding a mark")
				}
				break
			}
		}
	}
	if hasDWSplit(s) {
		if effective.Mark != 0 {
			d.Trace = append(d.Trace, "dwsplit nonzero packet-mark guard skipped classification")
		} else if (p.State == "established" || p.State == "related") && effective.CTMark != 0 {
			effective.Mark = effective.CTMark
			d.Trace = append(d.Trace, "dwsplit restored the full ct mark, including on reply packets")
		} else {
			mark := uint32(100)
			for n := uint32(101); n <= 104; n++ {
				found := false
				for _, set := range s.Environment.DWSplitSets {
					if set.Mark == n && containsIP(dst, set.CIDRs) {
						mark = n
						found = true
						break
					}
				}
				if found {
					break
				}
			}
			effective.Mark = mark
			effective.CTMark = mark
			d.Trace = append(d.Trace, "dwsplit classified the unmarked IPv4 packet")
		}
	}
	d.Packet = effective
	d.LookupDestination = lookup.String()
	if lookup != dst {
		d.Trace = append(d.Trace, "RPDB lookup uses the caller-supplied post-DNAT destination")
	}
	rules := []Rule{}
	for _, r := range s.Resources {
		if r.Rule != nil {
			rules = append(rules, *r.Rule)
		}
	}
	slices.SortFunc(rules, func(a, b Rule) int { return a.Priority - b.Priority })
	route := Route{}
	found := false
	for _, r := range rules {
		if effective.Mark&r.Mask != r.Mark&r.Mask {
			continue
		}
		if len(r.Ingresses) > 0 && !slices.Contains(r.Ingresses, p.Ingress) {
			continue
		}
		if len(r.Sources) > 0 && !containsIP(src, r.Sources) {
			continue
		}
		candidate, ok := routeTable(s, r.TableID, lookup)
		if !ok || candidate.Type == "throw" {
			d.Trace = append(d.Trace, "RPDB continued after an empty/missing/throw table")
			continue
		}
		route = candidate
		d.TableID = r.TableID
		found = true
		break
	}
	if !found {
		route, found = routeTable(s, 254, lookup)
		d.TableID = 254
		d.Trace = append(d.Trace, "RPDB reached main")
	}
	if !found {
		d.Outcome = "unreachable"
		return d, nil
	}
	if route.Type == "unreachable" {
		d.Outcome = "blocked_unreachable_route"
		return d, nil
	}
	d.Interface = route.Interface
	guardPresent := false
	for _, r := range s.Resources {
		if r.Guard == nil {
			continue
		}
		guardPresent = true
		g := r.Guard
		if p.Direction == "reply" && g.ProtectReturn {
			for _, internal := range s.Environment.InternalRoutes {
				q, _ := netip.ParsePrefix(internal.Prefix)
				if q.Contains(lookup) && route.Interface != internal.Interface {
					d.Outcome = "blocked_return_path"
					d.Trace = append(d.Trace, "independent guard rejected incorrect LAN return path")
					return d, nil
				}
			}
		}
		if p.Direction == "original" && slices.Contains(g.Ingresses, p.Ingress) && !protected(s.Environment, dst) {
			if m := firstMatch(g.Matches, src, dst); m != nil && m.Action == "protect" {
				if !slices.Contains(m.AllowedInterfaces, route.Interface) {
					d.Outcome = "blocked_strict_guard"
					d.Trace = append(d.Trace, "independent guard prevented main/dwsplit fallback")
					return d, nil
				}
			}
		}
	}
	if p.Direction == "original" && !protected(s.Environment, dst) {
		for _, r := range s.Protections {
			if r.Guard != nil && slices.Contains(r.Guard.Ingresses, p.Ingress) {
				m := firstMatch(r.Guard.Matches, src, dst)
				if m != nil && m.Action == "protect" && (!guardPresent || !slices.Contains(m.AllowedInterfaces, route.Interface)) {
					d.Outcome = "unsafe_unprotected_fallback"
					d.Trace = append(d.Trace, "guard/classifier loss can permit fallback; this model does not claim protection when all safeguards are removed")
					return d, nil
				}
			}
		}
	}
	d.Outcome = "forward"
	return d, nil
}
