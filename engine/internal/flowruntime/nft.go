package flowruntime

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

var SetNames = []string{"selected_1", "selected_2", "allow_1", "allow_2", "delegated", "live_1", "live_2", "live_source", "revoked"}

type Ledger map[string]map[string]int64

func Elements(c *policy.Config, e executor.Environment, s *State, now int64) Ledger {
	out := Ledger{}
	for _, n := range SetNames {
		out[n] = map[string]int64{}
	}
	if s == nil {
		return out
	}
	health := s.Snapshot(c, now, time.Now())
	for source, lease := range s.Clients {
		if lease.Blocked || lease.Until <= now {
			continue
		}
		liveUntil := min(lease.Until, s.Pulse+int64(Freshness(c)))
		if s.Pulse <= 0 || liveUntil <= now {
			continue
		}
		out["live_source"][source] = liveUntil
		for i, binding := range e.Bindings {
			member := s.Members[binding.Egress]
			if member.State == "healthy" && member.Instance != "" && member.Observed <= now && now-member.Observed <= int64(Freshness(c)) {
				out[fmt.Sprint("live_", i+1)][source] = min(liveUntil, member.Observed+int64(Freshness(c)))
			}
		}
	}
	put := func(set, key string, end int64) {
		if end > now && out[set][key] < end {
			out[set][key] = end
		}
	}
	blocked := map[string]bool{}
	for _, b := range s.Bindings {
		if b.Conflict && b.Until > now {
			blocked[b.Source+" . "+b.Address] = true
		}
	}
	for key := range blocked {
		parts := strings.Split(key, " . ")
		if len(parts) != 2 {
			continue
		}
		lease, ok := s.Clients[parts[0]]
		if ok && !lease.Blocked && lease.Until > now {
			put("revoked", key, lease.Until)
		}
	}
	for _, b := range s.Bindings {
		key := b.Source + " . " + b.Address
		l, ok := s.Clients[b.Source]
		if !ok || l.Blocked || (l.ID != b.LeaseID || l.Version != b.LeaseVersion) || b.Until <= now || l.Until <= now || blocked[key] {
			continue
		}
		end := min(b.Until, l.Until, s.Pulse+int64(Freshness(c)))
		d, err := policy.SelectGroup(c, b.Group, "ipv4", health)
		if err != nil {
			continue
		}
		if Delegated(d) {
			put("delegated", key, end)
			continue
		}
		for i, binding := range e.Bindings {
			member := s.Members[binding.Egress]
			fresh := member.State == "healthy" && member.Observed <= now && now-member.Observed <= int64(Freshness(c))
			if !fresh {
				continue
			}
			inGroup := false
			for _, candidate := range d.Candidates {
				if candidate.Egress == binding.Egress && candidate.Eligible {
					inGroup = true
				}
			}
			if !inGroup {
				continue
			}
			until := min(end, member.Observed+int64(Freshness(c)))
			put(fmt.Sprint("allow_", i+1), key, until)
			if d.Outcome == "select_egress" && d.Egress == binding.Egress {
				put(fmt.Sprint("selected_", i+1), key, until)
			}
		}
	}
	return out
}

// Definition is immutable. Only timeout-set elements change at runtime; one
// atomic nft batch updates all selections and guards. Unknown pairs fall closed.
func Definition(c *policy.Config, e executor.Environment) string {
	var b strings.Builder
	b.WriteString("table inet hpc_runtime {\n")
	for _, n := range SetNames {
		typ := "ipv4_addr . ipv4_addr"
		if strings.HasPrefix(n, "live_") {
			typ = "ipv4_addr"
		}
		fmt.Fprintf(&b, " set %s { type %s; flags timeout; gc-interval 100ms; }\n", n, typ)
	}
	b.WriteString(" chain publish_gate { drop; }\n")
	b.WriteString(" chain classify { type filter hook prerouting priority -153; policy accept;\n meta nfproto != ipv4 return\n iifname != \"lan-demo\" return\n ct direction != original return\n")
	b.WriteString(" ip daddr { 192.0.2.0/24, 203.0.113.240, 203.0.113.241 } return\n")
	// A source-wide explicit exception preceding domain rules retains dwsplit.
	for _, src := range Exceptions(c) {
		fmt.Fprintf(&b, " ip saddr %s return\n", src)
	}
	b.WriteString(" meta l4proto != tcp return\n tcp dport != 18080 return\n")
	for _, x := range e.Bindings {
		fmt.Fprintf(&b, " ct mark & 0xff00 == 0x%x meta mark set (meta mark & 0xffff00ff) | 0x%x return\n", x.Mark, x.Mark)
	}
	b.WriteString(" meta mark != 0 return\n ct mark != 0 return\n ct state != new return\n")
	for i, x := range e.Bindings {
		fmt.Fprintf(&b, " ip saddr . ip daddr @selected_%d meta mark set (meta mark & 0xffff00ff) | 0x%x ct mark set (ct mark & 0xffff00ff) | 0x%x return\n", i+1, x.Mark, x.Mark)
	}
	b.WriteString(" }\n chain return_guard {\n")
	for _, src := range Exceptions(c) {
		fmt.Fprintf(&b, " ip daddr %s return\n", src)
	}
	b.WriteString(" jump publish_gate\n ct original ip saddr . ct original ip daddr @revoked drop\n")
	for i, x := range e.Bindings {
		fmt.Fprintf(&b, " ct direction reply ct mark & 0xff00 == 0x%x ip daddr @live_%d iifname %q return\n", x.Mark, i+1, x.Interface)
	}
	b.WriteString(" ct direction reply ct mark { 100, 101, 102, 103, 104 } ip daddr @live_source iifname \"wan-demo\" return\n drop\n }\n")
	b.WriteString(" chain guard { type filter hook forward priority -11; policy accept;\n meta nfproto ipv4 oifname \"lan-demo\" ip daddr 192.0.2.0/24 jump return_guard\n iifname != \"lan-demo\" return\n meta nfproto ipv6 drop\n ip daddr { 192.0.2.0/24, 203.0.113.240, 203.0.113.241 } return\n")
	for _, src := range Exceptions(c) {
		fmt.Fprintf(&b, " ip saddr %s return\n", src)
	}
	b.WriteString(" ip saddr 192.0.2.0/24 jump publish_gate\n")
	b.WriteString(" ip saddr . ct original ip daddr @revoked drop\n")
	for i, x := range e.Bindings {
		fmt.Fprintf(&b, " ct state established ct mark & 0xff00 == 0x%x ip saddr @live_%d oifname %q return\n", x.Mark, i+1, x.Interface)
	}
	b.WriteString(" ct state established ct mark { 100, 101, 102, 103, 104 } ip saddr @live_source oifname \"wan-demo\" return\n")
	b.WriteString(" ip saddr . ct original ip daddr @delegated return\n")
	for i, x := range e.Bindings {
		fmt.Fprintf(&b, " meta l4proto tcp tcp dport 18080 ip saddr . ct original ip daddr @allow_%d oifname %q return\n", i+1, x.Interface)
	}
	b.WriteString(" ip saddr 192.0.2.0/24 drop\n }\n}\n")
	return b.String()
}
func Exceptions(c *policy.Config) []string {
	first := 1000
	apps := map[string]bool{}
	for _, a := range c.Applications {
		if len(a.Domains.Exact)+len(a.Domains.Suffix) > 0 {
			apps[a.ID] = true
		}
	}
	for _, p := range c.Policies {
		if p.Enabled {
			for _, a := range p.Match.Applications {
				if apps[a] && p.Priority < first {
					first = p.Priority
				}
			}
		}
	}
	out := []string{}
	plan, _ := policy.Compile(c)
	if plan == nil {
		return out
	}
	// Read the shared compiler's fully expanded source scope, rather than a
	// second implementation of source includes or VLAN assumptions.
	for _, p := range c.Policies {
		if !p.Enabled || p.Priority >= first || !p.Match.AnyDestination {
			continue
		}
		g, _ := policy.SelectGroup(c, p.Action.EgressGroup, "ipv4", nil)
		if !Delegated(g) {
			continue
		}
		for _, r := range plan.Resources {
			if r.Kind == "policy_rule" && r.ID == p.ID {
				var cr policy.CompiledRule
				if json.Unmarshal(r.Desired, &cr) == nil {
					out = append(out, cr.SourceIPv4...)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
