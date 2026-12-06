// Package netnslab writes real Linux nftables and policy routing resources only
// inside fresh disposable namespaces that it creates. It has no existing-device
// or arbitrary-namespace transport.
package netnslab

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"homelab-policy-controller/internal/executor"
)

const Schema = "hpc.netns-experiment/v1alpha1"

// Spec is a checked experiment input, not a device publication plan. The fields
// are private so callers cannot inject shell/nft fragments or change the target.
type Spec struct {
	plan executor.Plan
	env  executor.Environment
}

func Prepare(p *executor.Plan, e executor.Environment) (*Spec, error) {
	if err := executor.ValidateIsolationInput(p, e); err != nil {
		return nil, err
	}
	// The first kernel harness deliberately has one synthetic IPv4 topology.
	if e.Lease.Namespace != "hpc" || e.Lease.MarkMask != 0xff00 || e.Lease.HookPriority != -151 || !slices.Equal(e.Lease.Ingresses, []string{"lan-demo"}) || !slices.Equal(e.Lease.SourceCIDRs, []string{"192.0.2.0/24"}) || e.MainDefaultInterface != "wan-demo" || len(e.Bindings) != 2 || len(e.Interfaces) != 4 || len(e.InternalRoutes) != 1 || e.InternalRoutes[0] != (executor.Route{Prefix: "192.0.2.0/24", Type: "unicast", Interface: "lan-demo"}) {
		return nil, fmt.Errorf("kernel experiment requires the explicit synthetic executor-environment topology")
	}
	for i, b := range e.Bindings {
		if b.TableID != 200+i || b.RulePriority != 10000+i || b.Mark != uint32(0x100*(i+1)) || b.Interface != fmt.Sprintf("wg-demo-us%d", i+1) {
			return nil, fmt.Errorf("unsupported experiment binding")
		}
	}
	return &Spec{deep(*p), deep(e)}, nil
}

func deep[T any](v T) T {
	b, _ := json.Marshal(v)
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func set(values []string, quoted bool) string {
	v := slices.Clone(values)
	if quoted {
		for i := range v {
			v[i] = strconv.Quote(v[i])
		}
	}
	return "{ " + strings.Join(v, ", ") + " }"
}

func (s *Spec) resources() []executor.Resource {
	var rs []executor.Resource
	for _, op := range s.plan.Operations {
		rs = append(rs, deep(op.Resource))
	}
	return rs
}

// A cached compilation cannot authorize a new publication after the selected
// member's evidence expires. Already-applied flows are a separate lifecycle.
func (s *Spec) freshAt(at time.Time) error {
	for _, r := range s.resources() {
		if r.Classifier != nil {
			for _, m := range r.Classifier.Matches {
				if m.Action != "select" {
					continue
				}
				member := ""
				for _, b := range s.env.Bindings {
					if b.Mark == m.Mark {
						member = b.Egress
					}
				}
				fresh := false
				if h := s.plan.HealthSnapshot; h != nil {
					for _, v := range h.Members {
						if v.Egress == member {
							observed, e := time.Parse(time.RFC3339Nano, v.ObservedAt)
							fresh = e == nil && v.State == "healthy" && !at.Before(observed) && at.Sub(observed) <= time.Duration(h.MaxAgeSeconds)*time.Second
						}
					}
				}
				if !fresh {
					return fmt.Errorf("selected health evidence expired; compile again")
				}
			}
		}
	}
	return nil
}

func exclusions(e executor.Environment) []string {
	v := slices.Clone(e.ProtectedDestinations)
	for _, r := range e.InternalRoutes {
		v = append(v, r.Prefix)
	}
	return v
}

// ClassifierText is a whole owned table definition. Replacement is performed in
// one nft batch; no global ruleset flush, dwsplit edit, or shell interpretation.
func ClassifierText(rs []executor.Resource, e executor.Environment) string {
	var cl *executor.Classifier
	for _, r := range rs {
		if r.Classifier != nil {
			cl = r.Classifier
		}
	}
	if cl == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet hpc_class {\n chain prerouting {\n type filter hook prerouting priority %d; policy accept;\n", e.Lease.HookPriority)
	fmt.Fprintf(&b, " meta nfproto != ipv4 return\n iifname != %s return\n ct direction != original return\n", set(cl.Ingresses, true))
	fmt.Fprintf(&b, " ip daddr %s return\n meta l4proto != { tcp, udp } return\n", set(exclusions(e), false))
	for _, binding := range e.Bindings {
		fmt.Fprintf(&b, " ct mark & 0x%x == 0x%x meta mark set (meta mark & 0x%x) | 0x%x return\n", cl.Mask, binding.Mark, ^cl.Mask, binding.Mark)
	}
	b.WriteString(" meta mark != 0 return\n ct mark != 0 return\n ct state != new return\n")
	for _, m := range cl.Matches {
		fmt.Fprintf(&b, " ip saddr %s ip daddr %s ", set(m.Sources, false), set(m.Destinations, false))
		switch m.Action {
		case "delegate":
			b.WriteString("return\n")
		case "block":
			b.WriteString("drop\n")
		case "select":
			fmt.Fprintf(&b, "meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x return\n", ^cl.Mask, m.Mark, ^cl.Mask, m.Mark)
		}
	}
	b.WriteString(" }\n}\n")
	return b.String()
}

// GuardText retains complete ordered generations. Its forwarding check does
// not depend on marks or the classifier table. ct original daddr preserves the
// pre-DNAT match used by prerouting; reply routing uses the post-DNAT LAN address.
func GuardText(guards []executor.Resource, e executor.Environment) string {
	var b strings.Builder
	b.WriteString("table inet hpc_guard {\n chain forward {\n type filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, " iifname %s meta nfproto ipv6 drop\n", set(e.Lease.Ingresses, true))
	for _, r := range e.InternalRoutes {
		fmt.Fprintf(&b, " meta nfproto ipv4 ct direction reply ip daddr %s oifname != %q drop\n", r.Prefix, r.Interface)
	}
	for i := range guards {
		fmt.Fprintf(&b, " meta nfproto ipv4 ct direction original iifname %s jump generation_%d\n", set(e.Lease.Ingresses, true), i)
	}
	b.WriteString(" }\n")
	for i, g := range guards {
		fmt.Fprintf(&b, " chain generation_%d {\n ip daddr %s return\n", i, set(exclusions(e), false))
		for _, m := range g.Guard.Matches {
			match := fmt.Sprintf(" ip saddr %s ct original ip daddr %s ", set(m.Sources, false), set(m.Destinations, false))
			if m.Action == "delegate" {
				b.WriteString(match + "return\n")
				continue
			}
			b.WriteString(match + "meta l4proto { tcp, udp } oifname " + set(m.AllowedInterfaces, true) + " return\n")
			b.WriteString(match + "drop\n")
		}
		b.WriteString(" }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func routeArgs(t int, r executor.Route, verb string) []string {
	a := []string{"-4", "route", verb}
	if r.Type != "unicast" {
		a = append(a, r.Type)
	}
	a = append(a, r.Prefix, "table", strconv.Itoa(t), "proto", "242", "metric", strconv.Itoa(r.Metric))
	if r.Type == "unicast" {
		a = append(a, "dev", r.Interface)
	}
	return a
}

func ruleArgs(r executor.Rule, ingress, source, verb string) []string {
	return []string{"-4", "rule", verb, "pref", strconv.Itoa(r.Priority), "from", source, "iif", ingress, "fwmark", fmt.Sprintf("0x%x/0x%x", r.Mark, r.Mask), "lookup", strconv.Itoa(r.TableID), "protocol", "242"}
}
