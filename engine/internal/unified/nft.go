package unified

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// OffloadBit selects a dedicated mark bit outside Runtime.MarkMask to carry per-flow
// flowtable/NSS offload eligibility into the forward chain without disturbing ip rules.
func OffloadBit(mask uint32) uint32 {
	if mask&0x00010000 == 0 {
		return 0x00010000
	}
	for bit := 31; bit >= 0; bit-- {
		candidate := uint32(1) << bit
		if mask&candidate == 0 {
			return candidate
		}
	}
	return 0
}

// WGTrackSlot maps one WireGuard egress interface to a dedicated non-routing ct mark
// tag so conntrack events and snapshots can attribute traffic per metered channel.
type WGTrackSlot struct {
	Slot      uint32
	Tag       uint32
	EgressID  string
	Device    string
	TunnelIPs []string
}

// WGTrackSpec describes the non-overlapping ct mark bitmask and per-egress tags used to
// track WireGuard egress traffic in the forward chain.
type WGTrackSpec struct {
	Mask       uint32
	Shift      uint
	Slots      []WGTrackSlot
	BySlot     map[uint32]WGTrackSlot
	ByTunnelIP map[string]WGTrackSlot
}

// ComputeWGTrackSpec allocates non-overlapping ct mark bits outside routing/offload/tproxy
// marks and assigns deterministic slot tags to each configured WireGuard egress.
func ComputeWGTrackSpec(c *Config, snap RuntimeSnapshot) WGTrackSpec {
	if c == nil {
		return WGTrackSpec{}
	}
	var wgEgresses []Egress
	for _, e := range c.Egresses {
		if e.Type == "wireguard" {
			wgEgresses = append(wgEgresses, e)
		}
	}
	if len(wgEgresses) == 0 {
		return WGTrackSpec{}
	}
	slices.SortStableFunc(wgEgresses, func(a, b Egress) int {
		return cmp.Compare(a.ID, b.ID)
	})
	used := c.Runtime.MarkMask | OffloadBit(c.Runtime.MarkMask) | c.Runtime.TProxyMark
	mask, shift := wgTrackBitRange(used, len(wgEgresses))
	if mask == 0 {
		return WGTrackSpec{}
	}
	maxSlots := int(mask >> shift)
	spec := WGTrackSpec{
		Mask:       mask,
		Shift:      shift,
		BySlot:     make(map[uint32]WGTrackSlot, len(wgEgresses)),
		ByTunnelIP: make(map[string]WGTrackSlot),
	}
	for i, e := range wgEgresses {
		slotNum := uint32(i + 1)
		if int(slotNum) > maxSlots {
			break
		}
		dev := resolvedDevice(e, snap)
		if dev == "" {
			dev = e.Interface
		}
		var tunIPs []string
		if info, ok := snap.Interfaces[e.ID]; ok {
			for _, p := range info.IPv4Addrs {
				if p.Addr().Is4() {
					tunIPs = append(tunIPs, p.Addr().String())
				}
			}
		}
		slot := WGTrackSlot{
			Slot:      slotNum,
			Tag:       slotNum << shift,
			EgressID:  e.ID,
			Device:    dev,
			TunnelIPs: tunIPs,
		}
		spec.Slots = append(spec.Slots, slot)
		spec.BySlot[slotNum] = slot
		for _, ip := range tunIPs {
			spec.ByTunnelIP[ip] = slot
		}
	}
	return spec
}

func wgTrackBitRange(used uint32, needSlots int) (mask uint32, shift uint) {
	if used&0xff000000 == 0 {
		return 0xff000000, 24
	}
	type run struct {
		lo, width int
	}
	var runs []run
	bit := 31
	for bit >= 0 {
		if used&(uint32(1)<<bit) != 0 {
			bit--
			continue
		}
		hi := bit
		for bit > 0 && (used&(uint32(1)<<(bit-1))) == 0 {
			bit--
		}
		lo := bit
		w := hi - lo + 1
		if w > 8 {
			lo = hi - 7
			w = 8
		}
		runs = append(runs, run{lo: lo, width: w})
		bit--
	}
	if len(runs) == 0 {
		return 0, 0
	}
	best := runs[0]
	for _, r := range runs {
		if (1<<r.width)-1 >= needSlots {
			best = r
			break
		}
		if r.width > best.width {
			best = r
		}
	}
	return ((uint32(1) << best.width) - 1) << best.lo, uint(best.lo)
}

// RuntimeSnapshot captures resolved interfaces, active group selections, and set state
// for rendering nftables rules.
type RuntimeSnapshot struct {
	Interfaces    map[string]InterfaceInfo // keyed by Egress.ID
	ActiveMember  map[string]string        // keyed by EgressGroup.ID -> active Egress.ID
	ExistDevices  map[string]bool          // existing kernel link names
	BootReleased  bool
	EmergencyMode bool
}

// RuleCounter aggregates live nftables packet/byte counters per Policy.ID.
type RuleCounter struct {
	PolicyID string `json:"policy_id"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

// ParseRuleCounters extracts per-policy packet/byte totals from `nft -j list table` output.
func ParseRuleCounters(rawJSON []byte) map[string]RuleCounter {
	out := map[string]RuleCounter{}
	if len(rawJSON) == 0 {
		return out
	}
	var doc struct {
		NFTables []struct {
			Rule *struct {
				Chain   string `json:"chain"`
				Comment string `json:"comment"`
				Expr    []struct {
					Counter *struct {
						Packets uint64 `json:"packets"`
						Bytes   uint64 `json:"bytes"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		return out
	}
	for _, item := range doc.NFTables {
		r := item.Rule
		if r == nil || !strings.HasPrefix(r.Comment, "p:") {
			continue
		}
		pid := strings.TrimPrefix(r.Comment, "p:")
		if idx := strings.IndexByte(pid, ':'); idx >= 0 {
			pid = pid[:idx]
		}
		if pid == "" {
			continue
		}
		rc := out[pid]
		rc.PolicyID = pid
		for _, ex := range r.Expr {
			if ex.Counter != nil {
				rc.Packets += ex.Counter.Packets
				rc.Bytes += ex.Counter.Bytes
			}
		}
		out[pid] = rc
	}
	return out
}

// RenderBootGuard renders the early pre-conntrack startup/shutdown gate table.
func RenderBootGuard(c *Config) string {
	bg := c.BootGuard
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", bg.TableName)
	fmt.Fprintf(&b, "\tchain gate {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook prerouting priority %d; policy accept;\n", bg.HookPriority)
	if bg.AllowRouterLocal {
		b.WriteString("\t\tfib daddr type local accept\n")
	}
	if len(bg.LANInterfaces) > 0 && len(bg.SourceCIDRs) > 0 && len(bg.DestinationCIDRs) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %s ip saddr %s ip daddr %s counter drop\n",
			nftSet(bg.LANInterfaces, true),
			nftSet(bg.SourceCIDRs, false),
			nftSet(bg.DestinationCIDRs, false))
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// RenderTableInit creates the unified nftables table, carrier sets, geo/region/ASN sets,
// dynamic DNS timeout sets, optional flowtable, and initial chains.
func RenderTableInit(c *Config, snap RuntimeSnapshot) string {
	var b strings.Builder
	t := c.Runtime.NFTTable
	fmt.Fprintf(&b, "table inet %s {\n", t)
	for _, name := range sortedKeys(c.CarrierLists.Sources) {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n", name)
	}
	for _, name := range requiredGeoSetNames(c) {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n", name)
	}
	for _, name := range DynamicSetNames(c) {
		setType := "ipv4_addr"
		if c.DNSRouter.PerSourceBinding {
			setType = "ipv4_addr . ipv4_addr"
		}
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t\tflags timeout\n\t}\n", name, setType)
	}
	if c.Runtime.OffloadFlowtable.Enabled {
		if devs := flowtableDevices(c, snap); len(devs) > 0 {
			writeFlowtableBlock(&b, c.Runtime.OffloadFlowtable, devs)
		}
	}
	b.WriteString("\tchain prerouting {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook prerouting priority %d; policy accept;\n", c.Runtime.HookPriority)
	writePreroutingRules(&b, c, snap)
	b.WriteString("\t}\n")

	b.WriteString("\tchain output {\n")
	fmt.Fprintf(&b, "\t\ttype route hook output priority %d; policy accept;\n", c.Runtime.HookPriority)
	writeOutputRules(&b, c, snap)
	b.WriteString("\t}\n")

	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority filter; policy accept;\n")
	writeForwardRules(&b, c, snap)
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// RenderChainSync updates prerouting/output/forward chains (and ensures newly added
// geo/dynamic set declarations and flowtable devices) atomically in one nft batch
// without deleting the table or flushing loaded carrier/geo/dynamic CIDR sets.
func RenderChainSync(c *Config, snap RuntimeSnapshot) string {
	var b strings.Builder
	t := c.Runtime.NFTTable

	for _, name := range sortedKeys(c.CarrierLists.Sources) {
		fmt.Fprintf(&b, "add set inet %s %s { type ipv4_addr; flags interval; }\n", t, name)
	}
	for _, name := range requiredGeoSetNames(c) {
		fmt.Fprintf(&b, "add set inet %s %s { type ipv4_addr; flags interval; }\n", t, name)
	}
	for _, name := range DynamicSetNames(c) {
		setType := "ipv4_addr"
		if c.DNSRouter.PerSourceBinding {
			setType = "ipv4_addr . ipv4_addr"
		}
		fmt.Fprintf(&b, "add set inet %s %s { type %s; flags timeout; }\n", t, name, setType)
	}

	fmt.Fprintf(&b, "flush chain inet %s prerouting\n", t)
	fmt.Fprintf(&b, "flush chain inet %s output\n", t)
	fmt.Fprintf(&b, "flush chain inet %s forward\n", t)

	if c.Runtime.OffloadFlowtable.Enabled {
		fmt.Fprintf(&b, "delete flowtable inet %s %s\n", t, c.Runtime.OffloadFlowtable.Name)
		if devs := flowtableDevices(c, snap); len(devs) > 0 {
			fmt.Fprintf(&b, "add flowtable inet %s %s { hook ingress priority %d; devices = %s;",
				t, c.Runtime.OffloadFlowtable.Name, c.Runtime.OffloadFlowtable.HookPriority, nftSet(devs, false))
			if c.Runtime.OffloadFlowtable.HardwareOffload {
				b.WriteString(" flags offload;")
			}
			b.WriteString(" }\n")
		}
	}

	writeRuleLines(&b, fmt.Sprintf("add rule inet %s prerouting ", t), func(sb *strings.Builder) {
		writePreroutingRules(sb, c, snap)
	})
	writeRuleLines(&b, fmt.Sprintf("add rule inet %s output ", t), func(sb *strings.Builder) {
		writeOutputRules(sb, c, snap)
	})
	writeRuleLines(&b, fmt.Sprintf("add rule inet %s forward ", t), func(sb *strings.Builder) {
		writeForwardRules(sb, c, snap)
	})
	return b.String()
}

func requiredGeoSetNames(c *Config) []string {
	reqCC, reqReg, reqASN := referencedGeoDims(c)
	var names []string
	for _, cc := range reqCC {
		names = append(names, GeoCountrySetName(cc))
	}
	for _, reg := range reqReg {
		names = append(names, GeoRegionSetName(reg))
	}
	for _, asn := range reqASN {
		names = append(names, GeoASNSetName(asn))
	}
	slices.Sort(names)
	return names
}

func writeFlowtableBlock(b *strings.Builder, ft FlowtableConfig, devs []string) {
	fmt.Fprintf(b, "\tflowtable %s {\n\t\thook ingress priority %d\n\t\tdevices = %s\n",
		ft.Name, ft.HookPriority, nftSet(devs, false))
	if ft.HardwareOffload {
		b.WriteString("\t\tflags offload\n")
	}
	b.WriteString("\t}\n")
}

func writeRuleLines(b *strings.Builder, prefix string, fn func(*strings.Builder)) {
	var raw strings.Builder
	fn(&raw)
	for _, line := range strings.Split(raw.String(), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			b.WriteString(prefix)
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
}

func hasAnyProxyEgress(c *Config) bool {
	for _, e := range c.Egresses {
		if e.Type == "proxy_tproxy" || e.Type == "airport_group" {
			return true
		}
	}
	return false
}

func writePreroutingRules(b *strings.Builder, c *Config, snap RuntimeSnapshot) {
	mask := c.Runtime.MarkMask
	offBit := OffloadBit(mask)
	fullMask := mask | offBit
	invFull := ^fullMask

	b.WriteString("\t\tmeta nfproto != ipv4 accept\n")
	if targets := probeICMPTargets(c); len(targets) > 0 {
		fmt.Fprintf(b, "\t\tip protocol icmp icmp type echo-reply ip saddr %s accept\n", nftSet(targets, false))
	}
	if hasAnyProxyEgress(c) && c.Runtime.TProxyMark != 0 {
		fmt.Fprintf(b, "\t\tmeta mark & 0x%x != 0 accept\n", c.Runtime.TProxyMark)
	}
	fmt.Fprintf(b, "\t\tmeta mark & 0x%x != 0 accept\n", mask)

	// Pin new inbound WAN connections to their ingress egress mark so replies return out the same WAN.
	var wanDevs []string
	if c.Runtime.InboundCTRestore {
		for _, e := range c.Egresses {
			if e.Type == "proxy_tproxy" || e.Type == "airport_group" {
				continue
			}
			dev := resolvedDevice(e, snap)
			if dev == "" {
				continue
			}
			wanDevs = append(wanDevs, dev)
			eMark := e.Mark
			if e.Offload && c.Runtime.OffloadFlowtable.Enabled && e.Type != "tun" {
				eMark |= offBit
			}
			fmt.Fprintf(b, "\t\tiifname %q ct state new ct mark set (ct mark & 0x%x) | 0x%x accept\n", dev, invFull, eMark)
		}
		if len(wanDevs) > 0 {
			slices.Sort(wanDevs)
			wanDevs = slices.Compact(wanDevs)
			fmt.Fprintf(b, "\t\tiifname %s accept\n", nftSet(wanDevs, true))
		}
	}

	// Restore connection mark for both established/related flows (including inbound replies)
	// and retransmitted/UDP packets still in ct state new.
	fmt.Fprintf(b, "\t\tct direction reply ct mark & 0x%x != 0 meta mark set ct mark & 0x%x accept\n", mask, fullMask)
	fmt.Fprintf(b, "\t\tct direction original ct mark & 0x%x != 0 meta mark set ct mark & 0x%x accept\n", mask, fullMask)

	writePolicyRules(b, c, snap, false, offBit, invFull)
}

func writeOutputRules(b *strings.Builder, c *Config, snap RuntimeSnapshot) {
	mask := c.Runtime.MarkMask
	offBit := OffloadBit(mask)
	fullMask := mask | offBit
	invFull := ^fullMask

	b.WriteString("\t\tmeta nfproto != ipv4 accept\n")
	b.WriteString("\t\toifname \"lo\" accept\n")
	if targets := probeICMPTargets(c); len(targets) > 0 {
		fmt.Fprintf(b, "\t\tip protocol icmp icmp type echo-request ip daddr %s accept\n", nftSet(targets, false))
	}
	if hasAnyProxyEgress(c) && c.Runtime.SingBoxRoutingMark != 0 {
		fmt.Fprintf(b, "\t\tmeta mark == 0x%x accept\n", c.Runtime.SingBoxRoutingMark)
	}
	b.WriteString("\t\tmeta mark != 0 accept\n")
	fmt.Fprintf(b, "\t\tct direction reply ct mark & 0x%x != 0 meta mark set ct mark & 0x%x accept\n", mask, fullMask)
	fmt.Fprintf(b, "\t\tct direction original ct mark & 0x%x != 0 meta mark set ct mark & 0x%x accept\n", mask, fullMask)

	writePolicyRules(b, c, snap, true, offBit, invFull)
}

func writePolicyRules(b *strings.Builder, c *Config, snap RuntimeSnapshot, outputOnly bool, offBit, invFull uint32) {
	groups := map[string]EgressGroup{}
	for _, g := range c.EgressGroups {
		groups[g.ID] = g
	}
	egresses := map[string]Egress{}
	for _, e := range c.Egresses {
		egresses[e.ID] = e
	}
	scopes := map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = s
	}
	apps := map[string]Application{}
	for _, a := range c.Applications {
		apps[a.ID] = a
	}

	policies := slices.Clone(c.Policies)
	slices.SortStableFunc(policies, func(a, b Policy) int {
		if x := cmp.Compare(a.Priority, b.Priority); x != 0 {
			return x
		}
		return cmp.Compare(a.ID, b.ID)
	})

	tproxyInv := ^c.Runtime.TProxyMark

	for _, p := range policies {
		if !p.Enabled {
			continue
		}

		iifs := slices.Clone(p.Match.IIFNames)
		srcCIDRs := slices.Clone(p.Match.SourceCIDRs)
		srcMACs := slices.Clone(p.Match.SourceMACs)
		for _, sid := range p.Match.SourceScopes {
			if exp, err := ExpandSourceScope(scopes, sid, map[string]bool{}); err == nil {
				iifs = append(iifs, exp.IIFNames...)
				srcCIDRs = append(srcCIDRs, exp.SourceCIDRs...)
				srcMACs = append(srcMACs, exp.SourceMACs...)
			}
		}
		iifs = compactStrings(iifs)
		srcCIDRs = compactStrings(srcCIDRs)
		srcMACs = compactStrings(srcMACs)

		if outputOnly && (len(iifs) > 0 || len(srcMACs) > 0 || (len(srcCIDRs) > 0) || (c.DNSRouter.PerSourceBinding && policyRequiresDynSet(c, p))) {
			continue
		}

		// Determine verdict action and active egress.
		verdict := ""
		isTProxy := false
		if p.Action.Block {
			verdict = fmt.Sprintf("counter drop comment %q", "p:"+p.ID)
		} else {
			g := groups[p.Action.EgressGroup]
			activeID, hasSnap := snap.ActiveMember[g.ID]
			allowAirport := g.AllowAirportFallback == nil || *g.AllowAirportFallback
			if !hasSnap && activeID == "" && len(g.Members) > 0 {
				for _, mid := range g.Members {
					eg := egresses[mid]
					if !allowAirport && (eg.Tier == "airport_fallback" || eg.Type == "airport_group") {
						continue
					}
					activeID = mid
					break
				}
			}
			active := egresses[activeID]
			if activeID != "" && !allowAirport && (active.Tier == "airport_fallback" || active.Type == "airport_group") {
				activeID = ""
			}

			if activeID == "" {
				// Live health reports all permitted members down (e.g. allow_airport_fallback=false).
				verdict = fmt.Sprintf("counter drop comment %q", "p:"+p.ID+":down")
			} else if active.Type == "proxy_tproxy" || active.Type == "airport_group" {
				if outputOnly {
					// tproxy statement is valid in prerouting hook only.
					continue
				}
				isTProxy = true
				verdict = fmt.Sprintf("tproxy ip to 127.0.0.1:%d meta mark set (meta mark & 0x%x) | 0x%x counter accept comment %q",
					active.TProxyPort, tproxyInv, c.Runtime.TProxyMark, "p:"+p.ID)
			} else {
				if outputOnly && active.Type == "tun" {
					continue
				}
				markVal := g.Mark
				allowOffload := active.Offload
				if p.Action.Offload != nil {
					allowOffload = *p.Action.Offload
				}
				if allowOffload && c.Runtime.OffloadFlowtable.Enabled && active.Type != "tun" {
					markVal |= offBit
				}
				verdict = fmt.Sprintf("meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter accept comment %q",
					invFull, markVal, invFull, markVal, "p:"+p.ID)
			}
		}

		// Merge application L4 & destination selectors.
		protos := slices.Clone(p.Match.Protocols)
		dports := slices.Clone(p.Match.DestPorts)
		destCIDRs := slices.Clone(p.Match.DestCIDRs)
		countries := slices.Clone(p.Match.Countries)
		regions := slices.Clone(p.Match.Regions)
		asns := slices.Clone(p.Match.ASNs)
		for _, aid := range p.Match.Applications {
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
		}
		protos = compactLower(protos)
		dports = compactStrings(dports)
		destCIDRs = compactStrings(destCIDRs)

		// Build shared source & exclude prefix clauses.
		var shared []string
		if len(iifs) > 0 {
			shared = append(shared, "iifname "+nftSet(iifs, true))
		}
		if len(srcCIDRs) > 0 {
			shared = append(shared, "ip saddr "+nftSet(srcCIDRs, false))
		}
		if len(srcMACs) > 0 && !outputOnly {
			shared = append(shared, "ether saddr "+nftSet(srcMACs, false))
		}
		if len(p.Match.Exclude.SourceCIDRs) > 0 {
			shared = append(shared, "ip saddr != "+nftSet(p.Match.Exclude.SourceCIDRs, false))
		}
		if len(p.Match.Exclude.DestCIDRs) > 0 {
			shared = append(shared, "ip daddr != "+nftSet(p.Match.Exclude.DestCIDRs, false))
		}
		for _, rawCC := range p.Match.Exclude.Countries {
			if cc := NormalizeCountryCode(rawCC); cc != "" {
				shared = append(shared, "ip daddr != @"+GeoCountrySetName(cc))
			}
		}
		for _, rawReg := range p.Match.Exclude.Regions {
			if reg := NormalizeRegionCode(rawReg); reg != "" {
				shared = append(shared, "ip daddr != @"+GeoRegionSetName(reg))
			}
		}

		// Build L4 protocol/port branches.
		l4Clauses := buildL4Clauses(protos, p.Match.SourcePorts, dports, p.Match.Exclude.DestPorts, isTProxy)
		if len(l4Clauses) == 0 {
			continue
		}

		// Build OR-combined destination clauses.
		var destClauses []string
		if policyRequiresDynSet(c, p) {
			if c.DNSRouter.PerSourceBinding && !outputOnly {
				destClauses = append(destClauses, "ip saddr . ip daddr @"+DynamicSetName(p.ID))
			} else {
				destClauses = append(destClauses, "ip daddr @"+DynamicSetName(p.ID))
			}
		}
		for _, cs := range p.Match.CarrierSets {
			destClauses = append(destClauses, "ip daddr @"+cs)
		}
		if len(destCIDRs) > 0 {
			destClauses = append(destClauses, "ip daddr "+nftSet(destCIDRs, false))
		}
		seenCC := map[string]bool{}
		for _, rawCC := range countries {
			if cc := NormalizeCountryCode(rawCC); cc != "" && !seenCC[cc] {
				seenCC[cc] = true
				destClauses = append(destClauses, "ip daddr @"+GeoCountrySetName(cc))
			}
		}
		seenReg := map[string]bool{}
		for _, rawReg := range regions {
			if reg := NormalizeRegionCode(rawReg); reg != "" && !seenReg[reg] {
				seenReg[reg] = true
				destClauses = append(destClauses, "ip daddr @"+GeoRegionSetName(reg))
			}
		}
		seenASN := map[uint32]bool{}
		for _, asn := range asns {
			if asn != 0 && !seenASN[asn] {
				seenASN[asn] = true
				destClauses = append(destClauses, "ip daddr @"+GeoASNSetName(asn))
			}
		}
		if len(destClauses) == 0 {
			destClauses = []string{""}
		}

		for _, dest := range destClauses {
			for _, l4 := range l4Clauses {
				b.WriteString("\t\t")
				var parts []string
				parts = append(parts, shared...)
				if l4 != "" {
					parts = append(parts, l4)
				}
				if dest != "" {
					parts = append(parts, dest)
				}
				parts = append(parts, verdict)
				b.WriteString(strings.Join(parts, " "))
				b.WriteByte('\n')
			}
		}
	}
}

func buildL4Clauses(protos, sports, dports, excDports []string, isTProxy bool) []string {
	hasPorts := len(sports) > 0 || len(dports) > 0
	hasExcPorts := len(excDports) > 0

	if len(protos) == 0 && !hasPorts && !hasExcPorts {
		if isTProxy {
			return []string{"meta l4proto { tcp, udp }"}
		}
		return []string{""}
	}

	effectiveProtos := protos
	if len(effectiveProtos) == 0 {
		if isTProxy {
			effectiveProtos = []string{"tcp", "udp"}
		} else if hasPorts || hasExcPorts {
			effectiveProtos = []string{"tcp", "udp"}
		}
	}

	var out []string
	for _, pr := range effectiveProtos {
		switch pr {
		case "icmp":
			if isTProxy || hasPorts {
				continue
			}
			out = append(out, "meta l4proto icmp")
		case "tcp", "udp":
			var segs []string
			segs = append(segs, "meta l4proto "+pr)
			if len(sports) > 0 {
				segs = append(segs, pr+" sport "+nftSet(sports, false))
			}
			if len(dports) > 0 {
				segs = append(segs, pr+" dport "+nftSet(dports, false))
			}
			if hasExcPorts {
				segs = append(segs, pr+" dport != "+nftSet(excDports, false))
			}
			out = append(out, strings.Join(segs, " "))
		}
	}
	if len(protos) == 0 && !hasPorts && hasExcPorts && !isTProxy {
		// Allow non-TCP/UDP protocols (e.g. ICMP) when only exclude.dest_ports was given.
		out = append(out, "meta l4proto != { tcp, udp }")
	}
	return out
}

func compactLower(v []string) []string {
	if len(v) == 0 {
		return nil
	}
	out := make([]string, 0, len(v))
	for _, item := range v {
		if s := strings.ToLower(strings.TrimSpace(item)); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func writeForwardRules(b *strings.Builder, c *Config, snap RuntimeSnapshot) {
	if spec := ComputeWGTrackSpec(c, snap); spec.Mask != 0 {
		invMask := ^spec.Mask
		for _, slot := range spec.Slots {
			if slot.Device == "" {
				continue
			}
			if len(snap.ExistDevices) > 0 && !snap.ExistDevices[slot.Device] {
				continue
			}
			fmt.Fprintf(b, "\t\toifname %q ct mark & 0x%x == 0 ct mark set (ct mark & 0x%x) | 0x%x\n",
				slot.Device, spec.Mask, invMask, slot.Tag)
		}
	}
	if !c.Runtime.OffloadFlowtable.Enabled {
		return
	}
	if len(flowtableDevices(c, snap)) == 0 {
		return
	}
	offBit := OffloadBit(c.Runtime.MarkMask)
	if offBit != 0 {
		fmt.Fprintf(b, "\t\tmeta l4proto { tcp, udp } ct state established meta mark & 0x%x != 0 flow add @%s\n",
			offBit, c.Runtime.OffloadFlowtable.Name)
		return
	}
	// Fallback when all 32 mark bits are claimed by MarkMask: offload only when no non-offload group exists.
	var marks []string
	egresses := map[string]Egress{}
	for _, e := range c.Egresses {
		egresses[e.ID] = e
	}
	for _, g := range c.EgressGroups {
		activeID := snap.ActiveMember[g.ID]
		if activeID == "" && len(g.Members) > 0 {
			activeID = g.Members[0]
		}
		if egresses[activeID].Offload && egresses[activeID].Type != "tun" && egresses[activeID].Type != "proxy_tproxy" && egresses[activeID].Type != "airport_group" {
			marks = append(marks, fmt.Sprintf("0x%x", g.Mark))
		}
	}
	if len(marks) > 0 {
		fmt.Fprintf(b, "\t\tmeta l4proto { tcp, udp } ct state established meta mark %s flow add @%s\n",
			nftSet(marks, false), c.Runtime.OffloadFlowtable.Name)
	}
}

func flowtableDevices(c *Config, snap RuntimeSnapshot) []string {
	var candidates []string
	seen := map[string]bool{}
	add := func(dev string) {
		if dev == "" || seen[dev] {
			return
		}
		if len(snap.ExistDevices) > 0 && !snap.ExistDevices[dev] {
			return
		}
		seen[dev] = true
		candidates = append(candidates, dev)
	}
	for _, dev := range c.Runtime.OffloadFlowtable.Devices {
		add(dev)
	}
	for _, dev := range c.BootGuard.LANInterfaces {
		add(dev)
	}
	for _, e := range c.Egresses {
		if e.Offload && e.Type != "tun" && e.Type != "proxy_tproxy" && e.Type != "airport_group" {
			add(resolvedDevice(e, snap))
		}
	}
	slices.Sort(candidates)
	return candidates
}

func resolvedDevice(e Egress, snap RuntimeSnapshot) string {
	if info, ok := snap.Interfaces[e.ID]; ok && info.Device != "" {
		return info.Device
	}
	if e.Device != "" {
		return e.Device
	}
	return ""
}

func probeICMPTargets(c *Config) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range c.Egresses {
		if e.Probe.Method == "icmp" {
			for _, t := range e.Probe.Targets {
				if !seen[t] {
					seen[t] = true
					out = append(out, t)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func nftSet(vals []string, quote bool) string {
	if len(vals) == 1 {
		if quote {
			return strconv.Quote(vals[0])
		}
		return vals[0]
	}
	items := make([]string, len(vals))
	for i, v := range vals {
		if quote {
			items[i] = strconv.Quote(v)
		} else {
			items[i] = v
		}
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// BootGuardManager controls the early startup/shutdown barrier table.
type BootGuardManager struct {
	mu       sync.Mutex
	cfg      *Config
	backend  NetBackend
	released bool
}

// NewBootGuardManager creates a manager for the configured boot_guard table.
func NewBootGuardManager(cfg *Config, backend NetBackend) *BootGuardManager {
	return &BootGuardManager{cfg: cfg, backend: backend}
}

// Arm atomically installs or resets the blocking boot-guard table before traffic flows.
func (m *BootGuardManager) Arm(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.BootGuard.Enabled {
		return nil
	}
	exists, _, err := m.backend.ListNFTTable(ctx, m.cfg.BootGuard.TableName)
	if err != nil {
		return err
	}
	var batch strings.Builder
	if exists {
		fmt.Fprintf(&batch, "delete table inet %s\n", m.cfg.BootGuard.TableName)
	}
	batch.WriteString(RenderBootGuard(m.cfg))
	if _, err := m.backend.RunNFT(ctx, batch.String()); err != nil {
		return err
	}
	m.released = false
	return nil
}

// Release flushes the boot-guard gate chain once sets and preferred egress routes are verified.
func (m *BootGuardManager) Release(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.BootGuard.Enabled || m.released {
		return nil
	}
	exists, _, err := m.backend.ListNFTTable(ctx, m.cfg.BootGuard.TableName)
	if err != nil {
		return err
	}
	if !exists {
		m.released = true
		return nil
	}
	if _, err := m.backend.RunNFT(ctx, fmt.Sprintf("flush chain inet %s gate\n", m.cfg.BootGuard.TableName)); err != nil {
		return err
	}
	m.released = true
	return nil
}

// Disarm removes the boot-guard table completely.
func (m *BootGuardManager) Disarm(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.released = false
	return m.backend.DeleteNFTTable(ctx, m.cfg.BootGuard.TableName)
}

// IsReleased reports whether the boot barrier has already been opened.
func (m *BootGuardManager) IsReleased() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.cfg.BootGuard.Enabled || m.released
}
