package unified

import (
	"bufio"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"homelab-policy-controller/internal/policy"
)

// DefaultCarrierSources returns the standard china-operator-ip sources with mirror fallbacks.
func DefaultCarrierSources() map[string]CarrierSource {
	rawBase := "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists"
	cdnBase := "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists"
	ghfBase := "https://ghfast.top/" + rawBase
	makeSource := func(txt, list string, required bool) CarrierSource {
		return CarrierSource{
			File:     list,
			URLs:     []string{rawBase + "/" + txt, cdnBase + "/" + txt, ghfBase + "/" + txt},
			Required: required,
		}
	}
	return map[string]CarrierSource{
		"ct4":   makeSource("chinanet.txt", "chinanet.list", true),
		"cu4":   makeSource("unicom.txt", "unicom.list", false),
		"cmcc4": makeSource("cmcc.txt", "cmcc.list", false),
		"cn4":   makeSource("china.txt", "china.list", true),
	}
}

// ParseUCI reads a single OpenWrt UCI config file and returns section->option->value maps.
func ParseUCI(data []byte) map[string]map[string]string {
	out := map[string]map[string]string{}
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitUCIFields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "config":
			name := fields[1]
			if len(fields) >= 3 {
				name = fields[2]
			}
			cur = name
			if out[cur] == nil {
				out[cur] = map[string]string{}
			}
		case "option":
			if cur != "" && len(fields) >= 3 {
				out[cur][fields[1]] = fields[2]
			}
		}
	}
	return out
}

func splitUCIFields(line string) []string {
	var fields []string
	var cur strings.Builder
	var quote rune
	inTok := false
	for _, r := range line {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
			inTok = true
		case ' ', '\t':
			if inTok {
				fields = append(fields, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if inTok {
		fields = append(fields, cur.String())
	}
	return fields
}

// ImportDWSplitUCI converts legacy /etc/config/dwsplit and optional /etc/config/dwsplit_boot
// contents into a UnifiedEgressPolicy Config.
func ImportDWSplitUCI(dwsplitUCI, bootUCI []byte, listsDir string) (*Config, error) {
	sections := ParseUCI(dwsplitUCI)
	main := sections["main"]
	if main == nil {
		return nil, fmt.Errorf("missing 'main' section in dwsplit UCI config")
	}

	ifDef := strings.TrimSpace(main["if_default"])
	ifCT := strings.TrimSpace(main["if_ct"])
	ifCU := strings.TrimSpace(main["if_cu"])
	ifCMCC := strings.TrimSpace(main["if_cmcc"])
	ifOther := strings.TrimSpace(main["if_other"])
	ifProxy := strings.TrimSpace(main["if_proxy"])
	ifEmergency := strings.TrimSpace(main["if_emergency"])

	pingTarget := strings.TrimSpace(main["emergency_ping"])
	if ip, err := netip.ParseAddr(pingTarget); err != nil || !ip.Is4() {
		pingTarget = "223.5.5.5"
	}
	emgInterval, _ := strconv.Atoi(strings.TrimSpace(main["emergency_check"]))
	if emgInterval <= 0 {
		emgInterval = 30
	}
	autoUpdate := main["auto_update"] != "0"

	cfg := &Config{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata: Metadata{
			Name:    "dwsplit-migrated",
			Version: "1.0.0",
		},
		Runtime: DefaultRuntime(),
		CarrierLists: CarrierLists{
			AutoUpdate: autoUpdate,
			Sources:    DefaultCarrierSources(),
		},
	}
	if listsDir != "" {
		cfg.Runtime.DataDir = filepath.Clean(listsDir)
	}

	if len(bootUCI) > 0 {
		bsec := ParseUCI(bootUCI)["main"]
		if bsec != nil {
			maxWait, _ := strconv.Atoi(strings.TrimSpace(bsec["max_wait"]))
			cfg.BootGuard = BootGuardConfig{
				Enabled:          bsec["enabled"] == "1",
				AllowRouterLocal: true,
				MaxWaitSeconds:   max(0, maxWait),
			}
			if dev := strings.TrimSpace(bsec["device"]); dev != "" {
				cfg.BootGuard.LANInterfaces = []string{dev}
			}
			if src := strings.TrimSpace(bsec["source"]); src != "" {
				cfg.BootGuard.SourceCIDRs = []string{src}
			}
			if dst := strings.TrimSpace(bsec["destination"]); dst != "" {
				cfg.BootGuard.DestinationCIDRs = []string{dst}
			}
		}
	}

	egressByIface := map[string]string{}
	addEgress := func(iface, typ string, emergency, offload bool) string {
		if iface == "" {
			return ""
		}
		if existing, ok := egressByIface[iface]; ok {
			return existing
		}
		id := sanitizeID("eg_" + iface)
		for _, e := range cfg.Egresses {
			if e.ID == id {
				id = id + "_" + typ
			}
		}
		probe := ProbeConfig{
			Method:          "icmp",
			Targets:         []string{pingTarget},
			IntervalSeconds: emgInterval,
			TimeoutSeconds:  2,
			FailuresToDown:  3,
			SuccessesToUp:   2,
			HoldDownSeconds: 15,
		}
		if typ == "tun" {
			probe = ProbeConfig{
				Method:          "link",
				IntervalSeconds: 5,
				TimeoutSeconds:  2,
				FailuresToDown:  2,
				SuccessesToUp:   2,
			}
		}
		cfg.Egresses = append(cfg.Egresses, Egress{
			ID:            id,
			Type:          typ,
			Interface:     iface,
			Offload:       offload,
			EmergencyOnly: emergency,
			Probe:         probe,
		})
		egressByIface[iface] = id
		return id
	}

	idDef := addEgress(ifDef, "physical_wan", false, true)
	idCT := addEgress(ifCT, "physical_wan", false, true)
	idCU := addEgress(ifCU, "physical_wan", false, true)
	idCMCC := addEgress(ifCMCC, "physical_wan", false, true)
	idOther := addEgress(ifOther, "physical_wan", false, true)
	idProxy := addEgress(ifProxy, "tun", false, false)
	idEmg := addEgress(ifEmergency, "emergency_wan", true, true)

	if len(cfg.Egresses) == 0 {
		return nil, fmt.Errorf("dwsplit UCI config defines no interfaces")
	}

	buildMembers := func(preferred ...string) []string {
		var out []string
		seen := map[string]bool{}
		add := func(id string) {
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
		for _, p := range preferred {
			add(p)
		}
		for _, p := range []string{idDef, idCT, idCU, idCMCC, idOther, idEmg} {
			add(p)
		}
		return out
	}

	cfg.EgressGroups = []EgressGroup{
		{ID: "carrier_ct", Members: buildMembers(idCT, idDef), FailAction: "unreachable", Mark: 101, Table: 101, RulePriority: 101},
		{ID: "carrier_cu", Members: buildMembers(idCU, idDef), FailAction: "unreachable", Mark: 102, Table: 102, RulePriority: 102},
		{ID: "carrier_cmcc", Members: buildMembers(idCMCC, idDef), FailAction: "unreachable", Mark: 103, Table: 103, RulePriority: 103},
		{ID: "carrier_cn", Members: buildMembers(idOther, idDef), FailAction: "unreachable", Mark: 104, Table: 104, RulePriority: 104},
		{ID: "default_foreign", Members: buildMembers(idProxy, idDef), FailAction: "unreachable", Mark: 100, Table: 100, RulePriority: 100},
	}

	cfg.Policies = []Policy{
		{ID: "ct4", Enabled: true, Priority: 200, Match: PolicyMatch{CarrierSets: []string{"ct4"}}, Action: PolicyAction{EgressGroup: "carrier_ct"}},
		{ID: "cu4", Enabled: true, Priority: 210, Match: PolicyMatch{CarrierSets: []string{"cu4"}}, Action: PolicyAction{EgressGroup: "carrier_cu"}},
		{ID: "cmcc4", Enabled: true, Priority: 220, Match: PolicyMatch{CarrierSets: []string{"cmcc4"}}, Action: PolicyAction{EgressGroup: "carrier_cmcc"}},
		{ID: "cn4", Enabled: true, Priority: 230, Match: PolicyMatch{CarrierSets: []string{"cn4"}}, Action: PolicyAction{EgressGroup: "carrier_cn"}},
		{ID: "foreign_default", Enabled: true, Priority: 900, Match: PolicyMatch{AnyDestination: true}, Action: PolicyAction{EgressGroup: "default_foreign"}},
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// FromPolicyBundle converts an existing HPC PolicyBundle into a UnifiedEgressPolicy Config,
// absorbing delegated dwsplit carrier matching and preserving strict SD-WAN group rules.
func FromPolicyBundle(pb *policy.Config) (*Config, error) {
	if pb == nil {
		return nil, fmt.Errorf("nil policy bundle")
	}
	if r := policy.Validate(pb); !r.Valid {
		return nil, fmt.Errorf("invalid policy bundle: %+v", r.Diagnostics)
	}

	underlays := map[string]string{}
	for _, u := range pb.Underlays {
		underlays[u.ID] = u.Interface
	}
	scopes := map[string]policy.SourceScope{}
	for _, s := range pb.SourceScopes {
		scopes[s.ID] = s
	}
	apps := map[string]policy.Application{}
	for _, a := range pb.Applications {
		apps[a.ID] = a
	}

	cfg := &Config{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata: Metadata{
			Name:    sanitizeID(pb.Metadata.Name),
			Version: pb.Metadata.Version,
		},
		Runtime: DefaultRuntime(),
		CarrierLists: CarrierLists{
			AutoUpdate: true,
			Sources:    DefaultCarrierSources(),
		},
	}
	if pb.Execution.ResourceLease.MarkMask != nil && *pb.Execution.ResourceLease.MarkMask != 0 {
		cfg.Runtime.MarkMask = *pb.Execution.ResourceLease.MarkMask
	}

	egressMap := map[string]string{}
	for _, e := range pb.Egresses {
		switch e.Type {
		case "physical_wan", "wireguard", "software":
			iface := e.Interface
			if iface == "" {
				iface = underlays[e.Underlay]
			}
			if iface == "" {
				iface = e.ID
			}
			typ := "physical_wan"
			offload := true
			if e.Type == "wireguard" {
				typ = "wireguard"
				offload = false
			} else if e.Type == "software" {
				typ = "tun"
				offload = false
			}
			mark := pb.Execution.ResourceLease.MarkValues[e.ID]
			probe := ProbeConfig{Method: "link", IntervalSeconds: max(1, pb.Health.IntervalSeconds), TimeoutSeconds: 2, FailuresToDown: max(1, pb.Health.FailuresToDown), SuccessesToUp: max(1, pb.Health.SuccessesToUp), HoldDownSeconds: pb.Health.HoldDownSeconds}
			if typ == "physical_wan" {
				probe.Method = "icmp"
				probe.Targets = []string{"223.5.5.5", "119.29.29.29"}
			}
			cfg.Egresses = append(cfg.Egresses, Egress{
				ID:        e.ID,
				Type:      typ,
				Interface: iface,
				Mark:      mark,
				Offload:   offload,
				Probe:     probe,
			})
			egressMap[e.ID] = e.ID
		case "delegated", "legacy_default":
			// Delegated/legacy_default map to the physical underlay fallback WAN when present.
			var firstWAN string
			for _, u := range pb.Underlays {
				if u.Interface != "" {
					firstWAN = u.Interface
					break
				}
			}
			if firstWAN != "" {
				id := "wan_legacy"
				found := false
				for _, existing := range cfg.Egresses {
					if existing.ID == id {
						found = true
					}
				}
				if !found {
					cfg.Egresses = append(cfg.Egresses, Egress{
						ID:        id,
						Type:      "physical_wan",
						Interface: firstWAN,
						Offload:   true,
						Probe:     ProbeConfig{Method: "icmp", Targets: []string{"223.5.5.5", "119.29.29.29"}, IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 3, SuccessesToUp: 2},
					})
				}
				egressMap[e.ID] = id
			}
		}
	}
	if len(cfg.Egresses) == 0 {
		return nil, fmt.Errorf("policy bundle contains no physical/tunnel/software egresses")
	}

	groupBlock := map[string]bool{}
	validGroups := map[string]bool{}
	for _, g := range pb.EgressGroups {
		var members []string
		isBlock := false
		for _, m := range g.Members {
			if m.Egress == "block" {
				isBlock = true
				continue
			}
			if target, ok := egressMap[m.Egress]; ok {
				members = append(members, target)
			}
		}
		if len(members) == 0 && isBlock {
			groupBlock[g.ID] = true
			continue
		}
		if len(members) == 0 {
			members = []string{cfg.Egresses[0].ID}
		}
		cfg.EgressGroups = append(cfg.EgressGroups, EgressGroup{
			ID:         g.ID,
			Members:    members,
			FailAction: "unreachable",
		})
		validGroups[g.ID] = true
	}

	for _, p := range pb.Policies {
		if !p.Enabled {
			continue
		}
		srcCIDRs := expandScopeIPv4(scopes, p.Match.SourceScope, map[string]bool{})
		dstCIDRs := append([]string{}, p.Match.IPv4CIDRs...)
		for _, appID := range p.Match.Applications {
			dstCIDRs = append(dstCIDRs, apps[appID].IPv4CIDRs...)
		}
		var carrierSets []string
		for _, cName := range p.Match.Carriers {
			switch strings.ToLower(cName) {
			case "ct", "ct4", "chinanet", "telecom":
				carrierSets = append(carrierSets, "ct4")
			case "cu", "cu4", "unicom":
				carrierSets = append(carrierSets, "cu4")
			case "cmcc", "cmcc4", "mobile":
				carrierSets = append(carrierSets, "cmcc4")
			case "cn", "cn4", "china":
				carrierSets = append(carrierSets, "cn4")
			}
		}
		for _, rName := range p.Match.Regions {
			if strings.EqualFold(rName, "CN") && len(carrierSets) == 0 {
				carrierSets = append(carrierSets, "cn4")
			}
		}
		match := PolicyMatch{
			SourceCIDRs: srcCIDRs,
			DestCIDRs:   dstCIDRs,
			CarrierSets: carrierSets,
		}
		if p.Match.AnyDestination || (len(dstCIDRs) == 0 && len(carrierSets) == 0) {
			match.AnyDestination = true
			match.DestCIDRs = nil
			match.CarrierSets = nil
		}
		act := PolicyAction{EgressGroup: p.Action.EgressGroup}
		if groupBlock[p.Action.EgressGroup] {
			act = PolicyAction{Block: true}
		} else if !validGroups[act.EgressGroup] {
			continue
		}
		cfg.Policies = append(cfg.Policies, Policy{
			ID:       p.ID,
			Enabled:  true,
			Priority: p.Priority,
			Match:    match,
			Action:   act,
		})
	}
	if len(cfg.Policies) == 0 {
		cfg.Policies = append(cfg.Policies, Policy{
			ID:       "default",
			Enabled:  true,
			Priority: 900,
			Match:    PolicyMatch{AnyDestination: true},
			Action:   PolicyAction{EgressGroup: cfg.EgressGroups[0].ID},
		})
	}
	cfg.ApplyDefaults()
	return cfg, cfg.Validate()
}

func expandScopeIPv4(scopes map[string]policy.SourceScope, id string, seen map[string]bool) []string {
	if seen[id] {
		return nil
	}
	seen[id] = true
	s, ok := scopes[id]
	if !ok {
		return nil
	}
	out := append([]string{}, s.IPv4CIDRs...)
	for _, child := range s.Includes {
		out = append(out, expandScopeIPv4(scopes, child, seen)...)
	}
	return out
}

func sanitizeID(s string) string {
	var b strings.Builder
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9' && i > 0) || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if i == 0 {
			b.WriteString("id_")
		} else {
			b.WriteByte('_')
		}
	}
	res := b.String()
	if res == "" {
		return "id"
	}
	if len(res) > 63 {
		return res[:63]
	}
	return res
}
