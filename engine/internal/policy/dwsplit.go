package policy

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// This is a reviewed local-source fingerprint, not a firmware inventory.
// Unknown or edited source is never silently treated as the reviewed version.
//
//go:embed dwsplit-profile.json
var dwsplitProfileJSON []byte

const DWSplitVersion = "1.4.4"
const DWSplitManglePriority = -150
const ConntrackPriority = -200

// A conservative controller allocation guard, NOT a mask used by dwsplit.
// dwsplit performs full 32-bit assignments and full-value routing matches.
const DWSplitLowMarkGuard uint32 = 0x7f

type SourceFingerprint struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type sourceProfile struct {
	ID      string              `json:"id"`
	Version string              `json:"version"`
	Files   []SourceFingerprint `json:"files"`
}
type SourceFileCheck struct {
	Path           string `json:"path"`
	ExpectedSHA256 string `json:"expected_sha256"`
	ObservedSHA256 string `json:"observed_sha256"`
	Match          bool   `json:"match"`
	Error          string `json:"error,omitempty"`
}
type DWSplitSource struct {
	ProfileID             string            `json:"profile_id"`
	ReviewedVersion       string            `json:"reviewed_version"`
	MatchesReviewedSource bool              `json:"matches_reviewed_source"`
	ExpectedDigest        string            `json:"expected_digest"`
	ObservedDigest        string            `json:"observed_digest"`
	Files                 []SourceFileCheck `json:"files"`
}

func reviewedDWSplit() sourceProfile {
	var p sourceProfile
	if err := json.Unmarshal(dwsplitProfileJSON, &p); err != nil {
		panic(err)
	}
	return p
}

// InspectDWSplit reads seven regular files; it does not source or run scripts.
// path may be the project root or its package root.
func InspectDWSplit(path string) (*DWSplitSource, error) {
	root, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if info, e := os.Stat(root); e != nil || !info.IsDir() {
		return nil, fmt.Errorf("dwsplit-source must be a local directory")
	}
	if _, e := os.Stat(filepath.Join(root, "root/etc/init.d/dwsplit")); e != nil {
		root = filepath.Join(root, "luci-app-dwsplit-源码/pkg")
	}
	p := reviewedDWSplit()
	observed := []SourceFingerprint{}
	s := &DWSplitSource{ProfileID: p.ID, ReviewedVersion: p.Version, MatchesReviewedSource: true, ExpectedDigest: digest(p.Files), Files: []SourceFileCheck{}}
	for _, f := range p.Files {
		check := SourceFileCheck{Path: f.Path, ExpectedSHA256: f.SHA256}
		path := filepath.Join(root, filepath.FromSlash(f.Path))
		info, err := os.Lstat(path)
		if err == nil && !info.Mode().IsRegular() {
			err = fmt.Errorf("expected a regular file")
		}
		var b []byte
		if err == nil {
			b, err = ReadLocal(path)
		}
		if err != nil {
			check.Error = "missing, unreadable or non-regular source file"
		} else {
			sum := sha256.Sum256(b)
			check.ObservedSHA256 = "sha256:" + hex.EncodeToString(sum[:])
			check.Match = check.ObservedSHA256 == f.SHA256
		}
		s.MatchesReviewedSource = s.MatchesReviewedSource && check.Match
		s.Files = append(s.Files, check)
		observed = append(observed, SourceFingerprint{f.Path, check.ObservedSHA256})
	}
	s.ObservedDigest = digest(observed)
	return s, nil
}

type CompatibilityCheck struct {
	ID      string `json:"id"`
	Result  string `json:"result"`
	Message string `json:"message"`
}
type DWSplitCompatibility struct {
	Mode                string                  `json:"mode"`
	ConfigVersion       string                  `json:"config_version"`
	Status              string                  `json:"status"`
	CanApply            bool                    `json:"can_apply"`
	Source              *DWSplitSource          `json:"source"`
	ReviewedContract    DWSplitResourceContract `json:"reviewed_source_contract"`
	ProposedExecution   Execution               `json:"proposed_execution"`
	Checks              []CompatibilityCheck    `json:"checks"`
	Diagnostics         []Diagnostic            `json:"diagnostics"`
	RequiredIntegration []string                `json:"required_integration"`
	Unverified          []string                `json:"unverified"`
}

type DWSplitResourceContract struct {
	NFTTable               string   `json:"nft_table"`
	PreroutingType         string   `json:"prerouting_type"`
	OutputType             string   `json:"output_type"`
	HookPriority           int      `json:"hook_priority"`
	PacketMarkValues       []uint32 `json:"packet_mark_values"`
	ConntrackMarkValues    []uint32 `json:"conntrack_mark_values"`
	FullValueMarkWrites    bool     `json:"full_value_mark_writes"`
	FullValueRoutingMatch  bool     `json:"full_value_routing_match"`
	BusinessTables         []int    `json:"business_tables"`
	BusinessRulePriorities []int    `json:"business_rule_priorities"`
	ProbeTable             int      `json:"probe_table"`
	ProbeRulePriority      int      `json:"probe_rule_priority"`
	StartupReservedIDs     []int    `json:"startup_reserved_ids"`
	AddressFamilies        []string `json:"address_families"`
}

func reviewedResourceContract() DWSplitResourceContract {
	return DWSplitResourceContract{
		NFTTable: "inet dwsplit", PreroutingType: "filter", OutputType: "route", HookPriority: DWSplitManglePriority,
		PacketMarkValues: []uint32{100, 101, 102, 103, 104, 105}, ConntrackMarkValues: []uint32{100, 101, 102, 103, 104},
		FullValueMarkWrites: true, FullValueRoutingMatch: true, BusinessTables: []int{100, 101, 102, 103, 104}, BusinessRulePriorities: []int{100, 101, 102, 103, 104},
		ProbeTable: 105, ProbeRulePriority: 99, StartupReservedIDs: []int{99, 100, 101, 102, 103, 104, 105}, AddressFamilies: []string{"ipv4"},
	}
}

// dwsplitLeaseChecks is based only on the reviewed 1.4.4 source contract.
// It neither allocates resources nor treats user-supplied verified flags as proof.
func dwsplitLeaseChecks(c *Config) ([]CompatibilityCheck, []Diagnostic) {
	checks := []CompatibilityCheck{}
	ds := []Diagnostic{}
	add := func(id, path, conflict, missing, message string) {
		result := "pass"
		code := ""
		severity := ""
		if conflict != "" {
			result = "conflict"
			code = conflict
			severity = "error"
		} else if missing != "" {
			result = "unresolved"
			code = missing
			severity = "blocker"
		}
		checks = append(checks, CompatibilityCheck{id, result, message})
		if code != "" {
			ds = append(ds, Diagnostic{severity, code, path, message})
		}
	}
	l := c.Execution.ResourceLease
	conflict, missing := "", ""
	if l.MarkMask == nil || *l.MarkMask == 0 {
		missing = "dwsplit_mark_unallocated"
	} else if *l.MarkMask&DWSplitLowMarkGuard != 0 {
		conflict = "dwsplit_mark_overlap"
	}
	add("mark_allocation", "execution.resource_lease.mark_mask", conflict, missing, "HPC mark mask must avoid conservative low-seven-bit guard 0x7f; dwsplit writes whole marks 100..105, not masked fields")
	conflict, missing = "", ""
	if len(l.RouteTableIDs) == 0 {
		missing = "dwsplit_tables_unallocated"
	}
	for _, id := range l.RouteTableIDs {
		if id >= 99 && id <= 105 {
			conflict = "dwsplit_table_collision"
		}
	}
	add("route_tables", "execution.resource_lease.route_table_ids", conflict, missing, "table IDs 99..105 must remain available to dwsplit startup, business routes and probe lifecycle")
	conflict, missing = "", ""
	if len(l.IPRulePriorityRange) != 2 {
		missing = "dwsplit_rule_range_unallocated"
	} else if l.IPRulePriorityRange[0] <= 105 && l.IPRulePriorityRange[1] >= 99 {
		conflict = "dwsplit_rule_priority_collision"
	}
	add("rule_priorities", "execution.resource_lease.ip_rule_priority_range", conflict, missing, "HPC rule priority range must not intersect 99..105 (probe pref 99; business prefs 100..104; startup reserves through 105)")
	conflict, missing = "", ""
	if l.NFTHookPriority == nil {
		missing = "dwsplit_hook_unknown"
	} else if *l.NFTHookPriority <= ConntrackPriority || *l.NFTHookPriority >= DWSplitManglePriority {
		conflict = "dwsplit_hook_order"
	}
	add("hook_order", "execution.resource_lease.nft_hook_priority", conflict, missing, "the proposed mark/ct integration chain must run after conntrack and before dwsplit: -200 < priority < -150; equal priorities are not ordered")
	conflict, missing = "", ""
	if c.Execution.ResourceNamespace == "" {
		missing = "dwsplit_namespace_unknown"
	} else if c.Execution.ResourceNamespace == "dwsplit" {
		conflict = "dwsplit_namespace_collision"
	}
	add("nft_ownership", "execution.resource_namespace", conflict, missing, "HPC must own a different nft table namespace; dwsplit owns inet dwsplit/prerouting/output and ct4,cu4,cmcc4,cn4")
	conflict = ""
	if !c.Execution.Conntrack.PinExistingFlows {
		conflict = "dwsplit_conntrack_contract"
	}
	add("connection_pinning", "execution.conntrack.pin_existing_flows", conflict, "", "HPC requires pin_existing_flows; restore the owned ct field before dwsplit even for repeated ct-state-new packets")
	egresses := map[string]Egress{}
	for _, e := range c.Egresses {
		egresses[e.ID] = e
	}
	for _, id := range sortedMapKeys(l.MarkValues) {
		e := egresses[id]
		if e.Type == "delegated" || e.Type == "legacy_default" {
			ds = append(ds, Diagnostic{"error", "dwsplit_delegation_mark", "execution.resource_lease.mark_values." + id, "preserving/delegating existing routing must not add an HPC mark; nonzero marks skip dwsplit and extra bits break its full-value fwmark matches"})
		}
	}
	groups := map[string]EgressGroup{}
	for _, g := range c.EgressGroups {
		groups[g.ID] = g
	}
	missing = ""
	for _, p := range c.Policies {
		if !p.Enabled {
			continue
		}
		for _, m := range groups[p.Action.EgressGroup].Members {
			if egresses[m.Egress].Type == "wireguard" {
				if _, ok := l.MarkValues[m.Egress]; !ok {
					missing = "dwsplit_mark_unallocated"
				}
			}
		}
	}
	add("member_mark_encodings", "execution.resource_lease.mark_values", "", missing, "active HPC WireGuard members need explicit nonzero encodings; no value is allocated automatically")
	for _, p := range c.Policies {
		if !p.Enabled || !slices.Contains(families(p.Match.AddressFamilies), "ipv6") {
			continue
		}
		for _, m := range groups[p.Action.EgressGroup].Members {
			if egresses[m.Egress].Type == "delegated" {
				ds = append(ds, Diagnostic{"error", "dwsplit_ipv6_delegation", "policies." + p.ID, "local dwsplit 1.4.4 explicitly bypasses IPv6; delegation cannot provide IPv6 carrier routing"})
				break
			}
		}
	}
	return checks, ds
}
func sortedMapKeys[V any](m map[string]V) []string {
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
func sortDiagnostics(ds []Diagnostic) {
	slices.SortFunc(ds, func(a, b Diagnostic) int {
		if x := cmp.Compare(a.Path, b.Path); x != 0 {
			return x
		}
		if x := cmp.Compare(a.Code, b.Code); x != 0 {
			return x
		}
		return cmp.Compare(a.Message, b.Message)
	})
}

func CheckDWSplit(c *Config, source *DWSplitSource) *DWSplitCompatibility {
	r := &DWSplitCompatibility{Mode: "offline_source_analysis", ConfigVersion: c.Metadata.Version, Status: "conditional", CanApply: false, Source: source, Checks: []CompatibilityCheck{}, Diagnostics: []Diagnostic{}, RequiredIntegration: []string{
		"Fresh HPC-selected forward flows need a nonzero HPC packet mark before dwsplit; a chain accept does not stop later base chains.",
		"Restore HPC ct bits before dwsplit for every eligible original-direction packet, including retransmissions and UDP packets still in ct state new; do not overwrite foreign bits.",
		"Delegated/default-preserve traffic must not acquire HPC mark bits; dwsplit fwmark rules match the full 32-bit value.",
		"Local output requires separate design: dwsplit's probe echo-request rule sets packet mark 105 before its nonzero guard. Exempt the configured probe target and control/endpoint traffic from HPC output policy.",
		"Do not blindly restore an internet-egress mark on WAN replies. Preserve LAN return routes and validate direction, ingress interface, DNAT and policy-rule selectors.",
		"Keep HPC route tables and failure routes separate. dwsplit reload, interface refresh, emergency and stop flush/rebuild its own tables; its emergency behavior must not replace HPC strict block.",
	}, Unverified: []string{
		"The installed firmware/version, existing nft/mark/ip-rule consumers and actual resource leases are unknown.",
		"This is a source-bound contract and offline model, not a kernel nft syntax/path test or NSS/ECM compatibility result.",
		"No live DNS, IPv6 route, conntrack/NAT, WireGuard underlay, rollback, fw4 reload or performance behavior has been verified.",
	}}
	validation := Validate(c)
	r.ReviewedContract = reviewedResourceContract()
	r.ProposedExecution = c.Execution
	r.Diagnostics = append(r.Diagnostics, validation.Diagnostics...)
	if source == nil || !source.MatchesReviewedSource {
		r.Diagnostics = append(r.Diagnostics, Diagnostic{"error", "dwsplit_source_unreviewed", "dwsplit_source", "local files do not match the reviewed seven-file 1.4.4 profile; new source requires review"})
	} else {
		r.Checks = append(r.Checks, CompatibilityCheck{"source_fingerprint", "pass", "seven local source/build files match the reviewed profile; this does not identify installed firmware"})
		checks, ds := dwsplitLeaseChecks(c)
		r.Checks = append(r.Checks, checks...)
		r.Diagnostics = append(r.Diagnostics, ds...)
	}
	v := c.Execution.DWSplitContract.ImplementationVersion
	if v == "" {
		r.Diagnostics = append(r.Diagnostics, Diagnostic{"blocker", "dwsplit_version_unknown", "execution.dwsplit_contract.implementation_version", "set the reviewed source version explicitly; deployed version remains unknown"})
	} else if v != DWSplitVersion {
		r.Diagnostics = append(r.Diagnostics, Diagnostic{"error", "dwsplit_version_mismatch", "execution.dwsplit_contract.implementation_version", "configured version differs from reviewed source 1.4.4"})
	}
	sortDiagnostics(r.Diagnostics)
	r.Diagnostics = slices.Compact(r.Diagnostics)
	for _, d := range r.Diagnostics {
		if d.Severity == "blocker" {
			r.Status = "unresolved"
		}
	}
	for _, d := range r.Diagnostics {
		if d.Severity == "error" {
			r.Status = "incompatible"
		}
	}
	return r
}

func CompileWithDWSplit(c *Config, source *DWSplitSource) (*Plan, Report) {
	compat := CheckDWSplit(c, source)
	if compat.Status == "incompatible" {
		r := Report{Valid: false, Diagnostics: compat.Diagnostics}
		return nil, r
	}
	p, r := Compile(c)
	if p == nil {
		return nil, r
	}
	p.Resources = append(p.Resources, resource("compatibility_contract", "dwsplit", "source-audit", compat))
	for _, d := range compat.Diagnostics {
		if d.Severity == "blocker" {
			p.Blockers = append(p.Blockers, d)
		}
	}
	p.Blockers = append(p.Blockers, Diagnostic{"blocker", "dwsplit_live_integration_unverified", "execution.dwsplit_contract", "local-source checks do not verify deployed version, output exemptions, mark ownership, return paths or reload integration"})
	slices.SortFunc(p.Resources, func(a, b Resource) int {
		if x := cmp.Compare(a.Kind, b.Kind); x != 0 {
			return x
		}
		return cmp.Compare(a.ID, b.ID)
	})
	sortDiagnostics(p.Blockers)
	p.Digest = ""
	p.Digest = digest(*p)
	return p, r
}
