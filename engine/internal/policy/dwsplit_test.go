package policy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const dwsplitFixture = "testdata/dwsplit-1.4.4"

func dwsplitLab(t *testing.T) *Config {
	t.Helper()
	c, err := Load("../../examples/dwsplit-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if r := Validate(c); !r.Valid {
		t.Fatalf("invalid fixture: %+v", r)
	}
	return c
}
func reviewedSource(t *testing.T) *DWSplitSource {
	t.Helper()
	s, err := InspectDWSplit(dwsplitFixture)
	if err != nil || !s.MatchesReviewedSource {
		t.Fatalf("source: %+v %v", s, err)
	}
	return s
}

func TestDWSplitSourceFingerprintAndDrift(t *testing.T) {
	s := reviewedSource(t)
	if len(s.Files) != 7 || s.ExpectedDigest != s.ObservedDigest {
		t.Fatalf("bad fingerprint: %+v", s)
	}
	for _, tc := range []string{"edited", "missing", "symlink"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			for _, f := range reviewedDWSplit().Files {
				b, err := os.ReadFile(filepath.Join(dwsplitFixture, f.Path))
				if err != nil {
					t.Fatal(err)
				}
				dest := filepath.Join(root, f.Path)
				if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(dest, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(root, "root/etc/init.d/dwsplit")
			switch tc {
			case "edited":
				f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				_, _ = f.WriteString("\n# local change\n")
				_ = f.Close()
			case "missing":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				original, _ := filepath.Abs(filepath.Join(dwsplitFixture, "root/etc/init.d/dwsplit"))
				if e := os.Symlink(original, path); e != nil {
					t.Fatal(e)
				}
			}
			s, e := InspectDWSplit(root)
			if e != nil || s.MatchesReviewedSource {
				t.Fatalf("drift missed: %+v %v", s, e)
			}
			c := dwsplitLab(t)
			r := CheckDWSplit(c, s)
			if r.Status != "incompatible" || !hasCode(r.Diagnostics, "dwsplit_source_unreviewed") {
				t.Fatalf("unknown source accepted: %+v", r)
			}
			if p, _ := CompileWithDWSplit(c, s); p != nil {
				t.Fatal("unknown source produced plan")
			}
		})
	}
}

func TestDWSplitCompatibilityConflicts(t *testing.T) {
	s := reviewedSource(t)
	for _, tc := range []struct {
		name, code string
		mutate     func(*Config)
	}{
		{"low_bits", "dwsplit_mark_overlap", func(c *Config) {
			m := uint32(0xff)
			c.Execution.ResourceLease.MarkMask = &m
			c.Execution.ResourceLease.MarkValues = map[string]uint32{"us-wg-01": 128, "us-wg-02": 129}
		}},
		{"table99", "dwsplit_table_collision", func(c *Config) { c.Execution.ResourceLease.RouteTableIDs = []int{99} }},
		{"table100", "dwsplit_table_collision", func(c *Config) { c.Execution.ResourceLease.RouteTableIDs = []int{100} }},
		{"table105", "dwsplit_table_collision", func(c *Config) { c.Execution.ResourceLease.RouteTableIDs = []int{105} }},
		{"probe_pref99", "dwsplit_rule_priority_collision", func(c *Config) { c.Execution.ResourceLease.IPRulePriorityRange = []int{98, 99} }},
		{"business_prefs", "dwsplit_rule_priority_collision", func(c *Config) { c.Execution.ResourceLease.IPRulePriorityRange = []int{104, 110} }},
		{"equal_hook", "dwsplit_hook_order", func(c *Config) { p := -150; c.Execution.ResourceLease.NFTHookPriority = &p }},
		{"late_hook", "dwsplit_hook_order", func(c *Config) { p := -149; c.Execution.ResourceLease.NFTHookPriority = &p }},
		{"before_ct", "dwsplit_hook_order", func(c *Config) { p := -201; c.Execution.ResourceLease.NFTHookPriority = &p }},
		{"same_as_ct", "dwsplit_hook_order", func(c *Config) { p := -200; c.Execution.ResourceLease.NFTHookPriority = &p }},
		{"namespace", "dwsplit_namespace_collision", func(c *Config) { c.Execution.ResourceNamespace = "dwsplit" }},
		{"domestic_mark", "dwsplit_delegation_mark", func(c *Config) { c.Execution.ResourceLease.MarkValues["existing-domestic"] = 0x300 }},
		{"legacy_mark", "dwsplit_delegation_mark", func(c *Config) { c.Execution.ResourceLease.MarkValues["existing-default"] = 0x300 }},
		{"ipv6_delegate", "dwsplit_ipv6_delegation", func(c *Config) { rule(c, "domestic-label").Match.AddressFamilies = []string{"ipv4", "ipv6"} }},
		{"pin_disabled", "dwsplit_conntrack_contract", func(c *Config) { c.Execution.Conntrack.PinExistingFlows = false }},
		{"version_mismatch", "dwsplit_version_mismatch", func(c *Config) { c.Execution.DWSplitContract.ImplementationVersion = "1.4.3" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dwsplitLab(t)
			tc.mutate(c)
			r := CheckDWSplit(c, s)
			if r.Status != "incompatible" || !hasCode(r.Diagnostics, tc.code) {
				t.Fatalf("expected %s: %+v", tc.code, r)
			}
			if p, _ := CompileWithDWSplit(c, s); p != nil {
				t.Fatal("conflicting configuration compiled")
			}
		})
	}
}

func TestDWSplitIncompleteAndConditionalPlans(t *testing.T) {
	s := reviewedSource(t)
	c := dwsplitLab(t)
	r := CheckDWSplit(c, s)
	if r.Status != "conditional" || r.CanApply {
		t.Fatalf("unexpected assessment: %+v", r)
	}
	p, report := CompileWithDWSplit(c, s)
	if p == nil || !report.Valid || p.CanApply || !hasCode(p.Blockers, "dwsplit_live_integration_unverified") {
		t.Fatalf("unverified plan: %+v %+v", p, report)
	}
	if !slices.ContainsFunc(p.Resources, func(r Resource) bool { return r.Kind == "compatibility_contract" && r.ID == "dwsplit" }) {
		t.Fatal("missing source-bound contract")
	}
	p2, _ := CompileWithDWSplit(c, reviewedSource(t))
	if p.Digest != p2.Digest {
		t.Fatal("source audit changed deterministic plan")
	}
	c.Execution.DWSplitContract.ExplicitPolicySkipVerified = true
	c.Execution.ResourceLease.Verified = true
	p, _ = CompileWithDWSplit(c, s)
	if p.CanApply || !hasCode(p.Blockers, "dwsplit_live_integration_unverified") {
		t.Fatal("self-asserted flags cleared source-vs-live boundary")
	}
	c = dwsplitLab(t)
	c.Execution.ResourceLease.NFTHookPriority = nil
	r = CheckDWSplit(c, s)
	if r.Status != "unresolved" || !hasCode(r.Diagnostics, "dwsplit_hook_unknown") {
		t.Fatalf("missing hook: %+v", r)
	}
	c = dwsplitLab(t)
	c.Execution.DWSplitContract.ImplementationVersion = ""
	r = CheckDWSplit(c, s)
	if r.Status != "unresolved" || !hasCode(r.Diagnostics, "dwsplit_version_unknown") {
		t.Fatalf("missing version: %+v", r)
	}
	c = dwsplitLab(t)
	delete(c.Execution.ResourceLease.MarkValues, "us-wg-02")
	r = CheckDWSplit(c, s)
	if r.Status != "unresolved" || !hasCode(r.Diagnostics, "dwsplit_mark_unallocated") {
		t.Fatalf("missing member encoding: %+v", r)
	}
}

// Only the pinned test fixture is executed, in a host-safe shell harness.
// Every router/network command is mocked. Runtime hpc never invokes a shell.
func sourceShell(t *testing.T, body string) string {
	t.Helper()
	root := t.TempDir()
	source, err := filepath.Abs(filepath.Join(dwsplitFixture, "root/etc/init.d/dwsplit"))
	if err != nil {
		t.Fatal(err)
	}
	header := `set -eu
. "$1"
DATA_DIR="$2/data"; mkdir "$DATA_DIR"
STATUS_FILE="$2/status"; EMERGENCY_FILE="$2/emergency"; ROUTE_LOCK="$2/lock"
OWNED_FILE="$2/owned"; SNAPSHOT_DIR="$2/snapshots"; mkdir "$SNAPSHOT_DIR"
CALLS="$2/calls"; : > "$CALLS"
EMG_PING=203.0.113.254
deny() { printf 'unmocked router operation: %s\n' "$*" >&2; exit 97; }
ip() { deny ip "$@"; }; nft() { deny nft "$@"; }; ubus() { deny ubus "$@"; }
uci() { deny uci "$@"; }; ping() { deny ping "$@"; }; probe_ping() { deny probe_ping "$@"; }
wget() { deny wget "$@"; }; curl() { deny curl "$@"; }
cron_setup() { deny cron_setup; }; cron_restart() { :; }; log() { :; }; flock() { :; }
write_status() { :; }
sed() { case "$*" in *'/etc/crontabs/root'*) return 0;; *) command sed "$@";; esac; }
`
	cmd := exec.Command("/bin/sh", "-c", header+body, "source-test", source, root)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("source shell: %v\n%s", err, out)
	}
	return string(out)
}
func emittedNFT(t *testing.T) string {
	return sourceShell(t, `nft() { [ "$1" = -f ] && [ "$2" = - ] || exit 90; cat; }
nft_setup
`)
}

type modelPacket struct {
	Family, Protocol, ICMP, Source, Destination, State string
	Mark, CTMark                                       uint32
	Sets                                               []string
}

var setRule = regexp.MustCompile(`^ip daddr @(\w+)\s+meta mark set ([0-9]+) ct mark set ([0-9]+) accept$`)
var defaultRule = regexp.MustCompile(`^meta mark set ([0-9]+) ct mark set ([0-9]+)$`)

func markNumber(t *testing.T, s string) uint32 {
	t.Helper()
	n, e := strconv.ParseUint(s, 10, 32)
	if e != nil {
		t.Fatal(e)
	}
	return uint32(n)
}

// A deliberately small reference evaluator for the emitted, pinned rules.
// It rejects any unrecognized rule instead of pretending to implement nftables.
func runSourceChain(t *testing.T, nft, chain string, p modelPacket) modelPacket {
	t.Helper()
	_, tail, ok := strings.Cut(nft, "chain "+chain+" {")
	if !ok {
		t.Fatal("missing chain")
	}
	body, _, ok := strings.Cut(tail, "}")
	if !ok {
		t.Fatal("unterminated chain")
	}
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "type ") {
			continue
		}
		switch {
		case line == "meta nfproto != ipv4 accept":
			if p.Family != "ipv4" {
				return p
			}
		case strings.HasPrefix(line, "ip protocol icmp icmp type "):
			fs := strings.Fields(line)
			if len(fs) != 10 && len(fs) != 14 {
				t.Fatalf("unknown probe rule: %s", line)
			}
			addr := p.Destination
			if fs[7] == "saddr" {
				addr = p.Source
			}
			if p.Protocol == "icmp" && p.ICMP == fs[5] && addr == fs[8] {
				if len(fs) == 14 {
					p.Mark = markNumber(t, fs[12])
				}
				return p
			}
		case line == "meta mark != 0 accept":
			if p.Mark != 0 {
				return p
			}
		case line == "meta mark 105 accept":
			if p.Mark == 105 {
				return p
			}
		case line == "ct state established,related ct mark != 0 meta mark set ct mark accept":
			if (p.State == "established" || p.State == "related") && p.CTMark != 0 {
				p.Mark = p.CTMark
				return p
			}
		case setRule.MatchString(line):
			m := setRule.FindStringSubmatch(line)
			if slices.Contains(p.Sets, m[1]) {
				p.Mark = markNumber(t, m[2])
				p.CTMark = markNumber(t, m[3])
				return p
			}
		case defaultRule.MatchString(line):
			m := defaultRule.FindStringSubmatch(line)
			p.Mark = markNumber(t, m[1])
			p.CTMark = markNumber(t, m[2])
		default:
			t.Fatalf("unrecognized source rule: %s", line)
		}
	}
	return p
}
func TestDWSplitEmittedRulesAndPacketInteractions(t *testing.T) {
	nft := emittedNFT(t)
	for _, header := range []string{"table inet dwsplit", "type filter hook prerouting priority mangle", "type route hook output priority mangle"} {
		if !strings.Contains(nft, header) {
			t.Fatal(header)
		}
	}
	for _, chain := range []string{"prerouting", "output"} {
		for _, tc := range []struct {
			name     string
			p        modelPacket
			mark, ct uint32
		}{
			{"fresh_telecom", modelPacket{Family: "ipv4", State: "new", Sets: []string{"ct4"}}, 101, 101},
			{"fresh_unicom", modelPacket{Family: "ipv4", State: "new", Sets: []string{"cu4"}}, 102, 102},
			{"fresh_mobile", modelPacket{Family: "ipv4", State: "new", Sets: []string{"cmcc4"}}, 103, 103},
			{"other_domestic", modelPacket{Family: "ipv4", State: "new", Sets: []string{"cn4"}}, 104, 104},
			{"carrier_precedes_cn", modelPacket{Family: "ipv4", State: "new", Sets: []string{"ct4", "cn4"}}, 101, 101},
			{"unknown_default", modelPacket{Family: "ipv4", State: "new"}, 100, 100},
			{"hpc_pre_mark_skips", modelPacket{Family: "ipv4", State: "new", Mark: 0x100, CTMark: 0x100, Sets: []string{"ct4"}}, 0x100, 0x100},
			{"established_ct_restore", modelPacket{Family: "ipv4", State: "established", CTMark: 0x100}, 0x100, 0x100},
			{"established_domestic_preserved", modelPacket{Family: "ipv4", State: "established", CTMark: 101, Sets: []string{"cu4"}}, 101, 101},
			{"new_retransmit_clobbers_ct_without_hpc_restore", modelPacket{Family: "ipv4", State: "new", CTMark: 0x100, Sets: []string{"ct4"}}, 101, 101},
			{"foreign_packet_mark_skips_ct_restore", modelPacket{Family: "ipv4", State: "established", Mark: 0x80000000, CTMark: 0x100}, 0x80000000, 0x100},
			{"ipv6_bypass", modelPacket{Family: "ipv6", State: "new", CTMark: 0x100}, 0, 0x100},
		} {
			t.Run(chain+"/"+tc.name, func(t *testing.T) {
				p := runSourceChain(t, nft, chain, tc.p)
				if p.Mark != tc.mark || p.CTMark != tc.ct {
					t.Fatalf("packet: %+v", p)
				}
			})
		}
	}
	// output's probe exception precedes the nonzero guard and overwrites even HPC marks.
	p := runSourceChain(t, nft, "output", modelPacket{Family: "ipv4", Protocol: "icmp", ICMP: "echo-request", Destination: "203.0.113.254", Mark: 0x100, CTMark: 0x100})
	if p.Mark != 105 || p.CTMark != 0x100 {
		t.Fatalf("probe override: %+v", p)
	}
	p = runSourceChain(t, nft, "prerouting", modelPacket{Family: "ipv4", Protocol: "icmp", ICMP: "echo-reply", Source: "203.0.113.254", CTMark: 0x100})
	if p.Mark != 0 || p.CTMark != 0x100 {
		t.Fatalf("probe reply exclusion: %+v", p)
	}
	// Desired masked restore fixes NEW retransmissions without overwriting foreign bits.
	p = modelPacket{Family: "ipv4", State: "new", Mark: 0x80000000, CTMark: 0x100, Sets: []string{"ct4"}}
	p.Mark = (p.Mark & ^uint32(0xff00)) | (p.CTMark & 0xff00)
	p = runSourceChain(t, nft, "prerouting", p)
	if p.Mark != 0x80000100 || p.CTMark != 0x100 {
		t.Fatalf("masked restore did not preserve fields: %+v", p)
	}
	// An HPC bit on delegated domestic traffic invalidates dwsplit's full-value match.
	if uint32(101)|uint32(0x100) == 101 {
		t.Fatal("unexpected full mark equality")
	}
}

func TestDWSplitRouteLifecycleOwnership(t *testing.T) {
	common := `touch "$OWNED_FILE"
IF_CT=wan; IF_CU=wan; IF_CMCC=wan; IF_OTHER=wan; IF_DEF=wan; IF_PROXY=
iface_route() { echo 'wan-demo 192.0.2.1'; }
iface_signature() { echo 'wan-demo 192.0.2.1 192.0.2.2'; }
route_matches() { return 1; }
ip() {
 case "$*" in '-4 route show table main') echo '192.0.2.0/24 dev lan-demo';;
  'rule show') return 0;; 'link show'*) return 1;; *) echo "ip $*" >> "$CALLS";; esac
}
nft() { echo "nft $*" >> "$CALLS"; }
`
	for _, tc := range []struct {
		name, body string
		tables     []int
	}{
		{"normal", `setup_routes_unlocked`, []int{100, 101, 102, 103, 104}},
		{"emergency", `IF_EMERGENCY=lte; emergency_apply_unlocked`, []int{100, 101, 102, 103, 104}},
		{"restore", `emergency_restore`, []int{100, 101, 102, 103, 104}},
		{"reload", `cfg() { :; }; load_sets() { :; }; reloadsets`, []int{100, 101, 102, 103, 104}},
		{"hotplug", `cfg() { :; }; refresh_routes wan ifupdate`, []int{100, 101, 102, 103, 104}},
		{"stop", `stop_service`, []int{100, 101, 102, 103, 104, 105}},
		{"probe", `probe_ping() { echo 'mock probe' >> "$CALLS"; }; iface_alive wan`, []int{105}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := sourceShell(t, common+tc.body+"\ncat \"$CALLS\"\n")
			for _, table := range tc.tables {
				if !strings.Contains(out, fmt.Sprintf("route flush table %d", table)) {
					t.Fatalf("missing table %d flush: %s", table, out)
				}
			}
			for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
				if strings.HasPrefix(line, "nft ") && line != "nft list table inet dwsplit" && line != "nft delete table inet dwsplit" {
					t.Fatalf("unexpected nft scope: %s", line)
				}
				fs := strings.Fields(line)
				for i, w := range fs {
					if (w == "table" || w == "pref") && i+1 < len(fs) {
						if fs[i+1] == "main" {
							continue
						}
						n, e := strconv.Atoi(fs[i+1])
						if e != nil {
							continue
						}
						if n < 99 || n > 105 {
							t.Fatalf("unowned route/rule mutation: %s", line)
						}
					}
				}
				if strings.Contains(line, "fwmark") && strings.Contains(line, "/") {
					t.Fatalf("source unexpectedly uses a masked fwmark: %s", line)
				}
			}
			if tc.name == "probe" {
				if !strings.Contains(out, "rule add pref 99 iif lo oif wan-demo to 203.0.113.254/32 ipproto icmp table 105") {
					t.Fatal(out)
				}
			}
		})
	}
}

func TestDWSplitStartupReserves99Through105(t *testing.T) {
	for id := 99; id <= 105; id++ {
		t.Run(strconv.Itoa(id), func(t *testing.T) {
			for _, kind := range []string{"table", "pref"} {
				body := fmt.Sprintf(`cfg() { ENABLED=1; IF_EMERGENCY=; }
ip() {
 if [ "$*" = 'rule show' ] && [ '%s' = pref ]; then echo '%d: from all lookup 200';
 elif [ "$*" = 'route show table %d' ] && [ '%s' = table ]; then echo 'unreachable default'; fi
}

nft_setup() { echo UNEXPECTED_NFT_SETUP; exit 98; }
if start_service; then exit 99; fi
[ ! -f "$OWNED_FILE" ]
`, kind, id, id, kind)
				if out := sourceShell(t, body); strings.Contains(out, "UNEXPECTED") {
					t.Fatal(out)
				}
			}
		})
	}
}

func TestDWSplitSetReloadOnlyMutatesOwnedSets(t *testing.T) {
	out := sourceShell(t, `for name in chinanet unicom cmcc china; do echo '198.51.100.0/24' > "$DATA_DIR/$name.list"; done
nft() { [ "$1" = -f ] || exit 98; cat "$2"; }
load_sets
`)
	for _, set := range []string{"ct4", "cu4", "cmcc4", "cn4"} {
		if !strings.Contains(out, "flush set inet dwsplit "+set) || !strings.Contains(out, "add element inet dwsplit "+set+" { 198.51.100.0/24 }") {
			t.Fatal(out)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "flush set inet dwsplit ") && !strings.HasPrefix(line, "add element inet dwsplit ") {
			t.Fatalf("unowned set mutation: %s", line)
		}
	}
}
