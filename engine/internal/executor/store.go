package executor

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"homelab-policy-controller/internal/policy"
)

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,63}$`)

func LoadEnvironment(path string) (Environment, error) {
	var env Environment
	b, e := policy.ReadLocal(path)
	if e != nil {
		return env, e
	}
	if e = policy.DecodeStrict(b, &env); e != nil {
		return env, e
	}
	return env, validateEnvironment(env)
}
func containsIP(addr netip.Addr, prefixes []string) bool {
	for _, s := range prefixes {
		p, e := netip.ParsePrefix(s)
		if e == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}
func ipv4CIDR(s string) bool {
	p, e := netip.ParsePrefix(s)
	return e == nil && p.Addr().Is4() && p == p.Masked()
}
func iface(e Environment, name string) (Interface, bool) {
	for _, i := range e.Interfaces {
		if i.Name == name {
			return i, true
		}
	}
	return Interface{}, false
}
func binding(e Environment, code uint32) (Binding, bool) {
	for _, b := range e.Bindings {
		if b.Mark == code {
			return b, true
		}
	}
	return Binding{}, false
}
func resourceID(kind string, n int) string { return kind + ":" + strconv.Itoa(n) }

func validateEnvironment(e Environment) error {
	if len(e.Interfaces) > 64 || len(e.InternalRoutes) > 256 || len(e.Bindings) > 32 || len(e.Lease.SourceCIDRs) > 128 {
		return invalid("laboratory environment capacity exceeded")
	}
	if e.SchemaVersion != "hpc.lab-environment/v1alpha1" || e.Mode != Mode || !namePattern.MatchString(e.NodeID) || !namePattern.MatchString(e.BootID) {
		return invalid("requires a simulation environment with explicit node and boot IDs")
	}
	l := e.Lease
	if !namePattern.MatchString(l.ID) || !namePattern.MatchString(l.Namespace) || l.Namespace == "dwsplit" || l.FencingToken == 0 || l.MarkMask == 0 || l.MarkMask&policy.DWSplitLowMarkGuard != 0 {
		return invalid("invalid laboratory resource lease")
	}
	if _, err := instant(l.ExpiresAt); err != nil {
		return err
	}
	if l.HookPriority <= policy.ConntrackPriority || l.HookPriority >= policy.DWSplitManglePriority {
		return invalid("hook must be after conntrack and before dwsplit")
	}
	if len(l.RulePriorityRange) != 2 || l.RulePriorityRange[0] <= 105 || l.RulePriorityRange[1] < l.RulePriorityRange[0] || l.RulePriorityRange[1] >= 32766 || len(l.Ingresses) == 0 || len(l.TableIDs) == 0 {
		return invalid("invalid rule priority range, tables or trusted ingress")
	}
	seen := map[string]bool{}
	for _, i := range e.Interfaces {
		if !namePattern.MatchString(i.Name) || seen[i.Name] || !slices.Contains([]string{"lan", "wan", "tunnel"}, i.Role) {
			return invalid("invalid or duplicate interface %s", i.Name)
		}
		seen[i.Name] = true
	}
	for _, i := range l.Ingresses {
		v, ok := iface(e, i)
		if !ok || v.Role != "lan" {
			return invalid("trusted ingress must refer to LAN interface")
		}
	}
	if len(l.SourceCIDRs) == 0 {
		return invalid("lease must explicitly constrain source CIDRs")
	}
	for _, p := range l.SourceCIDRs {
		if !ipv4CIDR(p) {
			return invalid("invalid leased source CIDR")
		}
	}
	v, ok := iface(e, e.MainDefaultInterface)
	if !ok || v.Role != "wan" {
		return invalid("main default must use a declared WAN")
	}
	seenTable := map[int]bool{}
	for _, id := range l.TableIDs {
		if id <= 0 || (id >= 99 && id <= 105) || (id >= 253 && id <= 255) || slices.Contains(e.ReservedTables, id) || seenTable[id] {
			return invalid("owned table overlaps foreign/reserved resource")
		}
		seenTable[id] = true
	}
	for _, p := range e.ReservedRulePriorities {
		if p >= l.RulePriorityRange[0] && p <= l.RulePriorityRange[1] {
			return invalid("rule range overlaps foreign priority %d", p)
		}
	}
	if len(e.InternalRoutes) == 0 {
		return invalid("explicit internal return routes are required")
	}
	for _, r := range e.InternalRoutes {
		v, ok := iface(e, r.Interface)
		if !ipv4CIDR(r.Prefix) || r.Prefix == "0.0.0.0/0" || r.Type != "unicast" || !ok || v.Role != "lan" || r.Metric < 0 {
			return invalid("invalid internal return route")
		}
	}
	for _, p := range e.ProtectedDestinations {
		if !ipv4CIDR(p) {
			return invalid("invalid protected destination")
		}
	}
	marks, tables, prefs, egresses := map[uint32]bool{}, map[int]bool{}, map[int]bool{}, map[string]bool{}
	for _, b := range e.Bindings {
		v, ok := iface(e, b.Interface)
		if !namePattern.MatchString(b.Egress) || egresses[b.Egress] || b.Mark == 0 || b.Mark & ^l.MarkMask != 0 || marks[b.Mark] || !seenTable[b.TableID] || tables[b.TableID] || prefs[b.RulePriority] || b.RulePriority < l.RulePriorityRange[0] || b.RulePriority > l.RulePriorityRange[1] || !ok || v.Role != "tunnel" {
			return invalid("invalid or reused binding for %s", b.Egress)
		}
		marks[b.Mark] = true
		tables[b.TableID] = true
		prefs[b.RulePriority] = true
		egresses[b.Egress] = true
	}
	seenCarrier := map[uint32]bool{}
	for _, c := range e.DWSplitSets {
		if c.Mark < 101 || c.Mark > 104 || seenCarrier[c.Mark] {
			return invalid("carrier sets must use distinct 101..104 marks")
		}
		seenCarrier[c.Mark] = true
		for _, p := range c.CIDRs {
			if !ipv4CIDR(p) {
				return invalid("invalid carrier CIDR")
			}
		}
	}
	return nil
}

func Init(dir string, e Environment, at time.Time) error {
	if err := validateEnvironment(e); err != nil {
		return err
	}
	expires, _ := instant(e.Lease.ExpiresAt)
	if !at.Before(expires) {
		return invalid("laboratory lease is expired")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err = os.Lstat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
		return invalid("state already exists or cannot be inspected")
	}
	s := State{SchemaVersion: StateSchema, Mode: Mode, CanApply: false, Environment: clone(e), LastClock: stamp(at), LastKnownGood: []Resource{}, Resources: []Resource{}, Protections: []Resource{}, Transactions: []Transaction{}}
	routes := append(clone(e.InternalRoutes), Route{Prefix: "0.0.0.0/0", Type: "unicast", Interface: e.MainDefaultInterface, Metric: 100})
	s.Resources = append(s.Resources, Resource{ID: "table:254", Kind: "table", Owner: "system", Table: &Table{254, clone(routes)}})
	for n := 100; n <= 104; n++ {
		s.Resources = append(s.Resources, Resource{ID: resourceID("table", n), Kind: "table", Owner: "dwsplit", Table: &Table{n, clone(routes)}}, Resource{ID: resourceID("rule", n), Kind: "rule", Owner: "dwsplit", Rule: &Rule{Priority: n, TableID: n, Mark: uint32(n), Mask: 0xffffffff, Ingresses: []string{}, Sources: []string{}}})
	}
	foreign, _ := json.Marshal(struct {
		Tables     []int
		Priorities []int
	}{e.ReservedTables, e.ReservedRulePriorities})
	s.Resources = append(s.Resources, Resource{ID: "foreign:inventory", Kind: "foreign", Owner: "other-modules", Foreign: foreign}, Resource{ID: "nft:dwsplit", Kind: "foreign", Owner: "dwsplit", Foreign: json.RawMessage(`{"version":"1.4.4","mode":"modeled"}`)})
	sortResources(s.Resources)
	return writeState(dir, &s)
}
func decodeJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var more any
	if err := d.Decode(&more); err != io.EOF {
		return invalid("expected exactly one JSON document")
	}
	return nil
}
func loadState(dir string) (*State, error) {
	path := filepath.Join(dir, "state.json")
	f, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !f.Mode().IsRegular() {
		return nil, invalid("state must be a regular JSON file")
	}
	input, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	b, err := io.ReadAll(io.LimitReader(input, (32<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 32<<20 {
		return nil, invalid("state exceeds 32 MiB")
	}
	var s State
	if err = decodeJSON(b, &s); err != nil {
		return nil, err
	}
	want := s.Checksum
	s.Checksum = ""
	if hash(s) != want {
		return nil, invalid("laboratory state checksum mismatch")
	}
	s.Checksum = want
	if s.SchemaVersion != StateSchema || s.Mode != Mode || s.CanApply {
		return nil, invalid("unsupported/non-simulation state")
	}
	if err = validateEnvironment(s.Environment); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, r := range s.Resources {
		if seen[r.ID] {
			return nil, invalid("duplicate state resource")
		}
		seen[r.ID] = true
	}
	return &s, nil
}
func writeState(dir string, s *State) error {
	s.Checksum = ""
	s.Checksum = hash(s)
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > 32<<20 {
		return invalid("laboratory state exceeds 32 MiB")
	}
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, filepath.Join(dir, "state.json")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func LoadPlan(path string) (*Plan, error) {
	b, e := policy.ReadLocal(path)
	if e != nil {
		return nil, e
	}
	var p Plan
	if e = decodeJSON(b, &p); e != nil {
		return nil, e
	}
	want := p.Digest
	p.Digest = ""
	if hash(p) != want {
		return nil, invalid("lab plan digest mismatch")
	}
	p.Digest = want
	if p.SchemaVersion != PlanSchema || p.Mode != Mode || p.CanApply {
		return nil, invalid("only simulation lab plans are accepted; controller/live plans cannot be executed")
	}
	return &p, nil
}
func sortResources(rs []Resource) {
	slices.SortFunc(rs, func(a, b Resource) int { return strings.Compare(a.ID, b.ID) })
}
