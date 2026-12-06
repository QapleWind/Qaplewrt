//go:build linux

package netnslab

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"homelab-policy-controller/internal/executor"
)

type Journal struct {
	Schema            string              `json:"schema"`
	Mode              string              `json:"mode"`
	CanApply          bool                `json:"can_apply"`
	Namespace         string              `json:"namespace"`
	PlanDigest        string              `json:"prototype_plan_digest"`
	Phase             string              `json:"phase"`
	Deadline          time.Time           `json:"deadline"`
	DeadlineBootNanos int64               `json:"deadline_boot_nanoseconds"`
	Resources         []executor.Resource `json:"resources"`
	LastKnownGood     []executor.Resource `json:"last_known_good"`
	Guards            []executor.Resource `json:"retained_guards"`
	ForeignDigest     string              `json:"foreign_digest"`
	Events            []string            `json:"events"`
	Generation        uint64              `json:"generation"`
	RequestID         string              `json:"request_id"`
	RequestIDs        []string            `json:"request_ids"`
	LegacyRunning     bool                `json:"legacy_running"`
	ExecutionOwner    string              `json:"execution_owner"`
	MaintenanceAction string              `json:"maintenance_action,omitempty"`
	Runtime           *RuntimeStatus      `json:"runtime,omitempty"`
	Components        *ComponentStatus    `json:"components,omitempty"`
}

// Lab creates fresh namespaces; persistent handles reopen only its checked
// same-boot allocation. No API accepts an arbitrary namespace or device target.
type Lab struct {
	mu                   sync.Mutex
	ip, nft, dir         string
	names                map[string]string
	inodes               map[string]uint64
	lock                 *os.File
	spec                 *Spec
	journal              Journal
	classText, guardText string
	nftDigests           map[string]string
	closed               bool
	legacy               *legacyBundle
	legacyExpected       map[string]int
	externalExpected     string
	bootID               string
	history              []executor.Plan
	expected             map[string]json.RawMessage
	nftIntent            *nftIntent
	lockHeld             bool
	quietCommands        bool
	runtime              *runtimeState
	components           *componentState
}

// CheckHost requires an intentionally booted, NIC-free disposable VM. The
// sentinel is an experiment interlock, not a security boundary against root.
func CheckHost() error {
	b, err := os.ReadFile("/proc/cmdline")
	if err != nil || !slices.Contains(strings.Fields(string(b)), "hpc.isolated_vm=1") {
		return fmt.Errorf("requires disposable VM boot flag hpc.isolated_vm=1")
	}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "lo" {
			return fmt.Errorf("VM root namespace has a network interface: %s; refusing", entry.Name())
		}
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("isolated namespace setup needs root in the disposable VM")
	}
	return nil
}

func inode(path string) (uint64, error) {
	st, e := os.Stat(path)
	if e != nil {
		return 0, e
	}
	return st.Sys().(*syscall.Stat_t).Ino, nil
}

func Create(ctx context.Context, dir string, spec *Spec) (*Lab, error) {
	return create(ctx, dir, spec, nil)
}

// CreateUnified replaces the old synthetic dwsplit renderer with the original,
// fingerprinted service functions behind one coordinated execution entry.
func CreateUnified(ctx context.Context, dir string, spec *Spec, source string) (*Lab, error) {
	b, e := loadLegacy(source)
	if e != nil {
		return nil, e
	}
	if spec == nil || b.sourceDigest != spec.env.DWSplitSourceDigest {
		return nil, fmt.Errorf("legacy source does not match compiled environment")
	}
	return create(ctx, dir, spec, b)
}

func create(ctx context.Context, dir string, spec *Spec, bundle *legacyBundle) (*Lab, error) {
	if err := CheckHost(); err != nil {
		return nil, err
	}
	if spec == nil {
		return nil, fmt.Errorf("missing prepared experiment")
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		return nil, err
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return nil, fmt.Errorf("experiment directory must be new: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "coordinator.lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	var nonce [8]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		f.Close()
		return nil, err
	}
	l := &Lab{ip: ip, nft: nft, dir: dir, names: map[string]string{}, inodes: map[string]uint64{}, nftDigests: map[string]string{}, lock: f, spec: spec, legacy: bundle, history: []executor.Plan{deep(spec.plan)}}
	l.journal = Journal{Schema: Schema, Mode: "isolated_kernel", Namespace: "hpc-it-" + hex.EncodeToString(nonce[:]) + "-r", Phase: "initializing", Events: []string{}}
	if bundle != nil {
		l.journal.ExecutionOwner = "dwsplit-unified-experiment"
	}
	ok := false
	defer func() {
		if !ok {
			_ = l.Close()
		}
	}()
	for _, role := range []string{"r", "lan", "wan", "t1", "t2"} {
		n := "hpc-it-" + hex.EncodeToString(nonce[:]) + "-" + role
		if _, err = l.host(ctx, "netns", "add", n); err != nil {
			return nil, err
		}
		l.names[role] = n
		l.inodes[role], err = inode("/run/netns/" + n)
		if err != nil {
			return nil, err
		}
	}
	if err = l.topology(ctx); err != nil {
		return nil, err
	}
	l.journal.ForeignDigest, err = l.foreignDigest(ctx)
	if err != nil {
		return nil, err
	}
	l.journal.Phase = "ready"
	if err = l.persist(); err != nil {
		return nil, err
	}
	ok = true
	return l, nil
}

func (l *Lab) record(args []string) error {
	if l.quietCommands {
		return nil
	}
	b, _ := json.Marshal(args)
	f, err := os.OpenFile(filepath.Join(l.dir, "commands.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	ce := f.Close()
	if err == nil {
		err = ce
	}
	return err
}
func (l *Lab) command(ctx context.Context, input, name string, args ...string) ([]byte, error) {
	if err := l.record(append([]string{name}, args...)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(input)
	b, err := c.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w: %s", name, args, err, strings.TrimSpace(string(b)))
	}
	return b, nil
}
func (l *Lab) host(ctx context.Context, args ...string) ([]byte, error) {
	return l.command(ctx, "", l.ip, args...)
}
func (l *Lab) identity(role string) error {
	if l.closed {
		return fmt.Errorf("experiment closed")
	}
	n, ok := l.names[role]
	if !ok {
		return fmt.Errorf("unknown experiment role")
	}
	i, e := inode("/run/netns/" + n)
	if e != nil || i != l.inodes[role] {
		return fmt.Errorf("namespace identity changed: %s", role)
	}
	root, e := inode("/proc/1/ns/net")
	if e != nil || i == root {
		return fmt.Errorf("refuse VM root network namespace")
	}
	return nil
}
func (l *Lab) ipIn(ctx context.Context, role string, args ...string) ([]byte, error) {
	if e := l.identity(role); e != nil {
		return nil, e
	}
	return l.host(ctx, append([]string{"-n", l.names[role]}, args...)...)
}
func (l *Lab) nftIn(ctx context.Context, input string, args ...string) ([]byte, error) {
	if e := l.identity("r"); e != nil {
		return nil, e
	}
	a := append([]string{"netns", "exec", l.names["r"], l.nft}, args...)
	return l.command(ctx, input, l.ip, a...)
}

func (l *Lab) topology(ctx context.Context) error {
	for role := range l.names {
		if _, e := l.ipIn(ctx, role, "link", "set", "lo", "up"); e != nil {
			return e
		}
	}
	for i, v := range []struct{ role, name, address string }{
		{"lan", "lan-demo", "192.0.2"}, {"wan", "wan-demo", "10.112.1"}, {"t1", "wg-demo-us1", "10.111.1"}, {"t2", "wg-demo-us2", "10.111.2"},
	} {
		if _, e := l.ipIn(ctx, "r", "link", "add", v.name, "type", "veth", "peer", "name", "eth0", "netns", l.names[v.role]); e != nil {
			return e
		}
		bits, peer := "30", "2"
		if i == 0 {
			bits, peer = "24", "20"
		}
		for _, x := range []struct{ role, dev, addr string }{{"r", v.name, v.address + ".1/" + bits}, {v.role, "eth0", v.address + "." + peer + "/" + bits}} {
			if _, e := l.ipIn(ctx, x.role, "addr", "add", x.addr, "dev", x.dev); e != nil {
				return e
			}
			if _, e := l.ipIn(ctx, x.role, "link", "set", x.dev, "up"); e != nil {
				return e
			}
		}
		if _, e := l.ipIn(ctx, v.role, "route", "add", "default", "via", v.address+".1"); e != nil {
			return e
		}
		if i > 0 {
			if _, e := l.ipIn(ctx, v.role, "addr", "add", "198.51.100.20/32", "dev", "lo"); e != nil {
				return e
			}
			if _, e := l.ipIn(ctx, v.role, "addr", "add", "203.0.113.20/32", "dev", "lo"); e != nil {
				return e
			}
		}
	}
	if _, e := l.ipIn(ctx, "lan", "addr", "add", "192.0.2.10/24", "dev", "eth0"); e != nil {
		return e
	}
	if _, e := l.ipIn(ctx, "lan", "addr", "add", "192.0.2.21/24", "dev", "eth0"); e != nil {
		return e
	}
	if _, e := l.ipIn(ctx, "r", "route", "add", "default", "via", "10.112.1.2", "dev", "wan-demo"); e != nil {
		return e
	}
	// sysctls are limited to the freshly-created router namespace.
	for _, kv := range []string{"net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"} {
		if _, e := l.command(ctx, "", l.ip, "netns", "exec", l.names["r"], "/sbin/sysctl", "-q", "-w", kv); e != nil {
			return e
		}
	}
	if l.legacy != nil {
		return l.stageLegacy(ctx)
	}
	for id := 100; id <= 104; id++ {
		for _, a := range [][]string{
			{"route", "add", "table", strconv.Itoa(id), "192.0.2.0/24", "dev", "lan-demo"},
			{"route", "add", "table", strconv.Itoa(id), "default", "via", "10.112.1.2", "dev", "wan-demo"},
			{"rule", "add", "pref", strconv.Itoa(id), "fwmark", strconv.Itoa(id), "lookup", strconv.Itoa(id)},
		} {
			if _, e := l.ipIn(ctx, "r", a...); e != nil {
				return e
			}
		}
	}
	// Reviewed 1.4.4 mark/restore/hook semantics, with synthetic sets and WAN.
	// This is a kernel compatibility fixture, not the UCI service lifecycle.
	legacy := `table inet dwsplit {
 chain prerouting { type filter hook prerouting priority -150; policy accept;
 meta nfproto != ipv4 return
 meta mark != 0 accept
 ct state { established, related } ct mark != 0 meta mark set ct mark accept
 ip daddr 198.51.100.0/25 meta mark set 101 ct mark set 101 accept
 ip daddr 198.51.100.128/25 meta mark set 102 ct mark set 102 accept
 meta mark set 100 ct mark set 100
 }
 chain output { type route hook output priority -150; policy accept;
 meta nfproto != ipv4 return
 meta mark != 0 accept
 ct state { established, related } ct mark != 0 meta mark set ct mark accept
 meta mark set 100 ct mark set 100
 }
}
table inet foreign_marker {
 chain keep { }
}
`
	_, e := l.nftIn(ctx, legacy, "-f", "-")
	return e
}

func (l *Lab) persist() error {
	if e := l.saveCheckpoint(); e != nil {
		return e
	}
	return atomicJSON(l.dir, "journal.json", l.journal)
}
func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (l *Lab) foreignDigest(ctx context.Context) (string, error) {
	var parts []json.RawMessage
	for _, table := range []string{"dwsplit", "foreign_marker"} {
		b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", table)
		if e != nil && strings.Contains(e.Error(), "No such file") {
			b, e = []byte("null"), nil
		}
		if e != nil {
			return "", e
		}
		parts = append(parts, b)
	}
	for _, kind := range []string{"rule", "route"} {
		a := []string{"-j", "-4", kind, "show"}
		if kind == "route" {
			a = append(a, "table", "all")
		}
		b, e := l.ipIn(ctx, "r", a...)
		if e != nil {
			return "", e
		}
		var rows []map[string]any
		if e = json.Unmarshal(b, &rows); e != nil {
			return "", e
		}
		var foreign []map[string]any
		for _, row := range rows {
			if kind == "rule" && (row["priority"] == float64(10000) || row["priority"] == float64(10001)) {
				continue
			}
			if kind == "route" && (fmt.Sprint(row["table"]) == "200" || fmt.Sprint(row["table"]) == "201") {
				continue
			}
			foreign = append(foreign, row)
		}
		x, _ := json.Marshal(foreign)
		parts = append(parts, x)
	}
	return digest(parts), nil
}
func (l *Lab) replaceNFT(ctx context.Context, table, text string, previous *string) error {
	current, err := l.nftIn(ctx, "", "-j", "list", "table", "inet", table)
	exists := err == nil
	if err != nil && !strings.Contains(err.Error(), "No such file") {
		return err
	}
	if exists && (l.nftDigests[table] == "" || digest(json.RawMessage(current)) != l.nftDigests[table]) {
		return fmt.Errorf("owned nft table changed or foreign collision: %s", table)
	}
	batch := text
	if exists {
		batch = "delete table inet " + table + "\n" + batch
	}
	if batch == "" {
		*previous = ""
		delete(l.nftDigests, table)
		return nil
	}
	if _, e := l.nftIn(ctx, batch, "-c", "-f", "-"); e != nil {
		return e
	}
	candidate, e := l.candidateNFT(ctx, table, text)
	if e != nil {
		return e
	}
	l.nftIntent = &nftIntent{Table: table, Text: text, SemanticDigest: candidate}
	if e = l.persist(); e != nil {
		return e
	}
	if _, e = l.nftIn(ctx, batch, "-f", "-"); e != nil {
		return e
	}
	*previous = text
	delete(l.nftDigests, table)
	if text != "" {
		current, err = l.nftIn(ctx, "", "-j", "list", "table", "inet", table)
		if err != nil {
			return err
		}
		l.nftDigests[table] = digest(json.RawMessage(current))
	}
	l.nftIntent = nil
	return l.persist()
}

// No route/rule outside this experiment's typed allocation may be overwritten.
// Missing owned entries are recoverable; a foreign protocol in the allocation
// requires local recovery instead of a flush by table or priority.
func (l *Lab) checkAllocations(ctx context.Context, empty bool) error {
	if empty {
		for _, table := range []string{"hpc_guard", "hpc_class"} {
			b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", table)
			if e == nil && (l.nftDigests[table] == "" || digest(json.RawMessage(b)) != l.nftDigests[table]) {
				return fmt.Errorf("nft allocation collision: %s", table)
			}
			if e != nil && !strings.Contains(e.Error(), "No such file") {
				return e
			}
		}
	}
	for _, table := range []string{"200", "201"} {
		b, e := l.ipIn(ctx, "r", "-j", "-4", "route", "show", "table", table)
		if e != nil && strings.Contains(e.Error(), "FIB table does not exist") {
			b, e = []byte("[]"), nil
		}
		if e != nil {
			return e
		}
		var rows []map[string]any
		if e = json.Unmarshal(b, &rows); e != nil {
			return e
		}
		for _, row := range rows {
			if empty || fmt.Sprint(row["protocol"]) != "242" {
				return fmt.Errorf("route allocation collision in table %s", table)
			}
		}
	}
	b, e := l.ipIn(ctx, "r", "-j", "-4", "rule", "show")
	if e != nil {
		return e
	}
	var rows []map[string]any
	if e = json.Unmarshal(b, &rows); e != nil {
		return e
	}
	for _, row := range rows {
		if row["priority"] == float64(10000) || row["priority"] == float64(10001) {
			if empty || fmt.Sprint(row["protocol"]) != "242" {
				return fmt.Errorf("rule allocation collision")
			}
		}
	}
	return nil
}

func (l *Lab) writeResources(ctx context.Context, rs []executor.Resource) error {
	for _, r := range rs {
		if r.Table != nil {
			// Unreachable goes first so a not-yet-active tunnel has a terminal path.
			routes := slices.Clone(r.Table.Routes)
			slices.SortStableFunc(routes, func(a, b executor.Route) int {
				if a.Type == b.Type {
					return 0
				}
				if a.Type == "unreachable" {
					return -1
				}
				return 1
			})
			for _, route := range routes {
				if _, e := l.ipIn(ctx, "r", routeArgs(r.Table.ID, route, "replace")...); e != nil {
					return e
				}
			}
		}
	}
	for _, r := range rs {
		if r.Rule != nil {
			for _, in := range r.Rule.Ingresses {
				for _, src := range r.Rule.Sources {
					if _, e := l.ipIn(ctx, "r", ruleArgs(*r.Rule, in, src, "add")...); e != nil {
						return e
					}
				}
			}
		}
	}
	return l.replaceNFT(ctx, "hpc_class", ClassifierText(rs, l.spec.env), &l.classText)
}

func (l *Lab) removeResources(ctx context.Context, rs []executor.Resource) error {
	if e := l.replaceNFT(ctx, "hpc_class", "", &l.classText); e != nil {
		return e
	}
	for _, r := range rs {
		if r.Rule != nil {
			for _, in := range r.Rule.Ingresses {
				for _, src := range r.Rule.Sources {
					if _, e := l.ipIn(ctx, "r", ruleArgs(*r.Rule, in, src, "del")...); e != nil && !strings.Contains(e.Error(), "No such file") {
						return e
					}
				}
			}
		}
	}
	for _, r := range rs {
		if r.Table != nil {
			for _, route := range r.Table.Routes {
				if _, e := l.ipIn(ctx, "r", routeArgs(r.Table.ID, route, "del")...); e != nil && !strings.Contains(e.Error(), "No such process") {
					return e
				}
			}
		}
	}
	return nil
}

func (l *Lab) Apply(ctx context.Context) (Journal, error) {
	l.mu.Lock()
	spec, gen := l.spec, l.journal.Generation
	l.mu.Unlock()
	return l.Publish(ctx, spec, gen, "initial")
}

func (l *Lab) Publish(ctx context.Context, spec *Spec, expected uint64, id string) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	if l.components != nil {
		return deep(l.journal), fmt.Errorf("component-managed network requires combined publication")
	}
	return l.publish(ctx, spec, expected, id)
}
func (l *Lab) publish(ctx context.Context, spec *Spec, expected uint64, id string) (Journal, error) {
	if spec == nil || !requestName.MatchString(id) {
		return deep(l.journal), fmt.Errorf("invalid publication input")
	}
	if id == l.journal.RequestID {
		if spec.plan.Digest != l.journal.PlanDigest {
			return deep(l.journal), fmt.Errorf("request ID reused with different plan")
		}
		return deep(l.journal), nil
	}
	if slices.Contains(l.journal.RequestIDs, id) || len(l.journal.RequestIDs) >= 20 {
		return deep(l.journal), fmt.Errorf("reused request ID or history capacity exceeded")
	}
	if expected != l.journal.Generation {
		return deep(l.journal), fmt.Errorf("stale coordinator generation")
	}
	if digest(spec.env) != digest(l.spec.env) {
		return deep(l.journal), fmt.Errorf("physical environment/lease changed")
	}
	if l.legacy != nil && !l.journal.LegacyRunning {
		return deep(l.journal), fmt.Errorf("start the unified legacy component first")
	}
	if l.journal.Phase != "ready" && l.journal.Phase != "ready_protected" && l.journal.Phase != "confirmed" && l.journal.Phase != "rolled_back_protected" {
		return deep(l.journal), fmt.Errorf("transaction already pending or recovery required")
	}
	end, e := time.Parse(time.RFC3339Nano, spec.plan.ExpiresAt)
	if e != nil {
		return l.journal, e
	}
	created, e := time.Parse(time.RFC3339Nano, spec.plan.CreatedAt)
	if e != nil {
		return l.journal, e
	}
	deadline := time.Now().Add(time.Duration(spec.plan.ConfirmationTimeoutSeconds) * time.Second)
	if time.Now().Before(created) || !deadline.Before(end) {
		return l.journal, fmt.Errorf("kernel experiment plan expired or insufficient confirmation window")
	}
	if e = spec.freshAt(time.Now()); e != nil {
		return deep(l.journal), e
	}
	if e = l.checkForeign(ctx); e != nil {
		return l.journal, e
	}
	if e = l.checkAllocations(ctx, len(l.journal.Resources) == 0); e != nil {
		return l.journal, e
	}
	if l.journal.Phase == "confirmed" || len(l.journal.Resources) > 0 {
		if e = l.verifyExpected(ctx); e != nil {
			return deep(l.journal), e
		}
	}
	previous := deep(l.journal.Resources)
	l.spec = spec
	if !slices.ContainsFunc(l.history, func(p executor.Plan) bool { return p.Digest == spec.plan.Digest }) {
		l.history = append(l.history, deep(spec.plan))
	}
	bootNow, e := bootUptime()
	if e != nil {
		return deep(l.journal), e
	}
	l.journal.DeadlineBootNanos = int64(bootNow + time.Duration(spec.plan.ConfirmationTimeoutSeconds)*time.Second)
	l.journal.Deadline = deadline
	l.journal.RequestID = id
	l.journal.RequestIDs = append(l.journal.RequestIDs, id)
	l.journal.Resources = l.spec.resources()
	l.journal.PlanDigest = l.spec.plan.Digest
	l.journal.Phase = "preparing"
	l.journal.Events = append(l.journal.Events, "persisted intent before kernel mutation")
	if e = l.persist(); e != nil {
		return l.journal, e
	}
	for _, r := range l.journal.Resources {
		if r.Guard != nil {
			if !slices.ContainsFunc(l.journal.Guards, func(g executor.Resource) bool { return g.ID == r.ID }) {
				l.journal.Guards = append(l.journal.Guards, r)
			}
		}
	}
	if e = l.persist(); e == nil {
		e = l.replaceNFT(ctx, "hpc_guard", GuardText(l.journal.Guards, l.spec.env), &l.guardText)
	}
	if e == nil {
		e = l.removeRules(ctx, previous)
	}
	if e == nil {
		e = l.writeResources(ctx, l.journal.Resources)
	}
	if e == nil {
		e = l.captureExpected(ctx)
	}
	if e == nil {
		e = l.checkForeign(ctx)
	}
	if e != nil {
		cause := e
		recovery, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if re := l.rollback(recovery); re != nil {
			return deep(l.journal), errors.Join(cause, re)
		}
		return deep(l.journal), cause
	}
	l.journal.Phase = "applied_pending_confirm"
	l.journal.Generation++
	l.journal.Events = append(l.journal.Events, "kernel resources installed and read back; awaiting confirmation")
	e = l.persist()
	return deep(l.journal), e
}

// Expected readback is kept separate from the plan. Exact immutable kernel JSON
// includes rules, route protocol/selectors and nft expressions (no counters).
func (l *Lab) readOwned(ctx context.Context) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	for _, table := range []string{"hpc_guard", "hpc_class"} {
		if table == "hpc_guard" && l.guardText == "" {
			continue
		}
		if table == "hpc_class" && l.classText == "" {
			continue
		}
		b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", table)
		if e != nil {
			return nil, e
		}
		out[table] = b
	}
	for _, id := range []int{200, 201} {
		b, e := l.ipIn(ctx, "r", "-j", "-4", "route", "show", "table", strconv.Itoa(id))
		if e != nil && strings.Contains(e.Error(), "FIB table does not exist") {
			b, e = []byte("[]"), nil
		}
		if e != nil {
			return nil, e
		}
		out["table"+strconv.Itoa(id)] = b
	}
	b, e := l.ipIn(ctx, "r", "-j", "-4", "rule", "show")
	if e != nil {
		return nil, e
	}
	var rows []map[string]any
	if e = json.Unmarshal(b, &rows); e != nil {
		return nil, e
	}
	var own []map[string]any
	for _, r := range rows {
		if r["priority"] == float64(10000) || r["priority"] == float64(10001) {
			own = append(own, r)
		}
	}
	out["rules"], e = json.Marshal(own)
	return out, e
}
func (l *Lab) captureExpected(ctx context.Context) error {
	b, e := l.readOwned(ctx)
	if e != nil {
		return e
	}
	l.expected = b
	return atomicJSON(l.dir, "expected-kernel.json", b)
}
func (l *Lab) checkForeign(ctx context.Context) error {
	d, e := l.foreignDigest(ctx)
	if e != nil {
		return e
	}
	if d != l.journal.ForeignDigest {
		return fmt.Errorf("foreign kernel resources changed; refuse to restore foreign state")
	}
	return nil
}
func (l *Lab) Confirm(ctx context.Context) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	if l.journal.Phase == "confirmed" {
		if l.components != nil {
			if l.components.Phase != "confirmed" || l.components.Confirmed == nil {
				return deep(l.journal), fmt.Errorf("combined transaction requires recovery")
			}
			if e = l.verifyComponents(ctx, l.components.Confirmed); e != nil {
				return deep(l.journal), e
			}
		}
		return deep(l.journal), nil
	}
	if l.journal.Phase != "applied_pending_confirm" {
		return deep(l.journal), fmt.Errorf("no transaction pending confirmation")
	}
	if l.confirmationExpired() {
		e := l.rollback(ctx)
		return deep(l.journal), errors.Join(fmt.Errorf("confirmation timed out"), e)
	}
	e = l.verifyExpected(ctx)
	if e == nil {
		e = l.checkForeign(ctx)
	}
	if e != nil {
		return deep(l.journal), e
	}
	if e = l.confirmComponents(ctx); e != nil {
		return deep(l.journal), e
	}
	// Readback must finish inside the original durable confirmation window.
	if l.confirmationExpired() {
		recovery, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		e := l.rollback(recovery)
		return deep(l.journal), errors.Join(fmt.Errorf("confirmation timed out during readback"), e)
	}
	if l.components != nil {
		l.components.Confirmed = deep(l.components.Candidate)
		l.components.Phase = "confirmed"
		l.componentView()
	}
	l.journal.Phase = "confirmed"
	l.journal.LastKnownGood = deep(l.journal.Resources)
	l.journal.Events = append(l.journal.Events, "confirmed exact nft/routing readback; foreign resources unchanged")
	e = l.persist()
	return deep(l.journal), e
}

func (l *Lab) verifyExpected(ctx context.Context) error {
	got, e := l.readOwned(ctx)
	if e == nil && digest(got) != digest(l.expected) {
		e = fmt.Errorf("owned kernel readback drift")
	}
	return e
}
func (l *Lab) rollback(ctx context.Context) error {
	if e := l.pauseComponents(ctx); e != nil {
		return e
	}
	if e := l.checkForeign(ctx); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	if e := l.checkAllocations(ctx, false); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	l.journal.Phase = "rolling_back"
	if e := l.persist(); e != nil {
		return e
	}
	if e := l.replaceNFT(ctx, "hpc_guard", GuardText(l.journal.Guards, l.spec.env), &l.guardText); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	if e := l.removeRules(ctx, l.journal.LastKnownGood); e != nil {
		return e
	}
	if e := l.removeResources(ctx, l.journal.Resources); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	if e := l.writeResources(ctx, l.journal.LastKnownGood); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	l.journal.Resources = deep(l.journal.LastKnownGood)
	l.journal.Phase = "rolled_back_protected"
	l.journal.Generation++
	l.journal.Events = append(l.journal.Events, "restored previous owned resources; retained independent guard; foreign resources untouched")
	if e := l.captureExpected(ctx); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	if e := l.restoreComponents(ctx); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return e
	}
	return l.persist()
}

// Tick advances the local confirmation watchdog without blocking a session's
// protocol loop. It needs no controller or network health query.
func (l *Lab) Tick(ctx context.Context) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.components != nil && (l.components.Phase == "preparing" || l.components.Phase == "restoring" || l.journal.Phase == "preparing" || l.journal.Phase == "rolling_back") {
		unlock, e := l.coordinate()
		if e != nil {
			return deep(l.journal), e
		}
		defer unlock()
		e = l.rollback(ctx)
		return deep(l.journal), e
	}
	if l.journal.Phase != "applied_pending_confirm" || !l.confirmationExpired() {
		return deep(l.journal), nil
	}
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	e = l.rollback(ctx)
	return deep(l.journal), e
}
func (l *Lab) Rollback(ctx context.Context) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	if l.journal.Phase != "applied_pending_confirm" {
		return deep(l.journal), fmt.Errorf("only pending transaction can roll back")
	}
	e = l.rollback(ctx)
	return deep(l.journal), e
}
func (l *Lab) Watch(ctx context.Context) error {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		l.mu.Lock()
		if l.journal.Phase == "applied_pending_confirm" && l.confirmationExpired() {
			unlock, e := l.coordinate()
			if e != nil {
				l.mu.Unlock()
				if errors.Is(e, ErrCoordinatorBusy) {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-t.C:
						continue
					}
				}
				return e
			}
			e = l.rollback(ctx)
			unlock()
			l.mu.Unlock()
			return e
		}
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
func (l *Lab) Status() Journal {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.runtimeView()
	return deep(l.journal)
}
func (l *Lab) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	unlock, e := l.coordinate()
	if e != nil {
		return e
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var result error
	if l.components != nil {
		result = errors.Join(result, l.stopComponents(ctx))
	}
	for _, role := range []string{"r", "lan", "wan", "t1", "t2"} {
		if _, ok := l.names[role]; !ok {
			continue
		}
		if e := l.identity(role); e != nil {
			result = errors.Join(result, e)
			continue
		}
		_, e := l.host(ctx, "netns", "delete", l.names[role])
		result = errors.Join(result, e)
	}
	l.closed = true
	if l.lock != nil {
		result = errors.Join(result, l.lock.Close())
	}
	return result
}

// CLOCK_BOOTTIME includes suspend and avoids wall-clock corrections. Its
// nanosecond resolution is needed to check kernel TTLs without rounding up.
func bootUptime() (time.Duration, error) {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 || ts.Sec < 0 || ts.Sec > 1e9 || ts.Nsec < 0 || ts.Nsec >= 1e9 {
		return 0, fmt.Errorf("invalid monotonic boot clock: %v", errno)
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec), nil
}
func (l *Lab) confirmationExpired() bool {
	uptime, e := bootUptime()
	return e != nil || l.journal.DeadlineBootNanos <= 0 || int64(uptime) >= l.journal.DeadlineBootNanos || !time.Now().Before(l.journal.Deadline)
}
