//go:build linux

package netnslab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"homelab-policy-controller/internal/components"
	"homelab-policy-controller/internal/flowruntime"
	"homelab-policy-controller/internal/policy"
)

type RuntimeStatus struct {
	Pending  bool                          `json:"pending_update"`
	Epoch    uint64                        `json:"epoch"`
	Bindings int                           `json:"bindings"`
	Queries  uint64                        `json:"queries"`
	Refused  uint64                        `json:"refused"`
	Members  map[string]flowruntime.Member `json:"members"`
}
type runtimeState struct {
	Connected     map[string]bool    `json:"connected_routes,omitempty"`
	ConnectedLast string             `json:"connected_routes_last,omitempty"`
	LegacyKnown   map[string]int     `json:"legacy_known,omitempty"`
	State         *flowruntime.State `json:"state"`
	Structure     string             `json:"structure"`
	Ledger        flowruntime.Ledger `json:"ledger"`
	Pending       flowruntime.Ledger `json:"pending,omitempty"`
	Queries       uint64             `json:"queries"`
	ProbeIssued   uint64             `json:"probe_issued"`
	Refused       uint64             `json:"refused"`
}

func (l *Lab) runtimeBundle() (*components.Bundle, error) {
	if l.runtime == nil || l.runtime.State == nil || l.components == nil {
		return nil, fmt.Errorf("no runtime policy")
	}
	for _, b := range []*components.Bundle{l.components.Candidate, l.components.Confirmed} {
		if b != nil && b.RuntimeEnabled && b.Digest == l.runtime.State.Bundle {
			return b, nil
		}
	}
	return nil, fmt.Errorf("runtime bundle is not registered")
}
func (l *Lab) runtimeView() {
	if l.runtime == nil || l.runtime.State == nil {
		return
	}
	s := l.runtime.State
	members := deep(s.Members)
	count := 0
	if now, e := bootUptime(); e == nil {
		if b, e := l.runtimeBundle(); e == nil {
			for _, v := range s.Snapshot(&b.Config, int64(now), time.Now()).Members {
				m := members[v.Egress]
				m.State = v.State
				members[v.Egress] = m
			}
		}
		for _, v := range s.Bindings {
			if v.Until > int64(now) && s.Clients[v.Source].Until > int64(now) {
				count++
			}
		}
	}
	l.journal.Runtime = &RuntimeStatus{Epoch: s.Epoch, Bindings: count, Queries: l.runtime.Queries, Refused: l.runtime.Refused, Members: members, Pending: l.runtime.Pending != nil}
}
func (l *Lab) validateRuntime() error {
	if l.runtime == nil {
		return nil
	}
	b, e := l.runtimeBundle()
	if e != nil {
		return e
	}
	s := l.runtime.State
	if len(s.Clients) > 32 || len(s.Bindings) > flowruntime.MaxBindings || len(s.Members) > 2 {
		return fmt.Errorf("invalid bounded runtime checkpoint")
	}
	for source, lease := range s.Clients {
		a, e := netip.ParseAddr(source)
		if e != nil || !netip.MustParsePrefix("192.0.2.0/24").Contains(a) || lease.Source != source || lease.ID == "" || lease.Until <= 0 {
			return fmt.Errorf("invalid runtime client ledger")
		}
	}
	for _, v := range s.Bindings {
		a, e := netip.ParseAddr(v.Address)
		lease, ok := s.Clients[v.Source]
		if e != nil || !a.Is4() || !ok || (lease.ID != v.LeaseID || lease.Version != v.LeaseVersion) || v.Until <= 0 || v.Until > lease.Until {
			return fmt.Errorf("invalid runtime DNS ledger")
		}
	}
	if e = flowruntime.ValidateConfig(&b.Config); e != nil {
		return e
	}
	return nil
}

// runtimeShape removes only the kernel's expiring element contents. All rule,
// chain, set type/flags, hook and priority structure remains fingerprinted.
func runtimeShape(raw []byte) (string, map[string][]any, error) {
	var v struct {
		NFTables []map[string]any `json:"nftables"`
	}
	if e := json.Unmarshal(raw, &v); e != nil {
		return "", nil, e
	}
	elems := map[string][]any{}
	rows := []map[string]any{}
	gates := 0
	for _, row := range v.NFTables {
		if rule, ok := row["rule"].(map[string]any); ok && rule["chain"] == "publish_gate" {
			for key := range rule {
				if !slices.Contains([]string{"family", "table", "chain", "expr", "handle", "index"}, key) {
					return "", nil, fmt.Errorf("unregistered publication gate field")
				}
			}
			expr, _ := json.Marshal(rule["expr"])
			if rule["family"] != "inet" || rule["table"] != "hpc_runtime" || string(expr) != "[{\"drop\":null}]" {
				return "", nil, fmt.Errorf("publication gate drift")
			}
			gates++
			if gates > 1 {
				return "", nil, fmt.Errorf("duplicate publication gate")
			}
			continue
		}
		rows = append(rows, row)
	}
	v.NFTables = rows
	for _, row := range v.NFTables {
		if value, ok := row["set"].(map[string]any); ok {
			name, _ := value["name"].(string)
			if !slices.Contains(flowruntime.SetNames, name) {
				return "", nil, fmt.Errorf("unknown runtime set")
			}
			if value["elem"] != nil {
				a, ok := value["elem"].([]any)
				if !ok {
					return "", nil, fmt.Errorf("invalid set elements")
				}
				elems[name] = a
				delete(value, "elem")
			}
		}
	}
	clean, _ := json.Marshal(v)
	h, e := semanticNFT(clean)
	return h, elems, e
}
func runtimeElement(v any) (string, int64, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", 0, fmt.Errorf("invalid timed tuple")
	}
	x, ok := m["elem"].(map[string]any)
	if !ok {
		return "", 0, fmt.Errorf("timed element wrapper missing")
	}
	if source, ok := x["val"].(string); ok {
		a, e := netip.ParseAddr(source)
		expiry, valid := x["expires"].(float64)
		if e != nil || !a.Is4() || !valid || expiry < 0 {
			return "", 0, fmt.Errorf("invalid timed source")
		}
		return source, int64(expiry) * int64(time.Millisecond), nil
	}
	value, ok := x["val"].(map[string]any)
	if !ok {
		return "", 0, fmt.Errorf("tuple value missing")
	}
	tuple, ok := value["concat"].([]any)
	if !ok || len(tuple) != 2 {
		return "", 0, fmt.Errorf("invalid tuple")
	}
	src, ok := tuple[0].(string)
	if !ok {
		return "", 0, fmt.Errorf("invalid tuple source")
	}
	dst, ok := tuple[1].(string)
	if !ok {
		return "", 0, fmt.Errorf("invalid tuple target")
	}
	for _, ip := range []string{src, dst} {
		a, e := netip.ParseAddr(ip)
		if e != nil || !a.Is4() {
			return "", 0, fmt.Errorf("invalid tuple address")
		}
	}
	expiry, ok := x["expires"].(float64)
	if !ok || expiry < 0 {
		return "", 0, fmt.Errorf("kernel element expiry missing")
	}
	return src + " . " + dst, int64(expiry) * int64(time.Millisecond), nil
}
func (l *Lab) runtimeRead(ctx context.Context, ledgers ...flowruntime.Ledger) (map[string]map[string]int64, error) {
	raw, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", "hpc_runtime")
	if e != nil {
		return nil, e
	}
	shape, elems, e := runtimeShape(raw)
	if e != nil || shape != l.runtime.Structure {
		return nil, fmt.Errorf("runtime firewall structure drift: %w", e)
	}
	now, e := bootUptime()
	if e != nil {
		return nil, e
	}
	got := map[string]map[string]int64{}
	for _, name := range flowruntime.SetNames {
		got[name] = map[string]int64{}
	}
	for name, values := range elems {
		for _, v := range values {
			key, remaining, e := runtimeElement(v)
			if e != nil {
				return nil, e
			}
			got[name][key] = int64(now) + remaining
		}
	}
	complete := false
	for _, ledger := range ledgers {
		valid := true
		for name, values := range got {
			for key, end := range values {
				if ledger[name][key] == 0 || end > ledger[name][key] {
					valid = false
				}
			}
		}
		if valid {
			complete = true
			break
		}
	}
	if !complete {
		return nil, fmt.Errorf("runtime elements do not belong to one complete authorized generation")
	}

	return got, nil
}
func (l *Lab) runtimeApply(ctx context.Context) error {
	b, e := l.runtimeBundle()
	if e != nil {
		return e
	}
	now, e := bootUptime()
	if e != nil {
		return e
	}
	definition := flowruntime.Definition(&b.Config, l.spec.env)
	raw, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", "hpc_runtime")
	missing := e != nil && strings.Contains(e.Error(), "No such file")
	if e != nil && !missing {
		return e
	}
	if missing {
		expected, e := l.candidateNFT(ctx, "hpc_runtime", strings.Replace(definition, "chain publish_gate { drop; }", "chain publish_gate { }", 1))
		if e != nil {
			return e
		}
		if l.runtime.Structure != "" && l.runtime.Structure != expected {
			return fmt.Errorf("runtime definition changed outside registered policy")
		}
		l.runtime.Structure = expected
		if e = l.persist(); e != nil {
			return e
		}
		if _, e = l.nftIn(ctx, definition, "-f", "-"); e != nil {
			return e
		}
	} else {
		shape, _, se := runtimeShape(raw)
		if se != nil || l.runtime.Structure == "" || shape != l.runtime.Structure {
			return fmt.Errorf("unowned runtime firewall collision")
		}
		if _, e = l.runtimeRead(ctx, l.runtime.Ledger, l.runtime.Pending); e != nil {
			return e
		}
	}
	l.runtime.State.Expire(int64(now))
	next := flowruntime.Elements(&b.Config, l.spec.env, l.runtime.State, int64(now))
	l.runtime.Pending = next
	l.runtimeView()
	if e = l.persist(); e != nil {
		return e
	}
	if _, e = l.nftIn(ctx, "flush chain inet hpc_runtime publish_gate\nadd rule inet hpc_runtime publish_gate drop\n", "-f", "-"); e != nil {
		return e
	}
	installNow, e := bootUptime()
	if e != nil {
		return e
	}
	var batch strings.Builder
	for _, name := range flowruntime.SetNames {
		fmt.Fprintf(&batch, "flush set inet hpc_runtime %s\n", name)
		keys := []string{}
		for key := range next[name] {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			ms := (next[name][key] - int64(installNow) - int64(50*time.Millisecond)) / int64(time.Millisecond)
			if ms > 0 {
				fmt.Fprintf(&batch, "add element inet hpc_runtime %s { %s timeout %dms }\n", name, key, ms)
			}
		}
	}
	if _, e = l.nftIn(ctx, batch.String(), "-f", "-"); e != nil {
		return e
	}
	got, e := l.runtimeRead(ctx, next)
	if e != nil {
		return e
	}
	after, _ := bootUptime()
	for name, values := range next {
		for key, end := range values {
			if end > int64(after)+int64(100*time.Millisecond) && got[name][key] == 0 {
				return fmt.Errorf("installed DNS/health binding absent on readback")
			}
		}
	}
	// All actual kernel expiries were checked against their original absolute
	// authorization deadline while traffic remained gated. Clearing the gate
	// cannot extend an element, even if this final command is delayed.
	if _, e = l.nftIn(ctx, "flush chain inet hpc_runtime publish_gate\n", "-f", "-"); e != nil {
		return e
	}
	l.runtime.Ledger = next
	l.runtime.Pending = nil
	l.runtimeView()
	return l.persist()
}
func (l *Lab) runtimePolicy(ctx context.Context, b *components.Bundle) error {
	if !b.RuntimeEnabled {
		if l.runtime != nil {
			return fmt.Errorf("runtime policy cannot be replaced by a static bundle")
		}
		return nil
	}
	epoch := uint64(0)
	if l.runtime != nil {
		old, e := l.runtimeBundle()
		if e != nil {
			return e
		}
		if flowruntime.Definition(&old.Config, l.spec.env) != flowruntime.Definition(&b.Config, l.spec.env) {
			return fmt.Errorf("runtime source/guard migration requires a new isolated laboratory")
		}
		epoch = l.runtime.State.Epoch + 1
	}
	if l.runtime == nil {
		l.runtime = &runtimeState{Ledger: flowruntime.Ledger{}}
	}
	members := map[string]flowruntime.Member{}
	for _, d := range b.Deployments {
		members[d.Egress] = flowruntime.Member{State: "unknown"}
	}
	l.runtime.State = &flowruntime.State{Bundle: b.Digest, Epoch: epoch, Clients: map[string]flowruntime.Lease{}, Members: members, Bindings: []flowruntime.Binding{}}
	if e := l.initRuntimeKernel(ctx); e != nil {
		return e
	}
	return l.runtimeApply(ctx)
}
func (l *Lab) StartRuntime(ctx context.Context, leases []flowruntime.Lease) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return 0, e
	}
	defer unlock()
	if l.components == nil || l.components.Phase != "confirmed" || l.journal.Phase != "confirmed" || !l.components.Confirmed.RuntimeEnabled {
		return 0, fmt.Errorf("runtime requires a confirmed dynamic component bundle")
	}
	b := l.components.Confirmed
	if l.runtime == nil || l.runtime.State.Bundle != b.Digest {
		return 0, fmt.Errorf("runtime registration mismatch")
	}
	now, e := bootUptime()
	if e != nil {
		return 0, e
	}
	next, e := flowruntime.New(&b.Config, b.Digest, l.runtime.State.Epoch+1, leases, int64(now))
	if e != nil {
		return 0, e
	}
	l.runtime.State = next
	for source, lease := range next.Clients {
		lease.Blocked = true
		next.Clients[source] = lease
	}
	if e = l.runtimeApply(ctx); e != nil {
		return 0, e
	}
	for source, lease := range next.Clients {
		if !runtimeException(&b.Config, source) {
			if e = l.clearRuntimeFlows(ctx, source, ""); e != nil {
				return 0, e
			}
		}
		lease.Blocked = false
		next.Clients[source] = lease
	}
	if e = l.runtimeApply(ctx); e != nil {
		return 0, e
	}
	return next.Epoch, nil
}

type runtimeProbePlan struct {
	Epoch       uint64
	Bundle      string
	Issued      uint64
	IP          string
	Names       map[string]string
	Inodes      map[string]uint64
	Deployments []components.Deployment
	Intents     map[string]string
	Instances   map[string]string
}
type runtimeProbeResult struct {
	Detail   string
	OK       bool
	Observed int64
}

func coreIdentity(ps []ownedProcess, role string) string {
	for _, p := range ps {
		if p.role == role && p.argv[0] == "/components/sing-box" {
			return fmt.Sprint(p.pid, ":", p.start)
		}
	}
	return ""
}
func (l *Lab) planRuntimeProbe(epoch uint64) (*runtimeProbePlan, error) {
	b, e := l.runtimeBundle()
	if e != nil {
		return nil, e
	}
	if l.journal.Phase != "confirmed" || l.components.Phase != "confirmed" || l.runtime.State.Epoch != epoch {
		return nil, fmt.Errorf("runtime epoch or confirmed version changed")
	}
	ps, e := l.ownedProcesses()
	if e != nil {
		return nil, e
	}
	l.runtime.ProbeIssued++
	p := &runtimeProbePlan{Epoch: epoch, Bundle: b.Digest, Issued: l.runtime.ProbeIssued, IP: l.ip, Names: deep(l.names), Inodes: deep(l.inodes), Deployments: deep(b.Deployments), Intents: map[string]string{}, Instances: map[string]string{}}
	for _, d := range b.Deployments {
		p.Intents[d.Role] = l.componentDir(b, d.Role) + "/desired-agh.yaml"
		p.Instances[d.Role] = coreIdentity(ps, d.Role)
	}
	if e = l.persist(); e != nil {
		return nil, e
	}
	return p, nil
}
func collectRuntimeProbe(ctx context.Context, p *runtimeProbePlan) []runtimeProbeResult {
	var wg sync.WaitGroup
	results := make([]runtimeProbeResult, len(p.Deployments))
	for i, d := range p.Deployments {
		i, d := i, d
		wg.Add(1)
		go func() {
			defer wg.Done()
			actual, e := inode("/run/netns/" + p.Names[d.Role])
			if e != nil || actual != p.Inodes[d.Role] {
				return
			}
			probe, cancel := context.WithTimeout(ctx, 850*time.Millisecond)
			defer cancel()
			cmd := exec.CommandContext(probe, p.IP, "netns", "exec", p.Names[d.Role], "/hpc-agent", "link-probe", "--role", d.Role, "--dns-intent", p.Intents[d.Role])
			raw, err := cmd.CombinedOutput()
			e = err
			detail := ""
			if e != nil {
				detail = e.Error() + ": " + string(raw)
				if len(detail) > 512 {
					detail = detail[:512]
				}
			}
			observed, _ := bootUptime()
			results[i] = runtimeProbeResult{OK: e == nil, Observed: int64(observed), Detail: detail}
		}()
	}
	wg.Wait()
	return results
}
func (l *Lab) commitRuntimeProbe(ctx context.Context, p *runtimeProbePlan, results []runtimeProbeResult) error {
	b, e := l.runtimeBundle()
	if e != nil {
		return e
	}
	if b.Digest != p.Bundle || l.runtime.State.Epoch != p.Epoch || l.runtime.ProbeIssued != p.Issued || l.journal.Phase != "confirmed" || l.components.Phase != "confirmed" {
		return fmt.Errorf("stale probe generation or policy")
	}
	ready, e := l.repairRuntimeKernel(ctx)
	if e != nil {
		return e
	}
	after, e := l.ownedProcesses()
	if e != nil {
		return e
	}
	now, e := bootUptime()
	if e != nil {
		return e
	}
	for i, d := range b.Deployments {
		instance := coreIdentity(after, d.Role)
		result := results[i]
		if instance != p.Instances[d.Role] {
			result.OK = false
		}
		linkUp := ready[l.spec.env.Bindings[i].Interface]
		observed := result.Observed
		if !result.OK || !linkUp {
			observed = int64(now)
		}
		l.runtime.State.Observe(&b.Config, d.Egress, instance, result.OK, linkUp, observed)
		member := l.runtime.State.Members[d.Egress]
		member.LastError = result.Detail
		if !linkUp {
			member.LastError = "owned bearer interface is down"
		}
		l.runtime.State.Members[d.Egress] = member
	}
	l.runtime.State.Pulse = int64(now)
	return l.runtimeApply(ctx)
}

// RuntimeSample is a bounded one-shot library operation. The resident CLI uses
// RunRuntimeProbe to release the coordinator during all external probe I/O.
func (l *Lab) RuntimeSample(ctx context.Context, epoch uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return e
	}
	defer unlock()
	p, e := l.planRuntimeProbe(epoch)
	if e != nil {
		return e
	}
	return l.commitRuntimeProbe(ctx, p, collectRuntimeProbe(ctx, p))
}
func openPersistentWait(ctx context.Context, dir string, runtime bool) (*Lab, error) {
	for {
		var l *Lab
		var e error
		if runtime {
			l, e = OpenRuntime(ctx, dir)
		} else {
			l, e = OpenPersistent(ctx, dir)
		}
		if !errors.Is(e, ErrCoordinatorBusy) {
			return l, e
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}
func RunRuntimeProbe(ctx context.Context, dir string, epoch uint64) error {
	l, e := openPersistentWait(ctx, dir, false)
	if e != nil {
		return e
	}
	p, e := l.planRuntimeProbe(epoch)
	_ = l.Release()
	if e != nil {
		return e
	}
	results := collectRuntimeProbe(ctx, p)
	l, e = openPersistentWait(ctx, dir, false)
	if e != nil {
		return e
	}
	defer l.Release()
	return l.commitRuntimeProbe(ctx, p, results)
}
func OpenPersistentWait(ctx context.Context, dir string) (*Lab, error) {
	return openPersistentWait(ctx, dir, false)
}
func (l *Lab) RotateRuntimeLease(ctx context.Context, source, id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return e
	}
	defer unlock()
	if l.runtime == nil {
		return fmt.Errorf("runtime not initialized")
	}
	now, e := bootUptime()
	if e != nil {
		return e
	}
	if e = l.runtime.State.Rotate(source, id, int64(now+5*time.Minute), int64(now)); e != nil {
		return e
	}
	if e = l.runtimeApply(ctx); e != nil {
		return e
	}
	if e = l.clearRuntimeFlows(ctx, source, ""); e != nil {
		return e
	}
	lease := l.runtime.State.Clients[source]
	lease.Blocked = false
	l.runtime.State.Clients[source] = lease
	if e = l.runtimeApply(ctx); e != nil {
		return e
	}
	return nil
}

// OpenRuntime attaches only from the registered router namespace of this exact
// disposable VM checkpoint. General CLI entry points retain CheckHost.
func OpenRuntime(ctx context.Context, dir string) (*Lab, error) {
	l, e := openPersistent(ctx, dir, true)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			l.Release()
		}
	}()
	if e = l.validateRuntimeHost(); e != nil {
		return nil, e
	}
	ok = true
	return l, nil
}
func (l *Lab) validateRuntimeHost() error {
	boot, e := os.ReadFile("/proc/cmdline")
	if e != nil || os.Geteuid() != 0 || !slices.Contains(strings.Fields(string(boot)), "hpc.isolated_vm=1") {
		return fmt.Errorf("private runtime VM interlock required")
	}
	self, e := inode("/proc/self/ns/net")
	root, re := inode("/proc/1/ns/net")
	if e != nil || re != nil || self == root || self != l.inodes["r"] || l.runtime == nil {
		return fmt.Errorf("private runtime must be in its registered router namespace")
	}
	return nil
}
func runtimeMissing(e error) bool { return e != nil && strings.Contains(e.Error(), "No such file") }

func LoadRuntimeLeases(path string) ([]flowruntime.Lease, error) {
	raw, e := policy.ReadLocal(path)
	if e != nil {
		return nil, e
	}
	var input struct {
		Schema       string `yaml:"schema"`
		Illustrative bool   `yaml:"illustrative_only"`
		Clients      []struct {
			Source   string `yaml:"source"`
			ID       string `yaml:"id"`
			ValidFor int    `yaml:"valid_for_seconds"`
		} `yaml:"clients"`
	}
	if e = policy.DecodeStrict(raw, &input); e != nil {
		return nil, e
	}
	if input.Schema != "hpc.isolated-client-leases/v1alpha1" || !input.Illustrative {
		return nil, fmt.Errorf("explicit illustrative lease fixture required")
	}
	now, e := bootUptime()
	if e != nil {
		return nil, e
	}
	out := []flowruntime.Lease{}
	for _, v := range input.Clients {
		if v.ValidFor < 1 || v.ValidFor > 600 {
			return nil, fmt.Errorf("lease duration must be 1..600s")
		}
		out = append(out, flowruntime.Lease{Source: v.Source, ID: v.ID, Version: 1, Until: int64(now) + int64(time.Duration(v.ValidFor)*time.Second)})
	}
	return out, nil
}
func (l *Lab) RuntimeEndpoint() (string, time.Duration, error) {
	b, e := l.runtimeBundle()
	if e != nil {
		return "", 0, e
	}
	if e = l.identity("r"); e != nil {
		return "", 0, e
	}
	return l.names["r"], time.Duration(b.Config.Health.IntervalSeconds) * time.Second, nil
}

func (l *Lab) clearRuntimeFlows(ctx context.Context, source, address string) error {
	a, e := netip.ParseAddr(source)
	if e != nil || !a.Is4() || !netip.MustParsePrefix("192.0.2.0/24").Contains(a) {
		return fmt.Errorf("invalid owned conntrack source")
	}
	args := []string{"netns", "exec", l.names["r"], "conntrack", "-D", "-f", "ipv4", "-s", source}
	if address != "" {
		a, e = netip.ParseAddr(address)
		if e != nil || !a.Is4() {
			return fmt.Errorf("invalid owned conntrack destination")
		}
		args = append(args, "-d", address)
	}
	_, e = l.command(ctx, "", l.ip, args...)
	if e != nil && !strings.Contains(e.Error(), "0 flow entries") {
		return e
	}
	return nil
}
func runtimeException(c *policy.Config, source string) bool {
	a, e := netip.ParseAddr(source)
	if e != nil {
		return false
	}
	for _, value := range flowruntime.Exceptions(c) {
		if p, e := netip.ParsePrefix(value); e == nil && p.Contains(a) {
			return true
		}
	}
	return false
}
