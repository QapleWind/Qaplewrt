//go:build linux

package netnslab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"homelab-policy-controller/internal/components"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/flowruntime"
)

type ComponentStatus struct {
	Phase     string `json:"phase"`
	Candidate string `json:"candidate_digest"`
	Confirmed string `json:"confirmed_digest"`
	Runtime   string `json:"runtime_evidence"`
}
type componentState struct {
	Phase         string             `json:"phase"`
	Candidate     *components.Bundle `json:"candidate"`
	Confirmed     *components.Bundle `json:"confirmed"`
	PauseSemantic string             `json:"pause_semantic"`
	PeerNFT       map[string]string  `json:"peer_nft"`
}

// A probe runs inside an owned child namespace, so CheckHost's root-interface
// test does not apply to that process. Bind it instead to the exact private
// checkpoint, current boot, bundle artifact path and recorded namespace inode.
func CheckComponentProbe(role, intent string) error {
	if (role != "t1" && role != "t2") || os.Geteuid() != 0 {
		return fmt.Errorf("private component probe required")
	}
	boot, e := os.ReadFile("/proc/cmdline")
	if e != nil || !slices.Contains(strings.Fields(string(boot)), "hpc.isolated_vm=1") {
		return fmt.Errorf("probe requires the disposable VM boot interlock")
	}
	abs, e := filepath.Abs(intent)
	if e != nil {
		return e
	}
	real, e := filepath.EvalSymlinks(abs)
	if e != nil || real != abs || filepath.Base(abs) != "desired-agh.yaml" || filepath.Base(filepath.Dir(abs)) != role {
		return fmt.Errorf("noncanonical component probe input")
	}
	roleDir := filepath.Dir(abs)
	digestDir := filepath.Dir(roleDir)
	componentDir := filepath.Dir(digestDir)
	if filepath.Base(componentDir) != "components" {
		return fmt.Errorf("invalid component artifact path")
	}
	dir := filepath.Dir(componentDir)
	f, e := privateFile(filepath.Join(dir, "checkpoint.json"), os.O_RDONLY)
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 8<<20))
	if e != nil {
		return e
	}
	var sealed sealedCheckpoint
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&sealed); e != nil {
		return e
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing probe checkpoint")
	}
	c := sealed.State
	if sealed.Digest != digest(c) || c.Schema != "dwsplit.isolated-checkpoint/v1alpha1" || c.Components == nil {
		return fmt.Errorf("invalid probe checkpoint")
	}
	id, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(id)) != c.BootID {
		return fmt.Errorf("probe checkpoint boot mismatch")
	}
	self, e := inode("/proc/self/ns/net")
	root, re := inode("/proc/1/ns/net")
	if e != nil || re != nil || self == root || self != c.Inodes[role] {
		return fmt.Errorf("probe is outside its owned child namespace")
	}
	for _, b := range []*components.Bundle{c.Components.Candidate, c.Components.Confirmed} {
		if b != nil && strings.TrimPrefix(b.Digest, "sha256:") == filepath.Base(digestDir) {
			if e = components.Validate(b, c.Environment); e != nil {
				return e
			}
			return nil
		}
	}
	return fmt.Errorf("probe bundle is not registered")
}

func (l *Lab) componentView() {
	if l.components == nil {
		return
	}
	s := &ComponentStatus{Phase: l.components.Phase, Runtime: "isolated_fixture_only"}
	if l.components.Candidate != nil {
		s.Candidate = l.components.Candidate.Digest
	}
	if l.components.Confirmed != nil {
		s.Confirmed = l.components.Confirmed.Digest
	}
	l.journal.Components = s
}
func (l *Lab) validateComponents() error {
	if l.components == nil {
		return nil
	}
	s := l.components
	if !slices.Contains([]string{"preparing", "pending", "confirmed", "restoring", "protected"}, s.Phase) {
		return fmt.Errorf("invalid component phase")
	}
	for _, b := range []*components.Bundle{s.Candidate, s.Confirmed} {
		if b != nil {
			if e := components.Validate(b, l.spec.env); e != nil {
				return e
			}
		}
	}
	if s.PauseSemantic != "" && len(s.PauseSemantic) != 64 {
		return fmt.Errorf("invalid component pause ledger")
	}
	for role := range s.PeerNFT {
		if role != "t1" && role != "t2" && role != "t1-guard" && role != "t2-guard" {
			return fmt.Errorf("invalid component role ledger")
		}
	}
	return nil
}

func pinnedComponentBinary(path, want string) error {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("private pinned component binary required")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != want {
		return fmt.Errorf("component binary checksum mismatch")
	}
	return nil
}
func (l *Lab) preflightComponents(ctx context.Context, b *components.Bundle) error {
	coreSHA, aghSHA, err := components.RuntimeChecksums()
	if err != nil {
		return err
	}
	if e := pinnedComponentBinary("/components/sing-box", coreSHA); e != nil {
		return e
	}
	if e := pinnedComponentBinary("/components/AdGuardHome", aghSHA); e != nil {
		return e
	}
	for _, d := range b.Deployments {
		dir := l.componentDir(b, d.Role)
		if e := os.MkdirAll(dir, 0700); e != nil {
			return e
		}
		if e := os.WriteFile(filepath.Join(dir, "core.json"), d.Core, 0600); e != nil {
			return e
		}
		if e := os.WriteFile(filepath.Join(dir, "desired-agh.yaml"), []byte(d.DNS), 0600); e != nil {
			return e
		}
		for _, program := range []string{"sing-box", "AdGuardHome"} {
			args := []string{"check", "-c", filepath.Join(dir, "core.json")}
			if program == "AdGuardHome" {
				args = []string{"--check-config", "-c", filepath.Join(dir, "desired-agh.yaml"), "-w", dir}
			}
			args = append([]string{"netns", "exec", l.names[d.Role], "/components/" + program}, args...)
			if e := l.identity(d.Role); e != nil {
				return e
			}
			if _, e := l.command(ctx, "", l.ip, args...); e != nil {
				return fmt.Errorf("%s rejected component artifact: %w", program, e)
			}
		}
	}
	return nil
}
func (l *Lab) componentDir(b *components.Bundle, role string) string {
	return filepath.Join(l.dir, "components", strings.TrimPrefix(b.Digest, "sha256:"), role)
}
func (l *Lab) componentNFT(ctx context.Context, role string, input string, args ...string) ([]byte, error) {
	if e := l.identity(role); e != nil {
		return nil, e
	}
	v := append([]string{"netns", "exec", l.names[role], l.nft}, args...)
	return l.command(ctx, input, l.ip, v...)
}

const peerTable = `table inet hpc_component {
 chain handoff_nat { type nat hook prerouting priority -100; policy accept;
  iifname "eth0" tcp dport 18080 redirect to :18081
 }
}
`
const peerInputGuard = `table inet hpc_component_ingress {
 chain handoff_input { type filter hook input priority -10; policy accept;
  ct state { established, related } accept
  iifname "eth0" tcp dport 18081 ct status dnat ct original proto-dst 18080 accept
  iifname "eth0" drop
 }
}
`

func (l *Lab) installPeerNFT(ctx context.Context, role string) error {
	for _, item := range []struct{ key, table, text string }{{role + "-guard", "hpc_component_ingress", peerInputGuard}, {role, "hpc_component", peerTable}} {
		current, e := l.componentNFT(ctx, role, "", "-j", "list", "table", "inet", item.table)
		if e == nil {
			actual, se := semanticNFT(current)
			if se != nil || l.components.PeerNFT[item.key] == "" || actual != l.components.PeerNFT[item.key] {
				return fmt.Errorf("component peer resource drift")
			}
			continue
		}
		if !strings.Contains(e.Error(), "No such file") {
			return e
		}
		expected, e := l.candidateNFT(ctx, item.table, item.text)
		if e != nil {
			return e
		}
		if old := l.components.PeerNFT[item.key]; old != "" && old != expected {
			return fmt.Errorf("component peer intent differs")
		}
		l.components.PeerNFT[item.key] = expected
		if e = l.persist(); e != nil {
			return e
		}
		if _, e = l.componentNFT(ctx, role, item.text, "-f", "-"); e != nil {
			return e
		}
	}
	return nil
}

func (l *Lab) pauseComponents(ctx context.Context) error {
	if l.components == nil {
		return nil
	}
	guards := deep(l.journal.Guards)
	if b := l.components.Candidate; b != nil {
		for _, op := range b.Network.Operations {
			if op.Resource.Guard != nil && !slices.ContainsFunc(guards, func(g executor.Resource) bool { return g.ID == op.Resource.ID }) {
				guards = append(guards, deep(op.Resource))
			}
		}
	}
	for i := range guards {
		for j := range guards[i].Guard.Matches {
			if guards[i].Guard.Matches[j].Action != "delegate" {
				guards[i].Guard.Matches[j].AllowedInterfaces = []string{"hpc-no-egress"}
			}
		}
	}
	text := strings.ReplaceAll(GuardText(guards, l.spec.env), "hpc_guard", "hpc_component_pause")
	b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", "hpc_component_pause")
	if e == nil {
		s, e := semanticNFT(b)
		if e != nil || l.components.PauseSemantic == "" || s != l.components.PauseSemantic {
			return fmt.Errorf("combined pause resource drift")
		}
		return nil
	}
	if !strings.Contains(e.Error(), "No such file") {
		return e
	}
	semantic, e := l.candidateNFT(ctx, "hpc_component_pause", text)
	if e != nil {
		return e
	}
	l.components.PauseSemantic = semantic
	if e = l.persist(); e != nil {
		return e
	}
	_, e = l.nftIn(ctx, text, "-f", "-")
	return e
}
func (l *Lab) unpauseComponents(ctx context.Context) error {
	b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", "hpc_component_pause")
	if e == nil {
		s, e := semanticNFT(b)
		if e != nil || s != l.components.PauseSemantic {
			return fmt.Errorf("combined pause resource drift")
		}
		if _, e = l.nftIn(ctx, "delete table inet hpc_component_pause\n", "-f", "-"); e != nil {
			return e
		}
	} else if !strings.Contains(e.Error(), "No such file") {
		return e
	}
	l.components.PauseSemantic = ""
	return l.persist()
}

// Process ownership uses the exact pinned executable, complete argv, private
// bundle path and namespace inode. No saved PID or arbitrary command is trusted.
type ownedProcess struct {
	pid   int
	argv  []string
	role  string
	start string
}

func (l *Lab) ownedProcesses() ([]ownedProcess, error) {
	entries, e := os.ReadDir("/proc")
	if e != nil {
		return nil, e
	}
	var out []ownedProcess
	for _, entry := range entries {
		pid, e := strconv.Atoi(entry.Name())
		if e != nil {
			continue
		}
		raw, e := os.ReadFile("/proc/" + entry.Name() + "/cmdline")
		if e != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if len(args) == 0 || (args[0] != "/components/sing-box" && args[0] != "/components/AdGuardHome") {
			continue
		}
		role := ""
		for _, r := range []string{"t1", "t2"} {
			ns, e := inode("/proc/" + entry.Name() + "/ns/net")
			if e == nil && ns == l.inodes[r] {
				role = r
			}
		}
		if role == "" {
			continue
		}
		actual, ae := os.Stat("/proc/" + entry.Name() + "/exe")
		pinned, pe := os.Stat(args[0])
		if errors.Is(ae, os.ErrNotExist) {
			// A terminating process can lose exe between cmdline and exe
			// reads. Only skip a vanished/zombie/empty-cmdline process;
			// a live process with a different executable still fails closed.
			stat, se := os.ReadFile("/proc/" + entry.Name() + "/stat")
			again, ce := os.ReadFile("/proc/" + entry.Name() + "/cmdline")
			fields := strings.Fields(string(stat)[strings.LastIndex(string(stat), ")")+1:])
			if errors.Is(se, os.ErrNotExist) || (se == nil && len(fields) > 0 && fields[0] == "Z") || (ce == nil && len(again) == 0) {
				continue
			}
		}
		if ae != nil || pe != nil || !os.SameFile(actual, pinned) {
			return nil, fmt.Errorf("component executable identity differs")
		}
		known := false
		for _, b := range []*components.Bundle{l.components.Candidate, l.components.Confirmed} {
			if b == nil {
				continue
			}
			dir := l.componentDir(b, role)
			wanted := []string{"/components/sing-box", "run", "-c", filepath.Join(dir, "core.json")}
			if args[0] == "/components/AdGuardHome" {
				wanted = []string{"/components/AdGuardHome", "--no-check-update", "-c", filepath.Join(dir, "AdGuardHome.yaml"), "-w", dir}
			}
			if slices.Equal(args, wanted) {
				known = true
			}
		}
		if !known {
			return nil, fmt.Errorf("unknown component process in owned namespace")
		}
		stat, e := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if e != nil {
			continue
		}
		fields := strings.Fields(string(stat)[strings.LastIndex(string(stat), ")")+1:])
		if len(fields) < 20 || fields[0] == "Z" {
			continue
		}
		out = append(out, ownedProcess{pid: pid, argv: args, role: role, start: fields[19]})
	}
	return out, nil
}

// Linux ARM64 and AMD64 use syscall numbers 434/424 for pidfd_open and
// pidfd_send_signal. Open explicitly: os.FindProcess can silently fall back
// to a numeric PID on resource failure, which cannot bind a signal safely.
func (l *Lab) signalComponent(p ownedProcess, signal syscall.Signal) error {
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		return fmt.Errorf("component pidfd signalling is unsupported on this architecture")
	}
	fd, _, errno := syscall.Syscall(434, uintptr(p.pid), 0, 0)
	if errno == syscall.ESRCH {
		return nil
	}
	if errno != 0 {
		return fmt.Errorf("pidfd_open failed; refusing PID fallback: %w", errno)
	}
	defer syscall.Close(int(fd))
	current, e := l.ownedProcesses()
	if e != nil {
		return e
	}
	if !slices.ContainsFunc(current, func(q ownedProcess) bool {
		return q.pid == p.pid && q.start == p.start && slices.Equal(q.argv, p.argv)
	}) {
		return nil
	}
	_, _, errno = syscall.Syscall6(424, fd, uintptr(signal), 0, 0, 0, 0)
	if errno == syscall.ESRCH {
		return nil
	}
	if errno != 0 {
		return fmt.Errorf("pidfd_send_signal: %w", errno)
	}
	return nil
}
func (l *Lab) stopComponents(ctx context.Context) error {
	if l.components == nil {
		return nil
	}
	ps, e := l.ownedProcesses()
	if e != nil {
		return e
	}
	for _, p := range ps {
		if e = l.signalComponent(p, syscall.SIGTERM); e != nil {
			return e
		}
	}
	soft := time.Now().Add(500 * time.Millisecond)
	hard := soft.Add(2 * time.Second)
	for time.Now().Before(hard) {
		remaining, e := l.ownedProcesses()
		if e != nil {
			return e
		}
		if len(remaining) == 0 {
			return nil
		}
		if time.Now().After(soft) {
			for _, p := range remaining {
				if !slices.ContainsFunc(ps, func(old ownedProcess) bool { return old.pid == p.pid && old.start == p.start }) {
					return fmt.Errorf("component process changed during stop")
				}
				if e = l.signalComponent(p, syscall.SIGKILL); e != nil {
					return e
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("component process did not exit; protection retained")
}
func (l *Lab) startComponents(ctx context.Context, b *components.Bundle) error {
	if b == nil {
		return nil
	}
	if e := l.preflightComponents(ctx, b); e != nil {
		return e
	}
	for _, d := range b.Deployments {
		if e := l.installPeerNFT(ctx, d.Role); e != nil {
			return e
		}
		dir := l.componentDir(b, d.Role)
		if e := os.WriteFile(filepath.Join(dir, "AdGuardHome.yaml"), []byte(d.DNS), 0600); e != nil {
			return e
		}
		for _, program := range []string{"sing-box", "AdGuardHome"} {
			args := []string{"run", "-c", filepath.Join(dir, "core.json")}
			if program == "AdGuardHome" {
				args = []string{"--no-check-update", "-c", filepath.Join(dir, "AdGuardHome.yaml"), "-w", dir}
			}
			args = append([]string{"netns", "exec", l.names[d.Role], "/components/" + program}, args...)
			if e := l.identity(d.Role); e != nil {
				return e
			}
			log, e := os.OpenFile(filepath.Join(dir, program+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if e != nil {
				return e
			}
			cmd := exec.Command(l.ip, args...)
			cmd.Stdout = log
			cmd.Stderr = log
			if e = cmd.Start(); e != nil {
				log.Close()
				return e
			}
			go func() { _ = cmd.Wait(); _ = log.Close() }()
		}
	}
	deadline := time.Now().Add(8 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		if last = l.verifyComponents(ctx, b); last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	var details []string
	for _, d := range b.Deployments {
		for _, program := range []string{"sing-box", "AdGuardHome"} {
			raw, _ := os.ReadFile(filepath.Join(l.componentDir(b, d.Role), program+".log"))
			if len(raw) > 2500 {
				raw = raw[len(raw)-2500:]
			}
			details = append(details, d.Role+"/"+program+": "+string(raw))
		}
	}
	return fmt.Errorf("component startup/readback failed: %w; logs: %s", last, strings.Join(details, " | "))
}
func (l *Lab) verifyComponents(ctx context.Context, b *components.Bundle) error {
	ps, e := l.ownedProcesses()
	if e != nil {
		return e
	}
	if len(ps) != len(b.Deployments)*2 {
		return fmt.Errorf("component process set incomplete: got %d, expected %d", len(ps), len(b.Deployments)*2)
	}
	for _, d := range b.Deployments {
		dir := l.componentDir(b, d.Role)
		for _, wanted := range [][]string{{"/components/sing-box", "run", "-c", filepath.Join(dir, "core.json")}, {"/components/AdGuardHome", "--no-check-update", "-c", filepath.Join(dir, "AdGuardHome.yaml"), "-w", dir}} {
			count := 0
			for _, process := range ps {
				if process.role == d.Role && slices.Equal(process.argv, wanted) {
					count++
				}
			}
			if count != 1 {
				return fmt.Errorf("component process version/identity differs")
			}
		}
		raw, e := os.ReadFile(filepath.Join(dir, "core.json"))
		var compactGot, compactWant bytes.Buffer
		if e != nil || json.Compact(&compactGot, raw) != nil || json.Compact(&compactWant, d.Core) != nil || !bytes.Equal(compactGot.Bytes(), compactWant.Bytes()) {
			return fmt.Errorf("core config readback drift")
		}
		for _, item := range []struct{ key, table string }{{d.Role, "hpc_component"}, {d.Role + "-guard", "hpc_component_ingress"}} {
			raw, e := l.componentNFT(ctx, d.Role, "", "-j", "list", "table", "inet", item.table)
			if e != nil {
				return e
			}
			actual, e := semanticNFT(raw)
			if e != nil || actual != l.components.PeerNFT[item.key] {
				return fmt.Errorf("component peer resource drift")
			}
		}
		desired := filepath.Join(dir, "desired-agh.yaml")
		raw, e = os.ReadFile(desired)
		if e != nil || string(raw) != d.DNS {
			return fmt.Errorf("DNS intent drift")
		}
		args := []string{"netns", "exec", l.names[d.Role], "/hpc-agent", "probe", "--role", d.Role, "--dns-intent", desired}
		if _, e = l.command(ctx, "", l.ip, args...); e != nil {
			return fmt.Errorf("component behavior/readback failed: %w", e)
		}
	}
	return nil
}
func (l *Lab) PublishComponents(ctx context.Context, spec *Spec, b *components.Bundle, expected uint64, id string) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	if e = components.Validate(b, l.spec.env); e != nil {
		return deep(l.journal), e
	}
	if l.components != nil && l.components.Confirmed != nil && l.components.Confirmed.RuntimeEnabled != b.RuntimeEnabled {
		return deep(l.journal), fmt.Errorf("changing runtime mode requires a new isolated laboratory")
	}
	if spec == nil || b.Network.Digest != spec.plan.Digest {
		return deep(l.journal), fmt.Errorf("component/network version mismatch")
	}
	if id == l.journal.RequestID && l.components != nil && l.components.Candidate != nil && l.components.Candidate.ConfigDigest == b.ConfigDigest && l.components.Candidate.BusinessPlanDigest == b.BusinessPlanDigest && components.Hash(l.components.Candidate.Network.Operations) == components.Hash(b.Network.Operations) {
		return deep(l.journal), nil
	}
	if !requestName.MatchString(id) || id == l.journal.RequestID || slices.Contains(l.journal.RequestIDs, id) || expected != l.journal.Generation || !slices.Contains([]string{"ready", "ready_protected", "confirmed", "rolled_back_protected"}, l.journal.Phase) {
		return deep(l.journal), fmt.Errorf("stale/reused request or transaction pending")
	}
	if e = spec.freshAt(time.Now()); e != nil {
		return deep(l.journal), e
	}
	newHistory := !slices.ContainsFunc(l.history, func(p executor.Plan) bool { return p.Digest == b.Network.Digest })
	if newHistory && len(l.history) >= 21 {
		return deep(l.journal), fmt.Errorf("validated plan history capacity exceeded")
	}
	if l.runtime != nil && b.RuntimeEnabled {
		old, err := l.runtimeBundle()
		if err != nil {
			return deep(l.journal), err
		}
		if flowruntime.Definition(&old.Config, l.spec.env) != flowruntime.Definition(&b.Config, l.spec.env) {
			return deep(l.journal), fmt.Errorf("runtime source/guard migration requires a new isolated laboratory")
		}
	}
	if e = l.preflightComponents(ctx, b); e != nil {
		return deep(l.journal), e
	}
	if newHistory {
		l.history = append(l.history, deep(b.Network))
	}
	if l.components == nil {
		l.components = &componentState{PeerNFT: map[string]string{}}
	}
	l.components.Phase = "preparing"
	l.components.Candidate = deep(b)
	// Retain strict intent even if the very first component startup fails
	// before the network transaction has installed its classifier/resources.
	for _, op := range b.Network.Operations {
		if op.Resource.Guard != nil && !slices.ContainsFunc(l.journal.Guards, func(g executor.Resource) bool { return g.ID == op.Resource.ID }) {
			l.journal.Guards = append(l.journal.Guards, deep(op.Resource))
		}
	}
	l.componentView()
	if e = l.persist(); e != nil {
		return deep(l.journal), e
	}
	if e = l.runtimePolicy(ctx, b); e == nil {
		e = l.pauseComponents(ctx)
	}
	if e == nil {
		e = l.stopComponents(ctx)
	}
	if e == nil {
		e = l.startComponents(ctx, b)
	}
	if e == nil && os.Getenv("HPC_COMPONENT_TEST") == "1" && os.Getenv("HPC_COMPONENT_INTERRUPT") == "after-start" {
		if e = atomicJSON(l.dir, "component-fault.marker", map[string]string{"stage": "after-start"}); e == nil {
			<-ctx.Done()
			e = ctx.Err()
		}
	}
	if e == nil {
		_, e = l.publish(ctx, spec, expected, id)
	}
	if e == nil {
		l.components.Phase = "pending"
		l.componentView()
		e = l.persist()
	}
	if e == nil {
		e = l.unpauseComponents(ctx)
	}
	if e != nil {
		cause := e
		recovery, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return deep(l.journal), errors.Join(cause, l.rollback(recovery))
	}
	return deep(l.journal), nil
}
func (l *Lab) confirmComponents(ctx context.Context) error {
	if l.components == nil {
		return nil
	}
	if l.components.Candidate == nil || l.components.Phase != "pending" {
		return fmt.Errorf("component transaction not ready")
	}
	if e := l.verifyComponents(ctx, l.components.Candidate); e != nil {
		return e
	}
	if os.Getenv("HPC_COMPONENT_TEST") == "1" && os.Getenv("HPC_COMPONENT_INTERRUPT") == "during-confirm" {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(750 * time.Millisecond):
		}
	}
	return nil
}
func (l *Lab) restoreComponents(ctx context.Context) error {
	if l.components == nil {
		return nil
	}
	l.components.Phase = "restoring"
	l.componentView()
	if e := l.persist(); e != nil {
		return e
	}
	if e := l.stopComponents(ctx); e != nil {
		return e
	}
	if e := l.startComponents(ctx, l.components.Confirmed); e != nil {
		return e
	}
	if l.components.Confirmed != nil && l.components.Confirmed.RuntimeEnabled {
		if e := l.runtimePolicy(ctx, l.components.Confirmed); e != nil {
			return e
		}
	}
	if l.components.Confirmed == nil {
		l.components.Phase = "protected"
	} else {
		l.components.Phase = "confirmed"
	}
	l.componentView()
	return l.unpauseComponents(ctx)
}

// ComponentTick also handles a publisher interrupted before network publication.
// The existing independent watchdog calls Tick and thus shares this recovery.
func (l *Lab) ComponentEvidence(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.components == nil || l.components.Confirmed == nil {
		return fmt.Errorf("no confirmed component version")
	}
	return l.verifyComponents(ctx, l.components.Confirmed)
}
