//go:build linux

package netnslab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"homelab-policy-controller/internal/executor"
)

// This checkpoint is the authority; journal.json is only a human-readable view.
// Both the publisher and the independent watchdog open it under the same lock.
type checkpoint struct {
	Schema           string                     `json:"schema"`
	BootID           string                     `json:"linux_boot_id"`
	Names            map[string]string          `json:"names"`
	Inodes           map[string]uint64          `json:"inodes"`
	Plan             executor.Plan              `json:"plan"`
	Environment      executor.Environment       `json:"environment"`
	History          []executor.Plan            `json:"validated_plan_history"`
	Journal          Journal                    `json:"journal"`
	ClassText        string                     `json:"class_text"`
	GuardText        string                     `json:"guard_text"`
	NFTDigests       map[string]string          `json:"nft_digests"`
	NFTIntent        *nftIntent                 `json:"nft_write_ahead,omitempty"`
	Expected         map[string]json.RawMessage `json:"expected_kernel"`
	LegacyExpected   map[string]int             `json:"legacy_expected"`
	ExternalExpected string                     `json:"external_expected"`
	Runtime          *runtimeState              `json:"runtime,omitempty"`
	Components       *componentState            `json:"components,omitempty"`
	Unified          bool                       `json:"unified"`
}
type nftIntent struct {
	Table          string `json:"table"`
	Text           string `json:"text"`
	SemanticDigest string `json:"semantic_digest"`
}
type sealedCheckpoint struct {
	Digest string     `json:"digest"`
	State  checkpoint `json:"state"`
}

func atomicJSON(dir, name string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".checkpoint-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(append(b, '\n'))
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, name)); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (l *Lab) saveCheckpoint() error {
	if l.bootID == "" {
		b, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if e != nil {
			return e
		}
		l.bootID = strings.TrimSpace(string(b))
	}
	c := checkpoint{Schema: "dwsplit.isolated-checkpoint/v1alpha1", BootID: l.bootID,
		Names: l.names, Inodes: l.inodes, Plan: l.spec.plan, Environment: l.spec.env, History: l.history,
		Journal: l.journal, ClassText: l.classText, GuardText: l.guardText, NFTDigests: l.nftDigests,
		NFTIntent: l.nftIntent, Expected: l.expected, LegacyExpected: l.legacyExpected,
		ExternalExpected: l.externalExpected, Unified: l.legacy != nil, Components: l.components, Runtime: l.runtime}
	return atomicJSON(l.dir, "checkpoint.json", sealedCheckpoint{digest(c), c})
}

var ownedNS = regexp.MustCompile(`^hpc-it-[0-9a-f]{16}-r$`)

// OpenPersistent attaches only to namespaces proven to belong to a checkpoint
// created by this harness in the same Linux boot. It never accepts a target name.
// The caller must Release the handle, or explicitly Close to destroy the lab.
func OpenPersistent(ctx context.Context, dir string) (*Lab, error) {
	if e := CheckHost(); e != nil {
		return nil, e
	}
	return openPersistent(ctx, dir, false)
}
func openPersistent(ctx context.Context, dir string, runtimeCaller bool) (*Lab, error) {
	dir, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil {
		return nil, e
	}
	if real != dir {
		return nil, fmt.Errorf("state directory must be canonical")
	}
	st, e := os.Stat(dir)
	if e != nil || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, fmt.Errorf("state directory must be root-owned mode 0700")
	}
	f, e := privateFile(filepath.Join(dir, "coordinator.lock"), os.O_RDWR)
	if e != nil {
		return nil, e
	}
	good := false
	defer func() {
		if !good {
			f.Close()
		}
	}()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, fmt.Errorf("%w: %v", ErrCoordinatorBusy, e)
	}
	cf, e := privateFile(filepath.Join(dir, "checkpoint.json"), os.O_RDONLY)
	if e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(cf, 8<<20))
	cf.Close()
	if e != nil {
		return nil, e
	}
	var sealed sealedCheckpoint
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&sealed); e != nil {
		return nil, e
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("trailing checkpoint data")
	}
	c := sealed.State
	if sealed.Digest != digest(c) || c.Schema != "dwsplit.isolated-checkpoint/v1alpha1" {
		return nil, fmt.Errorf("checkpoint checksum/schema mismatch")
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return nil, e
	}
	if c.BootID != strings.TrimSpace(string(boot)) {
		return nil, fmt.Errorf("checkpoint belongs to another Linux boot; isolated topology requires explicit reconstruction")
	}
	spec, e := Prepare(&c.Plan, c.Environment)
	if e != nil {
		return nil, e
	}
	if !ownedNS.MatchString(c.Names["r"]) || len(c.Names) != 5 || len(c.Inodes) != 5 || c.Journal.Namespace != c.Names["r"] {
		return nil, fmt.Errorf("invalid checkpoint namespace allocation")
	}
	stem := strings.TrimSuffix(c.Names["r"], "r")
	for _, role := range []string{"r", "lan", "wan", "t1", "t2"} {
		if c.Names[role] != stem+role || c.Inodes[role] == 0 {
			return nil, fmt.Errorf("invalid checkpoint namespace identity")
		}
	}
	// Reconstruct the resource ledger from fully validated plans, not arbitrary
	// saved commands or resource payloads. Historical guards remain fail-closed.
	if len(c.History) == 0 || len(c.History) > 21 {
		return nil, fmt.Errorf("invalid plan history")
	}
	var resources []executor.Resource
	var classTexts = []string{""}
	for _, p := range c.History {
		s, e := Prepare(&p, c.Environment)
		if e != nil {
			return nil, e
		}
		resources = append(resources, s.resources()...)
		classTexts = append(classTexts, ClassifierText(s.resources(), c.Environment))
	}
	for _, ledger := range [][]executor.Resource{c.Journal.Resources, c.Journal.LastKnownGood, c.Journal.Guards} {
		for _, r := range ledger {
			if !slices.ContainsFunc(resources, func(x executor.Resource) bool { return digest(x) == digest(r) }) {
				return nil, fmt.Errorf("checkpoint resource absent from validated history")
			}
		}
	}
	for _, g := range c.Journal.Guards {
		if g.Guard == nil {
			return nil, fmt.Errorf("invalid guard ledger")
		}
	}
	guardText := GuardText(c.Journal.Guards, c.Environment)
	guardTexts := []string{""}
	for i := 0; i <= len(c.Journal.Guards); i++ {
		guardTexts = append(guardTexts, GuardText(c.Journal.Guards[:i], c.Environment))
	}
	if !slices.Contains(classTexts, c.ClassText) || !slices.Contains(guardTexts, c.GuardText) {
		return nil, fmt.Errorf("checkpoint nft text mismatch")
	}
	if n := c.NFTIntent; n != nil {
		if (n.Table != "hpc_class" && n.Table != "hpc_guard") || (n.Table == "hpc_class" && !slices.Contains(classTexts, n.Text)) || (n.Table == "hpc_guard" && n.Text != guardText) {
			return nil, fmt.Errorf("invalid nft write-ahead intent")
		}
	}
	ip, e := exec.LookPath("ip")
	if e != nil {
		return nil, e
	}
	nft, e := exec.LookPath("nft")
	if e != nil {
		return nil, e
	}
	l := &Lab{ip: ip, nft: nft, dir: dir, names: c.Names, inodes: c.Inodes, lock: f, lockHeld: true, quietCommands: true, spec: spec,
		journal: c.Journal, classText: c.ClassText, guardText: c.GuardText, nftDigests: c.NFTDigests,
		nftIntent: c.NFTIntent, expected: c.Expected, history: c.History, bootID: c.BootID,
		legacyExpected: c.LegacyExpected, externalExpected: c.ExternalExpected, components: c.Components, runtime: c.Runtime}
	if c.Unified {
		l.legacy, e = loadLegacy(filepath.Join(dir, "legacy-source"))
		if e != nil {
			return nil, e
		}
		bridge, e := os.ReadFile(filepath.Join(dir, "legacy-entry.sh"))
		if e != nil || !bytes.Equal(bridge, legacyBridge) {
			return nil, fmt.Errorf("staged bridge changed")
		}
	}
	if e = l.validateComponents(); e != nil {
		return nil, e
	}
	if e = l.validateRuntime(); e != nil {
		return nil, e
	}
	for _, role := range []string{"r", "lan", "wan", "t1", "t2"} {
		if e = l.identity(role); e != nil {
			return nil, e
		}
	}
	if runtimeCaller {
		if e = l.validateRuntimeHost(); e != nil {
			return nil, e
		}
	}
	if e = l.reconcileNFT(ctx); e != nil {
		return nil, e
	}
	good = true
	return l, nil
}
func privateFile(path string, flags int) (*os.File, error) {
	f, e := os.OpenFile(path, flags|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		f.Close()
		return nil, fmt.Errorf("state file must be a root-owned regular file mode 0600")
	}
	return f, nil
}

// Release leaves kernel resources and the durable deadline intact. It is used
// on daemon exit; only the explicit isolated cleanup operation calls Close.
func (l *Lab) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.lock.Close()
}

func semanticNFT(b []byte) (string, error) {
	var v struct {
		NFTables []map[string]any `json:"nftables"`
	}
	if e := json.Unmarshal(b, &v); e != nil {
		return "", e
	}
	var rows []map[string]any
	for _, row := range v.NFTables {
		if _, ok := row["metainfo"]; ok {
			continue
		}
		for _, obj := range row {
			if m, ok := obj.(map[string]any); ok {
				delete(m, "handle")
				delete(m, "index")
			}
		}
		rows = append(rows, row)
	}
	return digest(rows), nil
}

// Compile the candidate in a fresh private scratch namespace. This supplies an
// exact semantic fingerprint before committing, without guessing kernel handles.
func (l *Lab) candidateNFT(ctx context.Context, table, text string) (string, error) {
	if text == "" {
		return "absent", nil
	}
	n := l.names["r"] + "-check"
	if _, e := os.Lstat("/run/netns/" + n); !os.IsNotExist(e) {
		return "", fmt.Errorf("scratch namespace collision")
	}
	if _, e := l.host(ctx, "netns", "add", n); e != nil {
		return "", e
	}
	defer l.host(context.Background(), "netns", "delete", n)
	if _, e := l.command(ctx, text, l.ip, "netns", "exec", n, l.nft, "-f", "-"); e != nil {
		return "", e
	}
	b, e := l.command(ctx, "", l.ip, "netns", "exec", n, l.nft, "-j", "list", "table", "inet", table)
	if e != nil {
		return "", e
	}
	return semanticNFT(b)
}
func (l *Lab) reconcileNFT(ctx context.Context) error {
	n := l.nftIntent
	if n == nil {
		return nil
	}
	b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", n.Table)
	missing := e != nil && strings.Contains(e.Error(), "No such file")
	if e != nil && !missing {
		return e
	}
	after := missing && n.SemanticDigest == "absent"
	if e == nil {
		s, e := semanticNFT(b)
		if e != nil {
			return e
		}
		after = s == n.SemanticDigest
	}
	before := missing && l.nftDigests[n.Table] == ""
	if e == nil && digest(json.RawMessage(b)) == l.nftDigests[n.Table] {
		before = true
	}
	if !before && !after {
		return fmt.Errorf("interrupted nft write contains foreign drift; local recovery required")
	}
	if after {
		if missing {
			delete(l.nftDigests, n.Table)
		} else {
			l.nftDigests[n.Table] = digest(json.RawMessage(b))
		}
		if n.Table == "hpc_guard" {
			l.guardText = n.Text
		} else {
			l.classText = n.Text
		}
	}
	l.nftIntent = nil
	l.journal.Events = append(l.journal.Events, "reconciled interrupted atomic nft write")
	return l.persist()
}

// Recover is used only by the independent watchdog. It resumes interrupted
// rollback/preparation, and never renews a publication deadline on restart.
func (l *Lab) Recover(ctx context.Context) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	if l.journal.MaintenanceAction != "" {
		if l.journal.Phase == "needs_local_recovery" {
			return deep(l.journal), nil
		}
		l.journal.Phase = "needs_local_recovery"
		l.journal.Events = append(l.journal.Events, "interrupted legacy maintenance requires footprint reconciliation")
		e = l.persist()
		return deep(l.journal), e
	}
	if l.journal.Phase == "preparing" || l.journal.Phase == "rolling_back" {
		for _, r := range l.journal.Resources {
			if r.Guard != nil && !slices.ContainsFunc(l.journal.Guards, func(g executor.Resource) bool { return g.ID == r.ID }) {
				l.journal.Guards = append(l.journal.Guards, r)
			}
		}
		if e = l.persist(); e == nil {
			e = l.rollback(ctx)
		}
		return deep(l.journal), e
	}
	return deep(l.journal), nil
}

func (l *Lab) Environment() executor.Environment { return deep(l.spec.env) }

// Protect repairs a missing independently retained guard even while the core
// daemon is absent. An altered/foreign table is never silently overwritten.
func (l *Lab) Protect(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return e
	}
	defer unlock()
	if len(l.journal.Guards) == 0 {
		return nil
	}
	b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", "hpc_guard")
	if e == nil {
		if digest(json.RawMessage(b)) != l.nftDigests["hpc_guard"] {
			return fmt.Errorf("independent guard contains foreign drift")
		}
		return nil
	}
	if !strings.Contains(e.Error(), "No such file") {
		return e
	}
	if e = l.replaceNFT(ctx, "hpc_guard", GuardText(l.journal.Guards, l.spec.env), &l.guardText); e != nil {
		return e
	}
	b, e = l.nftIn(ctx, "", "-j", "list", "table", "inet", "hpc_guard")
	if e != nil {
		return e
	}
	if l.expected != nil {
		l.expected["hpc_guard"] = b
	}
	l.journal.Events = append(l.journal.Events, "independent watchdog restored missing guard")
	return l.persist()
}
