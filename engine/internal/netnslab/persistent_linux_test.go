//go:build linux

package netnslab

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reopen(t *testing.T, dir string) *Lab {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for {
		l, e := OpenPersistent(context.Background(), dir)
		if e == nil {
			return l
		}
		if time.Now().After(until) {
			t.Fatal(e)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
func TestPersistentResumeDeadlineAndLastGood(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	_, e := l.Apply(ctx)
	must(t, e)
	deadline := l.Status().Deadline
	bootDeadline := l.Status().DeadlineBootNanos
	dir := l.dir
	must(t, l.Release())
	h := reopen(t, dir)
	if h.Status().Deadline != deadline || h.Status().DeadlineBootNanos != bootDeadline {
		t.Fatal("restart renewed deadline")
	}
	_, e = h.Confirm(ctx)
	must(t, e)
	must(t, h.Release())
	h = reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	if h.Status().Phase != "confirmed" || len(h.Status().LastKnownGood) == 0 {
		t.Fatal(h.Status())
	}
	must(t, h.verifyExpected(ctx))
}
func TestPersistentCheckpointRejectsCorruptionAndBootChange(t *testing.T) {
	for _, variant := range []string{"checksum", "boot", "namespace", "resource"} {
		t.Run(variant, func(t *testing.T) {
			l := unifiedLab(t, 30)
			dir := l.dir
			b, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
			must(t, e)
			var c sealedCheckpoint
			must(t, json.Unmarshal(b, &c))
			switch variant {
			case "checksum":
				c.Digest = "broken"
			case "boot":
				c.State.BootID = "previous-boot"
			case "namespace":
				c.State.Names["r"] = "root"
			case "resource":
				c.State.Journal.Resources = append(c.State.Journal.Resources, c.State.History[0].Operations[0].Resource)
				c.State.Journal.Resources[0].ID = "injected"
			}
			if variant != "checksum" {
				c.Digest = digest(c.State)
			}
			must(t, atomicJSON(dir, "checkpoint.json", c))
			if h, e := OpenPersistent(context.Background(), dir); e == nil {
				h.Release()
				t.Fatal("accepted corrupt checkpoint")
			}
			must(t, os.WriteFile(filepath.Join(dir, "checkpoint.json"), b, 0600))
		})
	}
}
func TestPersistentAtomicNFTCrashWindows(t *testing.T) {
	for _, window := range []string{"before", "after", "foreign"} {
		t.Run(window, func(t *testing.T) {
			l := unifiedLab(t, 30)
			ctx := context.Background()
			_, e := l.Apply(ctx)
			must(t, e)
			text := l.classText
			// Simulate a durable removal intent at the exact pre/post atomic nft boundary.
			l.nftIntent = &nftIntent{Table: "hpc_class", Text: "", SemanticDigest: "absent"}
			must(t, l.persist())
			if window != "before" {
				_, e = l.nftIn(ctx, "delete table inet hpc_class\n", "-f", "-")
				must(t, e)
			}
			if window == "foreign" {
				_, e = l.nftIn(ctx, "table inet hpc_class {\n chain alien { }\n}\n", "-f", "-")
				must(t, e)
			}
			dir := l.dir
			must(t, l.Release())
			h, e := OpenPersistent(ctx, dir)
			if window == "foreign" {
				t.Cleanup(func() {
					for role, n := range l.names {
						if i, e := inode("/run/netns/" + n); e == nil && i == l.inodes[role] {
							b, e := exec.Command("ip", "netns", "delete", n).CombinedOutput()
							if e != nil {
								t.Errorf("cleanup %s: %v %s", n, e, b)
							}
						}
					}
				})
				if e == nil {
					h.Release()
					t.Fatal("accepted foreign replacement")
				}
				return
			}
			must(t, e)
			defer func() { must(t, h.Close()) }()
			if h.nftIntent != nil {
				t.Fatal("intent not reconciled")
			}
			if window == "before" && h.classText != text {
				t.Fatal("lost before state")
			}
			if window == "after" && h.classText != "" {
				t.Fatal("failed to adopt known after state")
			}
			h.journal.Phase = "preparing"
			must(t, h.persist())
			_, e = h.Recover(ctx)
			must(t, e)
			if h.Status().Phase != "rolled_back_protected" || len(h.Status().Guards) == 0 {
				t.Fatal(h.Status())
			}
		})
	}
}

func fixtureDaemon(t *testing.T, dir, config string) *exec.Cmd {
	t.Helper()
	c := exec.Command("/dwsplit-exec", "daemon", "--state-dir", dir, "--config", config, "--environment", "/work/examples/executor-environment.yaml", "--health", "/work/examples/health.yaml", "--dwsplit-source", "/work/internal/policy/testdata/dwsplit-1.4.4", "--synthetic-fixture", "--bootstrap")
	log, e := os.OpenFile(filepath.Join(filepath.Dir(dir), "daemon.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	must(t, e)
	c.Stdout = log
	c.Stderr = log
	must(t, c.Start())
	t.Cleanup(func() { c.Process.Kill(); c.Wait(); log.Close() })
	until := time.Now().Add(5 * time.Second)
	for {
		b, e := exec.Command("/dwsplit-exec", "ctl", "--state-dir", dir, "--action", "status").CombinedOutput()
		if e == nil {
			var r struct {
				State Journal `json:"state"`
			}
			must(t, json.Unmarshal(b, &r))
			t.Logf("daemon namespace %s", r.State.Namespace)
			break
		}
		if time.Now().After(until) {
			b, _ := os.ReadFile(log.Name())
			t.Fatalf("daemon startup: %s", b)
		}
		time.Sleep(30 * time.Millisecond)
	}
	return c
}
func fixtureWatchdog(t *testing.T, dir string) *exec.Cmd {
	t.Helper()
	c := exec.Command("/dwsplit-exec", "watchdog", "--state-dir", dir)
	log, e := os.OpenFile(filepath.Join(filepath.Dir(dir), "watchdog.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	must(t, e)
	c.Stdout = log
	c.Stderr = log
	must(t, c.Start())
	t.Cleanup(func() { c.Process.Kill(); c.Wait(); log.Close() })
	return c
}
func ctl(t *testing.T, dir, action, id string, gen uint64) Journal {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for {
		b, e := exec.Command("/dwsplit-exec", "ctl", "--state-dir", dir, "--action", action, "--id", id, "--expected-generation", fmt.Sprint(gen)).CombinedOutput()
		if e != nil {
			if strings.Contains(string(b), "coordinator busy") && time.Now().Before(until) {
				time.Sleep(25 * time.Millisecond)
				continue
			}
			t.Fatalf("ctl %s: %v %s", action, e, b)
		}
		var r struct {
			State Journal `json:"state"`
		}
		must(t, json.Unmarshal(b, &r))
		return r.State
	}
}
func waitPhase(t *testing.T, dir, phase string) Journal {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for {
		b, e := os.ReadFile(filepath.Join(dir, "journal.json"))
		must(t, e)
		var j Journal
		must(t, json.Unmarshal(b, &j))
		if j.Phase == phase {
			return j
		}
		if time.Now().After(until) {
			logs, _ := os.ReadFile(filepath.Join(filepath.Dir(dir), "watchdog.log"))
			t.Fatalf("phase %s want %s; %s", j.Phase, phase, logs)
		}
		time.Sleep(30 * time.Millisecond)
	}
}
func shortConfig(t *testing.T, seconds int) string {
	t.Helper()
	b, e := os.ReadFile("/work/examples/executor.yaml")
	must(t, e)
	path := filepath.Join(t.TempDir(), "policy.yaml")
	must(t, os.WriteFile(path, []byte(strings.Replace(string(b), "confirmation_timeout_seconds: 60", fmt.Sprint("confirmation_timeout_seconds: ", seconds), 1)), 0600))
	return path
}
func TestPersistentIndependentWatchdogSurvivesPublisherSIGKILL(t *testing.T) {
	if os.Getenv("HPC_KERNEL_TEST") != "1" {
		t.Skip("isolated VM only")
	}
	dir := filepath.Join(t.TempDir(), "persistent")
	config := shortConfig(t, 2)
	daemon := fixtureDaemon(t, dir, config)
	watch := fixtureWatchdog(t, dir)
	j := ctl(t, dir, "publish", "killed-publisher", 0)
	deadline := j.Deadline
	must(t, daemon.Process.Kill())
	_ = daemon.Wait()
	j = waitPhase(t, dir, "rolled_back_protected")
	if j.Deadline != deadline || len(j.Guards) == 0 || len(j.Resources) != 0 {
		t.Fatal(j)
	}
	must(t, watch.Process.Kill())
	_ = watch.Wait()
	restarted := fixtureDaemon(t, dir, config)
	j = ctl(t, dir, "status", "", 0)
	if j.Phase != "rolled_back_protected" || j.Deadline != deadline {
		t.Fatal(j)
	}
	must(t, restarted.Process.Kill())
	_ = restarted.Wait()
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	h.peers(t)
	h.probe(t, "192.0.2.20", "blocked")
	h.probe(t, "192.0.2.10", "wan")
}
func TestPersistentWatchdogRestartFindsOverdueTransaction(t *testing.T) {
	if os.Getenv("HPC_KERNEL_TEST") != "1" {
		t.Skip("isolated VM only")
	}
	dir := filepath.Join(t.TempDir(), "persistent")
	daemon := fixtureDaemon(t, dir, shortConfig(t, 1))
	watch := fixtureWatchdog(t, dir)
	ctl(t, dir, "publish", "watchdog-restart", 0)
	must(t, watch.Process.Kill())
	_ = watch.Wait()
	must(t, daemon.Process.Kill())
	_ = daemon.Wait()
	time.Sleep(1200 * time.Millisecond)
	b, e := os.ReadFile(filepath.Join(dir, "journal.json"))
	must(t, e)
	var j Journal
	must(t, json.Unmarshal(b, &j))
	if j.Phase != "applied_pending_confirm" {
		t.Fatal(j.Phase)
	}
	watch = fixtureWatchdog(t, dir)
	waitPhase(t, dir, "rolled_back_protected")
	must(t, watch.Process.Kill())
	_ = watch.Wait()
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
}

// The private ext4 image is reused in two separate NIC-free VM boots. Cross-boot
// records survive, but old namespace identities never authorize new targets.
func TestPersistentDiskAcrossBoot(t *testing.T) {
	if os.Getenv("HPC_DISK_TEST") != "1" {
		t.Skip("explicit private disk two-boot test only")
	}
	const dir = "/persist/reboot-case"
	const marker = "hpc-reboot-marker.json"
	path := filepath.Join("/persist", marker)
	type record struct {
		Boot     string
		Digest   string
		Deadline time.Time
	}
	if b, e := os.ReadFile(path); e == nil {
		var r record
		must(t, json.Unmarshal(b, &r))
		current, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
		must(t, e)
		if digest(current) != r.Digest {
			t.Fatal("durable checkpoint changed between boots")
		}
		if time.Now().Before(r.Deadline) {
			t.Fatal("expected overdue transaction after cold boot")
		}
		h, e := OpenPersistent(context.Background(), dir)
		if e == nil {
			h.Release()
			t.Fatal("accepted previous boot namespace identities")
		}
		if !strings.Contains(e.Error(), "another Linux boot") {
			t.Fatal(e)
		}
		after, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
		must(t, e)
		if digest(after) != r.Digest {
			t.Fatal("cross-boot refusal mutated checkpoint")
		}
		ns, e := exec.Command("ip", "netns", "list").CombinedOutput()
		must(t, e)
		if len(strings.TrimSpace(string(ns))) != 0 {
			t.Fatalf("boot refusal created namespaces: %s", ns)
		}
		t.Log("persistent disk retained overdue intent; old boot refused without writes")
		return
	} else if !os.IsNotExist(e) {
		t.Fatal(e)
	}
	l, e := CreateUnified(context.Background(), dir, input(t, 1), "/work/internal/policy/testdata/dwsplit-1.4.4")
	must(t, e)
	_, e = l.Apply(context.Background())
	must(t, e)
	deadline := l.Status().Deadline
	boot := l.bootID
	must(t, l.Release())
	b, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	must(t, e)
	must(t, atomicJSON("/persist", marker, record{boot, digest(b), deadline}))
	t.Log("persisted unconfirmed transaction on private ext4 disk for next boot")
}

func TestPersistentGuardReplacementWriteAhead(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.Confirm(ctx)
	must(t, e)
	next := inputVariant(t, 30, &l.spec.env, true)
	l.spec = next
	l.history = append(l.history, next.plan)
	l.journal.Resources = next.resources()
	l.journal.Phase = "preparing"
	for _, r := range next.resources() {
		if r.Guard != nil {
			l.journal.Guards = append(l.journal.Guards, r)
		}
	}
	text := GuardText(l.journal.Guards, l.spec.env)
	semantic, e := l.candidateNFT(ctx, "hpc_guard", text)
	must(t, e)
	l.nftIntent = &nftIntent{Table: "hpc_guard", Text: text, SemanticDigest: semantic}
	must(t, l.persist())
	_, e = l.nftIn(ctx, "delete table inet hpc_guard\n"+text, "-f", "-")
	must(t, e)
	dir := l.dir
	must(t, l.Release())
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	_, e = h.Recover(ctx)
	must(t, e)
	must(t, h.verifyExpected(ctx))
	if h.Status().Phase != "rolled_back_protected" || len(h.Status().Guards) != 2 || len(h.Status().LastKnownGood) == 0 {
		t.Fatal(h.Status())
	}
}
func TestPersistentGuardRepairAndIdleNoWrites(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.Confirm(ctx)
	must(t, e)
	dir := l.dir
	must(t, l.Release())
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	before, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	must(t, e)
	must(t, h.Protect(ctx))
	_, e = h.Legacy(ctx, "watch-once", h.Status().Generation)
	must(t, e)
	after, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	must(t, e)
	if digest(before) != digest(after) {
		t.Fatal("idle watchdog rewrote persistent checkpoint")
	}
	_, e = h.nftIn(ctx, "delete table inet hpc_guard\n", "-f", "-")
	must(t, e)
	must(t, h.Protect(ctx))
	must(t, h.verifyExpected(ctx))
	_, e = h.nftIn(ctx, "add chain inet hpc_guard alien\n", "-f", "-")
	must(t, e)
	if e = h.Protect(ctx); e == nil {
		t.Fatal("overwrote foreign guard drift")
	}
}
func TestPersistentInterruptedLegacyRequiresRecovery(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.Confirm(ctx)
	must(t, e)
	l.journal.MaintenanceAction = "reloadsets"
	must(t, l.persist())
	dir := l.dir
	must(t, l.Release())
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	_, e = h.Recover(ctx)
	must(t, e)
	if h.Status().Phase != "needs_local_recovery" {
		t.Fatal(h.Status())
	}
	before, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	must(t, e)
	_, e = h.Recover(ctx)
	must(t, e)
	after, e := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	must(t, e)
	if digest(before) != digest(after) {
		t.Fatal("recovery loop rewrote unchanged intent")
	}
	must(t, h.Protect(ctx))
}

func TestPersistentConfirmationUsesBootClock(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	_, e := l.Apply(ctx)
	must(t, e)
	up, e := bootUptime()
	must(t, e)
	l.journal.Deadline = time.Now().Add(time.Hour)
	l.journal.DeadlineBootNanos = int64(up - time.Second)
	must(t, l.persist())
	dir := l.dir
	must(t, l.Release())
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	_, e = h.Tick(ctx)
	must(t, e)
	if h.Status().Phase != "rolled_back_protected" {
		t.Fatal("wall clock extended expired boot-clock deadline")
	}
}
