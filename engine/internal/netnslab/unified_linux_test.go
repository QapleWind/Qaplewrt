//go:build linux

package netnslab

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func unifiedLab(t *testing.T, timeout int) *Lab {
	t.Helper()
	if os.Getenv("HPC_KERNEL_TEST") != "1" {
		t.Skip("explicit isolated kernel experiment only")
	}
	spec := input(t, timeout)
	l, e := CreateUnified(context.Background(), filepath.Join(t.TempDir(), "unified"), spec, "/work/internal/policy/testdata/dwsplit-1.4.4")
	must(t, e)
	t.Logf("unified namespace %s", l.names["r"])
	t.Cleanup(func() { must(t, l.Close()) })
	return l
}

func TestUnifiedSessionCLI(t *testing.T) {
	if os.Getenv("HPC_KERNEL_TEST") != "1" {
		t.Skip("isolated VM only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "cli")
	c := exec.CommandContext(ctx, "/dwsplit-exec", "session", "--state-dir", dir, "--config", "/work/examples/executor.yaml", "--environment", "/work/examples/executor-environment.yaml", "--health", "/work/examples/health.yaml", "--dwsplit-source", "/work/internal/policy/testdata/dwsplit-1.4.4", "--synthetic-fixture", "--duration", "10s")
	in, e := c.StdinPipe()
	must(t, e)
	out, e := c.StdoutPipe()
	must(t, e)
	var stderr strings.Builder
	c.Stderr = &stderr
	must(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	read := func() map[string]any {
		t.Helper()
		if !scanner.Scan() {
			t.Fatalf("no session reply: %v %s", scanner.Err(), stderr.String())
		}
		var reply map[string]any
		must(t, json.Unmarshal(scanner.Bytes(), &reply))
		return reply
	}
	ready := read()
	if ready["action"] != "ready" || ready["can_apply"] != false || len(ready["controller_blockers"].([]any)) == 0 {
		t.Fatal(ready)
	}
	gen := float64(0)
	command := func(action, id string, wantError bool) map[string]any {
		t.Helper()
		r := map[string]any{"action": action, "expected_generation": gen}
		if id != "" {
			r["id"] = id
		}
		b, _ := json.Marshal(r)
		_, e := fmt.Fprintln(in, string(b))
		must(t, e)
		reply := read()
		_, hasError := reply["error"]
		if hasError != wantError {
			t.Fatalf("action %s: %v", action, reply)
		}
		state := reply["state"].(map[string]any)
		gen = state["generation"].(float64)
		return state
	}
	if state := command("publish", "cli-1", false); state["phase"] != "applied_pending_confirm" {
		t.Fatal(state)
	}
	command("confirm", "wrong-id", true)
	if state := command("confirm", "cli-1", false); state["phase"] != "confirmed" {
		t.Fatal(state)
	}
	command("reloadsets", "", false)
	command("unsupported", "", true)
	if state := command("stop", "", false); state["phase"] != "stopped_protected" {
		t.Fatal(state)
	}
	if state := command("start", "", false); state["phase"] != "ready_protected" {
		t.Fatal(state)
	}
	must(t, in.Close())
	closed := read()
	if closed["cleaned_up"] != true {
		t.Fatal(closed)
	}
	must(t, c.Wait())
	b, e := exec.Command("ip", "netns", "list").CombinedOutput()
	must(t, e)
	if len(strings.TrimSpace(string(b))) != 0 {
		t.Fatalf("leaked namespaces: %s", b)
	}
}

func TestUnifiedSessionWatchdog(t *testing.T) {
	if os.Getenv("HPC_KERNEL_TEST") != "1" {
		t.Skip("isolated VM only")
	}
	dir := t.TempDir()
	data, e := os.ReadFile("/work/examples/executor.yaml")
	must(t, e)
	config := filepath.Join(dir, "short-confirm.yaml")
	must(t, os.WriteFile(config, []byte(strings.Replace(string(data), "confirmation_timeout_seconds: 60", "confirmation_timeout_seconds: 1", 1)), 0600))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/dwsplit-exec", "session", "--state-dir", filepath.Join(dir, "state"), "--config", config, "--environment", "/work/examples/executor-environment.yaml", "--health", "/work/examples/health.yaml", "--dwsplit-source", "/work/internal/policy/testdata/dwsplit-1.4.4", "--synthetic-fixture", "--duration", "5s")
	in, e := c.StdinPipe()
	must(t, e)
	out, e := c.StdoutPipe()
	must(t, e)
	var stderr strings.Builder
	c.Stderr = &stderr
	must(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	s := bufio.NewScanner(out)
	s.Buffer(make([]byte, 4096), 1<<20)
	read := func() Journal {
		t.Helper()
		if !s.Scan() {
			t.Fatalf("watchdog session ended: %s", stderr.String())
		}
		var reply struct {
			State Journal `json:"state"`
			Error string  `json:"error"`
		}
		must(t, json.Unmarshal(s.Bytes(), &reply))
		if reply.Error != "" {
			t.Fatal(reply.Error)
		}
		return reply.State
	}
	read()
	_, e = fmt.Fprintln(in, `{"action":"publish","id":"watchdog","expected_generation":0}`)
	must(t, e)
	if j := read(); j.Phase != "applied_pending_confirm" {
		t.Fatal(j.Phase)
	}
	// The protocol reader is idle. Only the local worker can perform this rollback.
	time.Sleep(1300 * time.Millisecond)
	_, e = fmt.Fprintln(in, `{"action":"status"}`)
	must(t, e)
	if j := read(); j.Phase != "rolled_back_protected" || len(j.Guards) == 0 {
		t.Fatal(j)
	}
	must(t, in.Close())
	read()
	must(t, c.Wait())
}
func legacy(t *testing.T, l *Lab, action string) {
	t.Helper()
	_, e := l.Legacy(context.Background(), action, l.Status().Generation)
	must(t, e)
}
func TestUnifiedOriginalLifecycle(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.Confirm(ctx)
	must(t, e)
	l.probe(t, "192.0.2.20", "t1")
	l.probe(t, "192.0.2.10", "wan")
	l.probeTo(t, "192.0.2.10", "203.0.113.20", "wan")
	legacy(t, l, "reloadsets")
	legacy(t, l, "refresh")
	l.probe(t, "192.0.2.20", "t1")
	legacy(t, l, "ifdown")
	l.probe(t, "192.0.2.10", "blocked")
	l.probe(t, "192.0.2.20", "t1")
	legacy(t, l, "ifup")
	l.probe(t, "192.0.2.10", "wan")
	legacy(t, l, "proxy-on")
	l.probeTo(t, "192.0.2.10", "203.0.113.20", "t2")
	l.probe(t, "192.0.2.20", "t1")
	legacy(t, l, "proxy-off")
	l.probeTo(t, "192.0.2.10", "203.0.113.20", "wan")
	legacy(t, l, "emergency")
	l.probe(t, "192.0.2.10", "t2")
	l.probe(t, "192.0.2.20", "t1")
	legacy(t, l, "restore")
	l.probe(t, "192.0.2.10", "wan")
	l.probe(t, "192.0.2.20", "t1")
	legacy(t, l, "stop")
	if l.Status().Phase != "stopped_protected" {
		t.Fatal(l.Status().Phase)
	}
	l.probe(t, "192.0.2.20", "blocked")
	legacy(t, l, "start")
	l.probe(t, "192.0.2.20", "blocked")
	if l.Status().Phase != "ready_protected" {
		t.Fatal(l.Status().Phase)
	}
	b, e := os.ReadFile(filepath.Join(l.dir, "legacy/events.log"))
	must(t, e)
	if !strings.Contains(string(b), "表 101:") || !strings.Contains(string(b), "应急线路") {
		t.Fatal(string(b))
	}
}
func TestUnifiedNewRevisionRollback(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.Confirm(ctx)
	must(t, e)
	l.probe(t, "192.0.2.20", "t1")
	secondary := inputVariant(t, 30, &l.spec.env, true)
	oldGen := l.Status().Generation
	_, e = l.Publish(ctx, secondary, oldGen, "revision-2")
	must(t, e)
	// Existing conntrack mark remains frozen; a second source creates a new flow.
	l.probe(t, "192.0.2.20", "t1")
	l.probe(t, "192.0.2.21", "t2")
	if _, e = l.Publish(ctx, secondary, oldGen, "revision-2"); e != nil {
		t.Fatal("idempotent retry", e)
	}
	_, e = l.Rollback(ctx)
	must(t, e)
	// Rollback selects the previous primary for new tuples while retaining
	// established second-revision flows. No conntrack flush is required.
	l.probePort(t, "192.0.2.21", "198.51.100.20", 19081, "t1")
	l.probe(t, "192.0.2.21", "t2")
	if _, e = l.Publish(ctx, secondary, oldGen, "stale-request"); e == nil {
		t.Fatal("stale generation accepted")
	}
}
func TestUnifiedCoordinatorLock(t *testing.T) {
	l := unifiedLab(t, 30)
	f, e := os.OpenFile(filepath.Join(l.dir, "coordinator.lock"), os.O_RDWR, 0600)
	must(t, e)
	defer f.Close()
	must(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_, e = l.Apply(context.Background())
	if !errors.Is(e, ErrCoordinatorBusy) {
		t.Fatal(e)
	}
	_, e = l.Legacy(context.Background(), "refresh", l.Status().Generation)
	if !errors.Is(e, ErrCoordinatorBusy) {
		t.Fatal(e)
	}
}
func TestUnifiedWatchRepairsMissingLegacyRule(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.ipIn(ctx, "r", "rule", "del", "pref", "101")
	must(t, e)
	legacy(t, l, "watch-once")
	_, e = l.Confirm(ctx)
	must(t, e)
	l.probe(t, "192.0.2.20", "t1")
	l.probe(t, "192.0.2.10", "wan")
}
func TestUnifiedRefusesForeignLegacyCollision(t *testing.T) {
	l := unifiedLab(t, 30)
	ctx := context.Background()
	_, e := l.ipIn(ctx, "r", "rule", "add", "pref", "101", "fwmark", "0x999", "table", "201")
	must(t, e)
	if _, e = l.Legacy(ctx, "refresh", l.Status().Generation); e == nil {
		t.Fatal("foreign legacy collision overwritten")
	}
}
