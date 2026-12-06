package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaboratoryCLI(t *testing.T) {
	dir := t.TempDir()
	at := "2026-10-16T10:00:20+08:00"
	var output bytes.Buffer
	runOK := func(args ...string) string {
		t.Helper()
		output.Reset()
		var stderr bytes.Buffer
		if code := run(args, &output, &stderr); code != 0 {
			t.Fatalf("code=%d args=%v stderr=%s", code, args, stderr.String())
		}
		if !json.Valid(output.Bytes()) {
			t.Fatal("invalid JSON", output.String())
		}
		return output.String()
	}
	runOK("init", "--state-dir", dir, "--environment", "../../examples/executor-environment.yaml", "--at", at)
	plan := runOK("build", "--state-dir", dir, "--config", "../../examples/executor.yaml", "--dwsplit-source", "../../internal/policy/testdata/dwsplit-1.4.4", "--health", "../../examples/health.yaml", "--at", at)
	path := filepath.Join(t.TempDir(), "plan.json")
	if e := os.WriteFile(path, []byte(plan), 0600); e != nil {
		t.Fatal(e)
	}
	result := runOK("apply", "--state-dir", dir, "--plan", path, "--id", "cli", "--at", at)
	if !strings.Contains(result, "applied_pending_confirm") {
		t.Fatal(result)
	}
	result = runOK("evaluate", "--state-dir", dir, "--packet", "../../examples/executor-packet.yaml")
	if !strings.Contains(result, "wg-demo-us1") {
		t.Fatal(result)
	}
	result = runOK("confirm", "--state-dir", dir, "--id", "cli", "--at", "2026-10-16T10:00:21+08:00")
	if !strings.Contains(result, "confirmed") {
		t.Fatal(result)
	}
	for _, args := range [][]string{{"apply", "--state-dir", dir, "--plan", "../../examples/lab.plan.json", "--id", "bad"}, {"init", "--state-dir", dir, "--environment", "../../examples/executor-environment.yaml", "--at", at}, {"build", "--state-dir", dir}, {"apply", "--state-dir", dir}, {"watch", "--state-dir", dir, "--at", at}, {"apply-live"}} {
		var err bytes.Buffer
		if code := run(args, &output, &err); code == 0 {
			t.Fatal("bad command accepted", args)
		}
	}
}
func TestDemonstrationCLI(t *testing.T) {
	var out, err bytes.Buffer
	code := run([]string{"demo", "--state-dir", t.TempDir(), "--environment", "../../examples/executor-environment.yaml", "--config", "../../examples/executor.yaml", "--dwsplit-source", "../../internal/policy/testdata/dwsplit-1.4.4", "--health", "../../examples/health.yaml", "--at", "2026-10-16T10:00:20+08:00"}, &out, &err)
	if code != 0 || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "unsafe_unprotected_fallback") {
		t.Fatalf("demo: %d %s %s", code, out.String(), err.String())
	}
}
