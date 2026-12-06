package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISubcommands(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "sdwan-engine") {
		t.Fatalf("version failed: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", "--config", "../../examples/unified-policy.yaml"}, &out, &errOut); code != 0 {
		t.Fatalf("validate failed: code=%d err=%s", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"render", "--config", "../../examples/unified-policy.yaml"}, &out, &errOut); code != 0 {
		t.Fatalf("render failed: code=%d err=%s", code, errOut.String())
	}
	var rendered map[string]any
	if err := json.Unmarshal(out.Bytes(), &rendered); err != nil {
		t.Fatalf("render JSON invalid: %v", err)
	}
	if !strings.Contains(rendered["nft_table"].(string), "table inet sdwan_unified") {
		t.Fatal("render missing nft_table")
	}

	dir := t.TempDir()
	uci := filepath.Join(dir, "dwsplit")
	boot := filepath.Join(dir, "dwsplit_boot")
	migrated := filepath.Join(dir, "unified.yaml")
	_ = os.WriteFile(uci, []byte("config main 'main'\n\toption if_ct 'wan_ct'\n\toption if_default 'wan_ct'\n\toption if_proxy 'utun'\n"), 0644)
	_ = os.WriteFile(boot, []byte("config guard 'main'\n\toption enabled '1'\n\toption device 'br-lan'\n\toption source '192.168.1.0/24'\n\toption destination '0.0.0.0/0'\n\toption max_wait '30'\n"), 0644)

	out.Reset()
	errOut.Reset()
	if code := run([]string{"import-dwsplit", "--uci", uci, "--boot-uci", boot, "--out", migrated}, &out, &errOut); code != 0 {
		t.Fatalf("import-dwsplit failed: code=%d err=%s", code, errOut.String())
	}
	out.Reset()
	if code := run([]string{"validate", "--config", migrated}, &out, &errOut); code != 0 {
		t.Fatalf("migrated config invalid: code=%d err=%s", code, errOut.String())
	}

	out.Reset()
	if code := run([]string{"boot-guard", "render", "--config", migrated}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "fib daddr type local accept") {
		t.Fatalf("boot-guard render failed: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	// Phase 2 CLI subcommands: explain, render-singbox, import-airport
	out.Reset()
	errOut.Reset()
	if code := run([]string{"explain", "--config", "../../examples/unified-policy.yaml", "--iif", "br-lan", "--src-ip", "192.168.1.50", "--proto", "tcp", "--dport", "443", "--domain", "api.openai.com"}, &out, &errOut); code != 0 {
		t.Fatalf("explain failed: code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"matched_policy_id": "ai_us_only"`) || !strings.Contains(out.String(), `"selected_egress": "sb_self_us"`) {
		t.Fatalf("unexpected explain output: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"render-singbox", "--config", "../../examples/unified-policy.yaml"}, &out, &errOut); code != 0 {
		t.Fatalf("render-singbox failed: code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"type": "tproxy"`) || !strings.Contains(out.String(), `"self_us_vless"`) {
		t.Fatalf("unexpected render-singbox output: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"import-airport", "--config", "../../examples/unified-policy.yaml"}, &out, &errOut); code != 0 {
		t.Fatalf("import-airport failed: code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"node_count": 3`) || strings.Contains(out.String(), "example-airport-password") {
		t.Fatalf("unexpected import-airport output (must count 3 nodes and redact secrets): %s", out.String())
	}
}
