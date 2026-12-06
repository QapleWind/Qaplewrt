package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		code     int
		contains string
	}{
		{[]string{"version"}, 0, "0.1.0-offline"},
		{[]string{"schema"}, 0, "additionalProperties"},
		{[]string{"apply"}, 2, ""},
		{[]string{"compat", "--config", "../../examples/dwsplit-lab.yaml"}, 2, ""},
		{[]string{"compat", "--config", "../../examples/dwsplit-lab.yaml", "--dwsplit-source", "../../internal/policy/testdata/dwsplit-1.4.4"}, 0, "\"status\": \"conditional\""},
		{[]string{"compat", "--config", "../../examples/draft.yaml", "--dwsplit-source", "../../internal/policy/testdata/dwsplit-1.4.4"}, 1, "\"status\": \"unresolved\""},
		{[]string{"compile", "--config", "../../examples/dwsplit-lab.yaml", "--dwsplit-source", "../../internal/policy/testdata/dwsplit-1.4.4"}, 0, "compatibility_contract"},
		{[]string{"validate"}, 2, ""},
		{[]string{"compile", "--config", "../../examples/draft.yaml"}, 0, "source_unresolved"},
		{[]string{"compile", "--config", "../../examples/lab.yaml", "--require-ready"}, 1, "\"can_apply\": false"},
		{[]string{"validate", "--config", "../../examples/lab.yaml"}, 0, "\"valid\": true"},
		{[]string{"explain", "--config", "../../examples/lab.yaml", "--source", "192.0.2.20", "--domain", "ai.example.com"}, 0, "\"outcome\": \"block\""},
		{[]string{"explain", "--config", "../../examples/lab.yaml", "--source", "192.0.2.20", "--domain", "ai.example.com", "--health", "../../examples/health.yaml"}, 0, "us-wg-01"},
		{[]string{"explain", "--config", "../../examples/lab.yaml", "--source", "bad", "--domain", "ai.example.com"}, 1, ""},
		{[]string{"validate", "--config", "../../examples/lab.yaml", "extra"}, 2, ""},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, err bytes.Buffer
			code := run(tc.args, &out, &err)
			if code != tc.code || !strings.Contains(out.String(), tc.contains) {
				t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), err.String())
			}
			if code == 0 && tc.args[0] != "version" && !json.Valid(out.Bytes()) {
				t.Fatal("stdout not JSON")
			}
		})
	}
}
