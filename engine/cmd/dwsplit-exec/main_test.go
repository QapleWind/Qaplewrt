package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUnifiedCLIRejectsMissingScope(t *testing.T) {
	for _, args := range [][]string{nil, {"apply"}, {"session"}, {"session", "--state-dir", "/tmp/example", "--unknown"}} {
		var out, err bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &err); code != 2 || out.Len() != 0 {
			t.Fatalf("args %v code %d out %s", args, code, out.String())
		}
	}
}
