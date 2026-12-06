package netnslab

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestReviewedLegacyBundle(t *testing.T) {
	root := "../policy/testdata/dwsplit-1.4.4"
	if os.Getenv("HPC_KERNEL_TEST") == "1" {
		root = "/work/internal/policy/testdata/dwsplit-1.4.4"
	}
	b, e := loadLegacy(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, mutation := range []string{"edited", "symlink"} {
		t.Run(mutation, func(t *testing.T) {
			dir := t.TempDir()
			for path, data := range b.files {
				dst := filepath.Join(dir, path)
				if e := os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(dst, data, 0600); e != nil {
					t.Fatal(e)
				}
			}
			init := filepath.Join(dir, "root/etc/init.d/dwsplit")
			if mutation == "edited" {
				if e := os.WriteFile(init, []byte("#!/bin/sh\nexit 0\n"), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.Remove(init); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(filepath.Join(dir, "build.sh"), init); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := loadLegacy(dir); e == nil {
				t.Fatal("unreviewed runtime accepted")
			}
		})
	}
}
func TestLegacyEntryRejectsHost(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "entry.sh")
	if e := os.WriteFile(script, legacyBridge, 0600); e != nil {
		t.Fatal(e)
	}
	c := exec.Command("/bin/sh", script, "/unavailable", dir, "refresh")
	if e, ok := c.Run().(*exec.ExitError); !ok || e.ExitCode() != 65 {
		t.Fatalf("host interlock did not reject: %v", e)
	}
}
