package netnslab

import (
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func input(t *testing.T, timeout int) *Spec {
	return inputVariant(t, timeout, nil, false)
}

func inputVariant(t *testing.T, timeout int, base *executor.Environment, secondary bool) *Spec {
	t.Helper()
	root := "../.."
	if os.Getenv("HPC_KERNEL_TEST") == "1" {
		root = "/work"
	}
	e, err := executor.LoadEnvironment(filepath.Join(root, "examples/executor-environment.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	e.Lease.ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano)
	if base != nil {
		e = deep(*base)
	}
	c, err := policy.Load(filepath.Join(root, "examples/executor.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c.Controller.Publishing.ConfirmationTimeoutSeconds = timeout
	if secondary {
		c.Metadata.Version = "unified-secondary"
	}
	h, err := policy.LoadHealth(filepath.Join(root, "examples/health.yaml"), c)
	if err != nil {
		t.Fatal(err)
	}
	h.EvaluatedAt = now.Format(time.RFC3339Nano)
	for i := range h.Members {
		h.Members[i].ObservedAt = now.Format(time.RFC3339Nano)
		if secondary && h.Members[i].Egress == "us-wg-01" {
			h.Members[i].State = "down"
		}
	}
	d, err := policy.InspectDWSplit(filepath.Join(root, "internal/policy/testdata/dwsplit-1.4.4"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "simulation")
	if err = executor.Init(dir, e, now); err != nil {
		t.Fatal(err)
	}
	s, err := executor.Status(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := executor.Build(c, d, s, h, now)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := Prepare(p, e)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestPrepareRejectsMutatedInput(t *testing.T) {
	s := input(t, 30)
	for _, mutation := range []string{"digest", "mode", "can_apply", "owner", "binding"} {
		t.Run(mutation, func(t *testing.T) {
			p, e := deep(s.plan), deep(s.env)
			switch mutation {
			case "digest":
				p.Digest = "sha256:tampered"
			case "mode":
				p.Mode = "live"
			case "can_apply":
				p.CanApply = true
			case "owner":
				p.Operations[0].Resource.Owner = "dwsplit"
			case "binding":
				e.Bindings[0].TableID = 100
			}
			if _, err := Prepare(&p, e); err == nil {
				t.Fatal("invalid experiment accepted")
			}
		})
	}
}

func TestCachedSelectionHealthExpires(t *testing.T) {
	s := input(t, 30)
	at := time.Now()
	if e := s.freshAt(at); e != nil {
		t.Fatal(e)
	}
	if e := s.freshAt(at.Add(time.Duration(s.plan.HealthSnapshot.MaxAgeSeconds+1) * time.Second)); e == nil {
		t.Fatal("stale selection can be newly published")
	}
}
