package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"homelab-policy-controller/internal/policy"
)

func fixture(t *testing.T) (string, *Plan, time.Time) {
	t.Helper()
	at, _ := instant("2026-10-16T10:00:20+08:00")
	env, e := LoadEnvironment("../../examples/executor-environment.yaml")
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = Init(dir, env, at); e != nil {
		t.Fatal(e)
	}
	s, e := Status(dir)
	if e != nil {
		t.Fatal(e)
	}
	c, e := policy.Load("../../examples/executor.yaml")
	if e != nil {
		t.Fatal(e)
	}
	source, e := policy.InspectDWSplit("../policy/testdata/dwsplit-1.4.4")
	if e != nil {
		t.Fatal(e)
	}
	health, e := policy.LoadHealth("../../examples/health.yaml", c)
	if e != nil {
		t.Fatal(e)
	}
	p, e := Build(c, source, s, health, at)
	if e != nil {
		t.Fatal(e)
	}
	return dir, p, at
}
func applyConfirmed(t *testing.T) (string, *Plan, time.Time) {
	t.Helper()
	dir, p, at := fixture(t)
	if _, e := Apply(dir, p, "one", at, Faults{}); e != nil {
		t.Fatal(e)
	}
	if _, e := Confirm(dir, "one", at.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	return dir, p, at
}
func original() Packet {
	return Packet{Direction: "original", Ingress: "lan-demo", Source: "192.0.2.20", Destination: "198.51.100.20", State: "new", Protocol: "tcp"}
}
func evaluate(t *testing.T, dir string, p Packet) RouteDecision {
	t.Helper()
	s, e := Status(dir)
	if e != nil {
		t.Fatal(e)
	}
	d, e := Evaluate(s, p)
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func rehashPlan(p *Plan) { p.Digest = ""; p.Digest = hash(*p) }

func TestNewManagementIntentCannotBecomeLabDelegation(t *testing.T) {
	dir, _, at := fixture(t)
	state, e := Status(dir)
	if e != nil {
		t.Fatal(e)
	}
	source, e := policy.InspectDWSplit("../policy/testdata/dwsplit-1.4.4")
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"manual", "block"} {
		t.Run(kind, func(t *testing.T) {
			c, e := policy.Load("../../examples/executor.yaml")
			if e != nil {
				t.Fatal(e)
			}
			if kind == "manual" {
				for i := range c.EgressGroups {
					if c.EgressGroups[i].Selector == "priority_failover" {
						c.EgressGroups[i].Selector = "manual"
						c.EgressGroups[i].Selected = c.EgressGroups[i].Members[0].Egress
					}
				}
			} else {
				for i := range c.Egresses {
					if c.Egresses[i].Type == "legacy_default" {
						c.Egresses[i].Type = "block"
					}
				}
				for i := range c.EgressGroups {
					if c.EgressGroups[i].Selector == "fixed" {
						c.EgressGroups[i].FailAction = "block"
					}
				}
			}
			if r := policy.Validate(c); !r.Valid {
				t.Fatalf("counterexample not valid: %+v", r)
			}
			h, e := policy.LoadHealth("../../examples/health.yaml", c)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = Build(c, source, state, h, at); e == nil {
				t.Fatal("unsupported intent became delegated lab traffic")
			}
		})
	}
}

func TestTransactionConfirmIdempotencyAndOwnership(t *testing.T) {
	dir, p, at := fixture(t)
	before, _ := Status(dir)
	foreign := foreignDigest(before)
	tx, e := Apply(dir, p, "one", at, Faults{})
	if e != nil || tx.Phase != "applied_pending_confirm" {
		t.Fatalf("apply: %+v %v", tx, e)
	}
	if again, e := Apply(dir, p, "one", at.Add(time.Second), Faults{}); e != nil || again.Generation != tx.Generation {
		t.Fatalf("idempotence: %+v %v", again, e)
	}
	if _, e = Apply(dir, p, "two", at.Add(time.Second), Faults{}); !errors.Is(e, ErrBusy) {
		t.Fatal("pending transaction not serialized", e)
	}
	tx, e = Confirm(dir, "one", at.Add(2*time.Second))
	if e != nil || tx.Phase != "confirmed" {
		t.Fatalf("confirm: %+v %v", tx, e)
	}
	if _, e = Confirm(dir, "one", at.Add(3*time.Second)); e != nil {
		t.Fatal(e)
	}
	after, _ := Status(dir)
	if after.CanApply || after.LastConfirmedDigest != p.Digest || foreignDigest(after) != foreign {
		t.Fatal("foreign resources or mode changed")
	}
	p2 := clone(*p)
	p2.ControllerPlanDigest = "other"
	rehashPlan(&p2)
	if _, e = Apply(dir, &p2, "one", at.Add(4*time.Second), Faults{}); e == nil {
		t.Fatal("idempotency key reuse accepted")
	}
	if _, e = Apply(dir, p, "old-baseline", at.Add(4*time.Second), Faults{}); e == nil {
		t.Fatal("stale baseline replay accepted")
	}
}
func TestPreflightRejectsUnsafePlans(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Plan)
	}{
		{"live_mode", func(p *Plan) { p.CanApply = true }},
		{"wrong_schema", func(p *Plan) { p.SchemaVersion = "hpc.plan/v1alpha1" }},
		{"wrong_node", func(p *Plan) { p.NodeID = "other" }},
		{"wrong_boot", func(p *Plan) { p.BootID = "other" }},
		{"wrong_generation", func(p *Plan) { p.ExpectedGeneration++ }},
		{"wrong_token", func(p *Plan) { p.FencingToken-- }},
		{"expired", func(p *Plan) { p.ExpiresAt = p.CreatedAt }},
		{"foreign_owner", func(p *Plan) { p.Operations[1].Resource.Owner = "dwsplit" }},
		{"foreign_table", func(p *Plan) { p.Operations[1].Resource.Table.ID = 101; p.Operations[1].Resource.ID = "table:101" }},
		{"arbitrary_command", func(p *Plan) { p.Operations[1].Stage = "shell" }},
		{"wrong_order", func(p *Plan) { p.Operations[0], p.Operations[1] = p.Operations[1], p.Operations[0] }},
		{"missing_fallback", func(p *Plan) {
			r := p.Operations[1].Resource.Table
			r.Routes = slices.DeleteFunc(r.Routes, func(r Route) bool { return r.Type == "unreachable" })
		}},
		{"no_lan_return", func(p *Plan) {
			r := p.Operations[1].Resource.Table
			r.Routes = slices.DeleteFunc(r.Routes, func(r Route) bool { return r.Prefix != "0.0.0.0/0" })
		}},
		{"direct_default", func(p *Plan) { p.Operations[1].Resource.Table.Routes[1].Interface = "wan-demo" }},
		{"no_ingress_selector", func(p *Plan) {
			for i := range p.Operations {
				if p.Operations[i].Resource.Rule != nil {
					p.Operations[i].Resource.Rule.Ingresses = nil
				}
			}
		}},
		{"no_guard", func(p *Plan) { p.Operations = p.Operations[1:] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, p, at := fixture(t)
			before, _ := Status(dir)
			tc.change(p)
			rehashPlan(p)
			if _, e := Apply(dir, p, "bad", at, Faults{}); e == nil {
				t.Fatal("unsafe plan accepted")
			}
			after, _ := Status(dir)
			if before.Checksum != after.Checksum {
				t.Fatal("rejected plan mutated model")
			}
		})
	}
}
func TestFailureAndCrashRollback(t *testing.T) {
	for _, stage := range []string{"guard", "table", "rule", "classifier"} {
		for _, crash := range []bool{false, true} {
			name := stage + "/failure"
			if crash {
				name = stage + "/crash"
			}
			t.Run(name, func(t *testing.T) {
				dir, p, at := fixture(t)
				before, _ := Status(dir)
				foreign := foreignDigest(before)
				f := Faults{FailAfterStage: stage}
				if crash {
					f = Faults{CrashAfterStage: stage}
				}
				_, e := Apply(dir, p, "one", at, f)
				if e == nil {
					t.Fatal("fault did not trigger")
				}
				if crash {
					if !errors.Is(e, ErrSimulatedCrash) {
						t.Fatal(e)
					}
					if _, e = Tick(dir, at.Add(time.Second)); e != nil {
						t.Fatal(e)
					}
				}
				s, e := Status(dir)
				if e != nil {
					t.Fatal(e)
				}
				if s.Transactions[0].Phase != "rolled_back_protected" || foreignDigest(s) != foreign {
					t.Fatal("rollback/foreign state incorrect")
				}
				d := evaluate(t, dir, original())
				if d.Outcome != "blocked_strict_guard" {
					t.Fatalf("rollback leaked: %+v", d)
				}
			})
		}
	}
}
func TestTimeoutAndConfirmDrift(t *testing.T) {
	dir, p, at := fixture(t)
	_, _ = Apply(dir, p, "one", at, Faults{})
	if _, e := Confirm(dir, "one", at.Add(60*time.Second)); e == nil {
		t.Fatal("late confirmation accepted")
	}
	s, _ := Status(dir)
	if s.Transactions[0].Phase != "rolled_back_protected" {
		t.Fatal("late confirmation did not recover")
	}
	dir, p, at = fixture(t)
	_, _ = Apply(dir, p, "one", at, Faults{})
	if e := mutateModel(dir, func(s *State) {
		for i := range s.Resources {
			if s.Resources[i].Owner == Owner && s.Resources[i].Table != nil {
				s.Resources[i].Table.Routes = nil
			}
		}
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := Confirm(dir, "one", at.Add(time.Second)); e == nil {
		t.Fatal("resource drift confirmed")
	}
	if d := evaluate(t, dir, original()); d.Outcome != "blocked_strict_guard" {
		t.Fatal(d)
	}
}
func TestFencingAndForeignCollisionRecovery(t *testing.T) {
	dir, p, at := fixture(t)
	_, _ = Apply(dir, p, "one", at, Faults{})
	_ = mutateModel(dir, func(s *State) { s.Environment.Lease.FencingToken++ })
	before, _ := Status(dir)
	if _, e := Tick(dir, at.Add(time.Second)); e == nil {
		t.Fatal("stale fencing wrote resources")
	}
	after, _ := Status(dir)
	if !after.RecoveryRequired || hash(before.Resources) != hash(after.Resources) {
		t.Fatal("stale recovery mutated resources")
	}
	dir, p, at = fixture(t)
	_, _ = Apply(dir, p, "one", at, Faults{})
	_ = mutateModel(dir, func(s *State) { s.Resources[0].Foreign = []byte(`{"updated":true}`) }) // modify a foreign inventory resource
	if _, e := Confirm(dir, "one", at.Add(time.Second)); e == nil {
		t.Fatal("foreign drift was ignored")
	}
	// An ownership collision must never be repaired by overwriting its new owner.
	dir, p, at = fixture(t)
	_, _ = Apply(dir, p, "one", at, Faults{})
	_ = mutateModel(dir, func(s *State) {
		for i := range s.Resources {
			if s.Resources[i].Kind == "guard" {
				s.Resources[i].Owner = "other"
			}
		}
	})
	if _, e := Tick(dir, at.Add(time.Second)); e == nil {
		t.Fatal("guard ownership conflict ignored")
	}
	s, _ := Status(dir)
	if !s.RecoveryRequired {
		t.Fatal("recovery conflict not surfaced")
	}
}
func TestReferenceRoutingAndFailureGuards(t *testing.T) {
	dir, _, _ := applyConfirmed(t)
	d := evaluate(t, dir, original())
	if d.Outcome != "forward" || d.Interface != "wg-demo-us1" || d.TableID != 200 {
		t.Fatal(d)
	}
	p := original()
	p.State = "new"
	p.CTMark = 0x100
	p.Mark = 0x80000000
	d = evaluate(t, dir, p)
	if d.Packet.Mark != 0x80000100 || d.Interface != "wg-demo-us1" {
		t.Fatal("new-state restore/foreign bits", d)
	}
	p = original()
	p.CTMark = 101
	p.State = "established"
	d = evaluate(t, dir, p)
	if d.Packet.Mark != 101 || d.Outcome != "blocked_strict_guard" {
		t.Fatal("existing delegated connection must not be silently reselected", d)
	}
	p = original()
	p.Source = "192.0.2.10"
	d = evaluate(t, dir, p)
	if d.Outcome != "forward" || d.Interface != "wan-demo" || d.Packet.Mark != 101 {
		t.Fatal("explicit client override", d)
	}
	reply := Packet{Direction: "reply", Ingress: "wan-demo", Source: "198.51.100.20", Destination: "203.0.113.9", PostDNATDestination: "192.0.2.20", State: "established", Protocol: "tcp", CTMark: 0x100}
	d = evaluate(t, dir, reply)
	if d.Packet.Mark != 0x100 || d.TableID != 254 || d.Interface != "lan-demo" || !strings.Contains(strings.Join(d.Trace, " "), "including on reply") {
		t.Fatal("dwsplit reply restore/return path", d)
	}
	for _, kind := range []string{"empty_table", "throw", "missing_rule", "missing_classifier", "down_tunnel", "dwsplit_stop", "unsafe_reply_selectors", "all_guards_lost"} {
		t.Run(kind, func(t *testing.T) {
			dir, _, at := applyConfirmed(t)
			_ = mutateModel(dir, func(s *State) {
				switch kind {
				case "empty_table", "throw":
					for i := range s.Resources {
						if s.Resources[i].Owner == Owner && s.Resources[i].Table != nil {
							if kind == "throw" {
								s.Resources[i].Table.Routes = []Route{{"0.0.0.0/0", "throw", "", 0}}
							} else {
								s.Resources[i].Table.Routes = nil
							}
						}
					}
				case "missing_rule", "missing_classifier":
					k := "rule"
					if kind == "missing_classifier" {
						k = "classifier"
					}
					s.Resources = slices.DeleteFunc(s.Resources, func(r Resource) bool { return r.Owner == Owner && r.Kind == k })
				case "down_tunnel":
					for i := range s.Environment.Interfaces {
						if s.Environment.Interfaces[i].Role == "tunnel" {
							s.Environment.Interfaces[i].Up = false
						}
					}
				case "dwsplit_stop":
					s.Resources = slices.DeleteFunc(s.Resources, func(r Resource) bool { return r.Owner == "dwsplit" })
				case "unsafe_reply_selectors":
					for i := range s.Resources {
						r := &s.Resources[i]
						if r.Owner == Owner && r.Rule != nil {
							r.Rule.Ingresses = nil
							r.Rule.Sources = nil
						}
						if r.Owner == Owner && r.Table != nil {
							r.Table.Routes = slices.DeleteFunc(r.Table.Routes, func(v Route) bool { return v.Prefix != "0.0.0.0/0" })
						}
					}
				case "all_guards_lost":
					s.Resources = slices.DeleteFunc(s.Resources, func(r Resource) bool { return r.Owner == Owner })
				}
			})
			pkt := original()
			if kind == "unsafe_reply_selectors" {
				pkt = reply
			}
			d := evaluate(t, dir, pkt)
			if kind == "dwsplit_stop" {
				if d.Outcome != "forward" || d.Interface != "wg-demo-us1" {
					t.Fatal(d)
				}
			} else if kind == "all_guards_lost" {
				if d.Outcome != "unsafe_unprotected_fallback" {
					t.Fatal(d)
				}
				if _, e := Tick(dir, at.Add(2*time.Second)); e != nil {
					t.Fatal(e)
				}
				if d = evaluate(t, dir, pkt); d.Outcome != "blocked_strict_guard" {
					t.Fatal("watchdog guard reconciliation failed", d)
				}
			} else if kind == "unsafe_reply_selectors" {
				if d.Outcome != "blocked_return_path" {
					t.Fatal(d)
				}
			} else if !strings.HasPrefix(d.Outcome, "blocked_") {
				t.Fatal("unexpected direct path", d)
			}
		})
	}
}
func TestConcurrencyAndRealLocalWatchdog(t *testing.T) {
	dir, p, at := fixture(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "one"
			if i == 1 {
				id = "two"
			}
			_, e := Apply(dir, p, id, at, Faults{})
			results <- e
		}(i)
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatal("concurrent writes were not serialized")
	}
	// Run an actual bounded local timer; the controller is never called again.
	dir, p, at = fixture(t)
	now := time.Now().UTC()
	s, _ := Status(dir)
	_ = mutateModel(dir, func(s *State) { s.LastClock = stamp(now); s.Environment.Lease.ExpiresAt = stamp(now.Add(time.Hour)) })
	s, _ = Status(dir)
	p.CreatedAt = stamp(now)
	p.ExpiresAt = stamp(now.Add(5 * time.Minute))
	p.EnvironmentDigest = hash(s.Environment)
	p.ExpectedStateDigest = s.baselineDigest()
	p.ConfirmationTimeoutSeconds = 1
	rehashPlan(p)
	if _, e := Apply(dir, p, "watch", now, Faults{}); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if e := Watch(ctx, dir, 20*time.Millisecond); e != nil {
		t.Fatal(e)
	}
	s, _ = Status(dir)
	if s.Transactions[0].Phase != "rolled_back_protected" {
		t.Fatal("local timer did not roll back")
	}
}
func TestUnsupportedInputsAndChecksums(t *testing.T) {
	dir, p, at := fixture(t)
	if _, e := LoadPlan("../../examples/lab.plan.json"); e == nil {
		t.Fatal("controller plan accepted as executable")
	}
	c, e := policy.Load("../../examples/dwsplit-lab.yaml")
	if e != nil {
		t.Fatal(e)
	}
	s, _ := Status(dir)
	source, _ := policy.InspectDWSplit("../policy/testdata/dwsplit-1.4.4")
	if _, e = Build(c, source, s, nil, at); e == nil {
		t.Fatal("dual-stack/dynamic rules silently accepted")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	b = []byte(strings.Replace(string(b), "synthetic-boot-01", "tampered-boot", 1))
	_ = os.WriteFile(filepath.Join(dir, "state.json"), b, 0600)
	if _, e = Status(dir); e == nil {
		t.Fatal("tampered state accepted")
	}
	_ = p
}

func TestRollbackUsesLastConfirmedSnapshot(t *testing.T) {
	dir, _, at := applyConfirmed(t)
	c, e := policy.Load("../../examples/executor.yaml")
	if e != nil {
		t.Fatal(e)
	}
	c.Metadata.Version = "next"
	source, _ := policy.InspectDWSplit("../policy/testdata/dwsplit-1.4.4")
	health, _ := policy.LoadHealth("../../examples/health.yaml", c)
	_ = mutateModel(dir, func(s *State) {
		for i := range s.Resources {
			if s.Resources[i].Owner == Owner && s.Resources[i].Rule != nil {
				s.Resources[i].Rule.Sources = []string{"192.0.2.10/32"}
			}
		}
	})
	s, _ := Status(dir)
	p, e := Build(c, source, s, health, at.Add(2*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Apply(dir, p, "next", at.Add(2*time.Second), Faults{FailAfterStage: "table"}); e == nil {
		t.Fatal("failure injection missing")
	}
	d := evaluate(t, dir, original())
	if d.Outcome != "forward" || d.Interface != "wg-demo-us1" {
		t.Fatal("rollback restored drift rather than confirmed snapshot", d)
	}
}
func TestHealthRecoveryDoesNotLeavePermanentBlockGuard(t *testing.T) {
	dir, _, at := fixture(t)
	c, _ := policy.Load("../../examples/executor.yaml")
	source, _ := policy.InspectDWSplit("../policy/testdata/dwsplit-1.4.4")
	s, _ := Status(dir)
	p, e := Build(c, source, s, nil, at)
	if e != nil {
		t.Fatal(e)
	}
	_, e = Apply(dir, p, "no-health", at, Faults{})
	if e != nil {
		t.Fatal(e)
	}
	_, e = Confirm(dir, "no-health", at.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if d := evaluate(t, dir, original()); d.Outcome != "blocked_policy" {
		t.Fatal(d)
	}
	health, _ := policy.LoadHealth("../../examples/health.yaml", c)
	s, _ = Status(dir)
	p, e = Build(c, source, s, health, at.Add(2*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Apply(dir, p, "healthy", at.Add(2*time.Second), Faults{}); e != nil {
		t.Fatal(e)
	}
	if _, e = Confirm(dir, "healthy", at.Add(3*time.Second)); e != nil {
		t.Fatal(e)
	}
	if d := evaluate(t, dir, original()); d.Outcome != "forward" {
		t.Fatal("instantaneous health incorrectly became permanent protection", d)
	}
}
