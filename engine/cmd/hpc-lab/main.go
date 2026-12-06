package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func emit(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
func run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: hpc-lab {init|build|apply|status|confirm|rollback|tick|watch|evaluate|demo}; simulation only")
		return 2
	}
	cmd := args[0]
	if cmd != "init" && cmd != "build" && cmd != "apply" && cmd != "status" && cmd != "confirm" && cmd != "rollback" && cmd != "tick" && cmd != "watch" && cmd != "evaluate" && cmd != "demo" {
		fmt.Fprintln(errOut, "unknown laboratory command; no live backend exists")
		return 2
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	f.SetOutput(errOut)
	dir := f.String("state-dir", "", "explicit local laboratory state directory (required)")
	atText := f.String("at", "", "RFC3339 simulation time; default current UTC time")
	var environment, config, source, health, planFile, id, packetFile string
	var duration, poll time.Duration
	if cmd == "init" || cmd == "demo" {
		f.StringVar(&environment, "environment", "", "local simulated environment YAML")
	}
	if cmd == "build" || cmd == "demo" {
		f.StringVar(&config, "config", "", "local PolicyBundle YAML")
		f.StringVar(&source, "dwsplit-source", "", "reviewed local dwsplit directory")
		f.StringVar(&health, "health", "", "optional local health YAML")
	}
	if cmd == "apply" {
		f.StringVar(&planFile, "plan", "", "laboratory plan JSON (controller plans rejected)")
	}
	if cmd == "apply" || cmd == "confirm" || cmd == "rollback" {
		f.StringVar(&id, "id", "", "transaction idempotency key")
	}
	if cmd == "evaluate" {
		f.StringVar(&packetFile, "packet", "", "synthetic IPv4 packet YAML")
	}
	if cmd == "watch" {
		f.DurationVar(&poll, "poll", 250*time.Millisecond, "local watchdog poll interval")
		f.DurationVar(&duration, "duration", 30*time.Second, "bounded watchdog run duration")
	}
	if e := f.Parse(args[1:]); e != nil {
		if e == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 || *dir == "" {
		fmt.Fprintln(errOut, "--state-dir is required; no positional arguments allowed")
		return 2
	}
	fail := func(e error) int { fmt.Fprintln(errOut, e); return 1 }
	at := time.Now().UTC()
	var err error
	if *atText != "" {
		at, err = time.Parse(time.RFC3339Nano, *atText)
		if err != nil {
			return fail(err)
		}
	}
	if cmd == "init" {
		if environment == "" {
			fmt.Fprintln(errOut, "--environment is required")
			return 2
		}
		e, err := executor.LoadEnvironment(environment)
		if err != nil {
			return fail(err)
		}
		if err = executor.Init(*dir, e, at); err != nil {
			return fail(err)
		}
	}
	if cmd == "watch" {
		if *atText != "" || duration <= 0 || duration > time.Hour {
			fmt.Fprintln(errOut, "watch uses real UTC time and requires duration >0 and <=1h")
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, duration)
		defer cancel()
		if err = executor.Watch(ctx, *dir, poll); err != nil {
			return fail(err)
		}
	}
	if cmd == "demo" {
		if environment == "" || config == "" || source == "" {
			fmt.Fprintln(errOut, "demo requires --environment, --config and --dwsplit-source")
			return 2
		}
		r, e := executor.Demo(*dir, environment, config, source, health, at)
		if e != nil {
			return fail(e)
		}
		if e = emit(out, r); e != nil {
			return fail(e)
		}
		return 0
	}
	if cmd == "build" {
		if config == "" || source == "" {
			fmt.Fprintln(errOut, "build requires --config and --dwsplit-source")
			return 2
		}
		s, e := executor.Status(*dir)
		if e != nil {
			return fail(e)
		}
		c, e := policy.Load(config)
		if e != nil {
			return fail(e)
		}
		source, e := policy.InspectDWSplit(source)
		if e != nil {
			return fail(e)
		}
		var h *policy.HealthSnapshot
		if health != "" {
			h, e = policy.LoadHealth(health, c)
			if e != nil {
				return fail(e)
			}
		}
		p, e := executor.Build(c, source, s, h, at)
		if e != nil {
			return fail(e)
		}
		if e = emit(out, p); e != nil {
			return fail(e)
		}
		return 0
	}
	if cmd == "apply" || cmd == "confirm" || cmd == "rollback" {
		if id == "" {
			fmt.Fprintln(errOut, "--id is required")
			return 2
		}
		var tx *executor.Transaction
		if cmd == "apply" {
			if planFile == "" {
				fmt.Fprintln(errOut, "--plan is required")
				return 2
			}
			p, e := executor.LoadPlan(planFile)
			if e != nil {
				return fail(e)
			}
			tx, err = executor.Apply(*dir, p, id, at, executor.Faults{})
		} else if cmd == "confirm" {
			tx, err = executor.Confirm(*dir, id, at)
		} else {
			tx, err = executor.Rollback(*dir, id, at)
		}
		if tx != nil {
			if e := emit(out, struct {
				Mode        string                `json:"mode"`
				CanApply    bool                  `json:"can_apply"`
				Transaction *executor.Transaction `json:"transaction"`
			}{executor.Mode, false, tx}); e != nil {
				return fail(e)
			}
		}
		if err != nil {
			return fail(err)
		}
		return 0
	}
	if cmd == "tick" {
		if _, err = executor.Tick(*dir, at); err != nil {
			return fail(err)
		}
	}
	s, err := executor.Status(*dir)
	if err != nil {
		return fail(err)
	}
	if cmd == "evaluate" {
		if packetFile == "" {
			fmt.Fprintln(errOut, "--packet is required")
			return 2
		}
		b, e := policy.ReadLocal(packetFile)
		if e != nil {
			return fail(e)
		}
		var p executor.Packet
		if e = policy.DecodeStrict(b, &p); e != nil {
			return fail(e)
		}
		d, e := executor.Evaluate(s, p)
		if e != nil {
			return fail(e)
		}
		if e = emit(out, d); e != nil {
			return fail(e)
		}
		return 0
	}
	if err = emit(out, s); err != nil {
		return fail(err)
	}
	return 0
}
