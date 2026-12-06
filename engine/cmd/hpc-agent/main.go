package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"homelab-policy-controller/internal/appliance"
	"homelab-policy-controller/internal/components"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

type options struct {
	clients, clientSource, clientLease                                 string
	proxyProfile, pveLab                                               bool
	action, dir, config, environment, health, source, id, role, intent string
	deployment                                                         string
	synthetic                                                          bool
	generation                                                         uint64
	explicitGeneration                                                 bool
	duration                                                           time.Duration
}

func main() {
	if e := run(os.Args[1:]); e != nil {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"mode": "isolated_components", "can_apply": false, "error": e.Error()})
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("action required: compile/init/publish/confirm/rollback/status/verify/watchdog/cleanup")
	}
	o := options{action: args[0]}
	f := flag.NewFlagSet("hpc-agent", flag.ContinueOnError)
	f.StringVar(&o.deployment, "deployment", "", "explicit isolated Docker/device deployment configuration")
	f.BoolVar(&o.pveLab, "pve-lab", false, "use the isolated PVE lab publisher")
	f.StringVar(&o.dir, "state-dir", "", "NEW private isolated state directory")
	f.StringVar(&o.clients, "clients", "examples/runtime-clients.yaml", "explicit isolated client leases")
	f.StringVar(&o.clientSource, "client-source", "", "explicit registered client IP for lease rotation")
	f.StringVar(&o.clientLease, "client-lease", "", "new client lease identity")
	f.BoolVar(&o.proxyProfile, "proxy-profile", false, "internal AGH source profile")
	f.StringVar(&o.config, "config", "examples/components.yaml", "illustrative PolicyBundle")
	f.StringVar(&o.environment, "environment", "examples/executor-environment.yaml", "explicit synthetic environment")
	f.StringVar(&o.health, "health", "", "caller supplied synthetic health")
	f.StringVar(&o.source, "dwsplit-source", "internal/policy/testdata/dwsplit-1.4.4", "reviewed local source")
	f.StringVar(&o.id, "id", "", "transaction ID")
	f.Uint64Var(&o.generation, "expected-generation", 0, "explicit optimistic generation")
	f.BoolVar(&o.synthetic, "synthetic-fixture", false, "refresh illustrative fixture clocks only")
	f.DurationVar(&o.duration, "duration", time.Minute, "bounded watchdog duration")
	f.StringVar(&o.role, "role", "", "internal namespace probe role")
	f.StringVar(&o.intent, "dns-intent", "", "internal private DNS intent")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	f.Visit(func(v *flag.Flag) {
		if v.Name == "expected-generation" {
			o.explicitGeneration = true
		}
	})
	if o.deployment != "" {
		if o.action != "serve" {
			return fmt.Errorf("deployment supports serve")
		}
		c, err := appliance.Load(o.deployment)
		if err != nil {
			return err
		}
		if c.Role == "controller" {
			return appliance.RunController(c)
		}
		return appliance.RunDevice(c)
	}
	if o.pveLab {
		return publishPVELab(o)
	}
	if o.action == "compile" {
		e, err := executor.LoadEnvironment(o.environment)
		if err != nil {
			return err
		}
		if o.synthetic {
			e.Lease.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		}
		b, err := compile(o, e)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(b)
	}
	return platform(o)
}
func compile(o options, e executor.Environment) (*components.Bundle, error) {
	c, err := policy.Load(o.config)
	if err != nil {
		return nil, err
	}
	if o.synthetic && (!c.Metadata.IllustrativeOnly || c.Metadata.Lifecycle != "lab") {
		return nil, fmt.Errorf("synthetic clock requires illustrative lab configuration")
	}
	var h *policy.HealthSnapshot
	if o.health != "" {
		h, err = policy.LoadHealth(o.health, c)
		if err != nil {
			return nil, err
		}
	}
	at := time.Now().UTC()
	if o.synthetic && h != nil {
		h.EvaluatedAt = at.Format(time.RFC3339Nano)
		for i := range h.Members {
			h.Members[i].ObservedAt = h.EvaluatedAt
		}
	}
	source, err := policy.InspectDWSplit(o.source)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "hpc-component-compile-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	stateDir := filepath.Join(dir, "model")
	if err = executor.Init(stateDir, e, at); err != nil {
		return nil, err
	}
	state, err := executor.Status(stateDir)
	if err != nil {
		return nil, err
	}
	plan, err := executor.BuildComponents(c, source, state, h, at)
	if err != nil {
		return nil, err
	}
	return components.Compile(c, plan, e, source)
}
