package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"homelab-policy-controller/internal/policy"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func emit(out io.Writer, v any) error {
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
func run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: hpc {validate|compile|compat|explain|diff|schema|version} [flags]")
		return 2
	}
	command := args[0]
	if command == "schema" {
		if len(args) != 1 {
			fmt.Fprintln(errOut, "schema accepts no arguments")
			return 2
		}
		if err := emit(out, policy.Schema()); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		return 0
	}
	if command == "version" {
		if len(args) != 1 {
			fmt.Fprintln(errOut, "version accepts no arguments")
			return 2
		}
		fmt.Fprintln(out, "hpc 0.1.0-offline")
		return 0
	}
	if command != "validate" && command != "compile" && command != "compat" && command != "explain" && command != "diff" {
		fmt.Fprintln(errOut, "unknown command:", command, "(no deploy/apply commands exist)")
		return 2
	}
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(errOut)
	var config, source, destination, domain, family, health, from, to string
	var dwsplitSource string
	var requireReady bool
	if command != "diff" {
		f.StringVar(&config, "config", "", "local PolicyBundle YAML path (required)")
	}
	if command == "compile" {
		f.BoolVar(&requireReady, "require-ready", false, "exit 1 when publication blockers exist; still emits offline plan")
	}
	if command == "compile" || command == "compat" {
		f.StringVar(&dwsplitSource, "dwsplit-source", "", "local dwsplit repository or package root; reads fingerprints without executing scripts")
	}
	if command == "explain" {
		f.StringVar(&source, "source", "", "source IP (required)")
		f.StringVar(&destination, "destination", "", "destination IP")
		f.StringVar(&domain, "domain", "", "caller-supplied domain; no DNS lookup")
		f.StringVar(&family, "family", "", "ipv4 or ipv6 (otherwise inferred)")
		f.StringVar(&health, "health", "", "local health snapshot YAML (optional; absent means unknown)")
	}
	if command == "diff" {
		f.StringVar(&from, "from", "", "old local plan JSON (required)")
		f.StringVar(&to, "to", "", "new local plan JSON (required)")
	}
	if err := f.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 {
		fmt.Fprintln(errOut, "unexpected positional arguments")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(errOut, err); return 1 }
	if command == "diff" {
		if from == "" || to == "" {
			fmt.Fprintln(errOut, "--from and --to are required")
			return 2
		}
		a, err := policy.LoadPlan(from)
		if err != nil {
			return fail(err)
		}
		b, err := policy.LoadPlan(to)
		if err != nil {
			return fail(err)
		}
		if err = emit(out, policy.Diff(a, b)); err != nil {
			return fail(err)
		}
		return 0
	}
	if config == "" {
		fmt.Fprintln(errOut, "--config is required")
		return 2
	}
	c, err := policy.Load(config)
	if err != nil {
		return fail(err)
	}
	if command == "compat" && dwsplitSource == "" {
		fmt.Fprintln(errOut, "--dwsplit-source is required")
		return 2
	}
	var inspection *policy.DWSplitSource
	if dwsplitSource != "" {
		inspection, err = policy.InspectDWSplit(dwsplitSource)
		if err != nil {
			return fail(err)
		}
	}
	if command == "compat" {
		r := policy.CheckDWSplit(c, inspection)
		if err = emit(out, r); err != nil {
			return fail(err)
		}
		if r.Status != "conditional" {
			return 1
		}
		return 0
	}
	r := policy.Validate(c)
	if command == "validate" {
		if err = emit(out, r); err != nil {
			return fail(err)
		}
		if !r.Valid {
			return 1
		}
		return 0
	}
	if !r.Valid {
		_ = emit(errOut, r)
		return 1
	}
	if command == "compile" {
		var p *policy.Plan
		var report policy.Report
		if inspection == nil {
			p, report = policy.Compile(c)
		} else {
			p, report = policy.CompileWithDWSplit(c, inspection)
		}
		if p == nil {
			_ = emit(errOut, report)
			return 1
		}
		if err = emit(out, p); err != nil {
			return fail(err)
		}
		if requireReady && len(p.Blockers) > 0 {
			return 1
		}
		return 0
	}
	var s *policy.HealthSnapshot
	if health != "" {
		s, err = policy.LoadHealth(health, c)
		if err != nil {
			return fail(err)
		}
	}
	d, err := policy.Explain(c, policy.Query{SourceIP: source, DestinationIP: destination, Domain: domain, AddressFamily: family}, s)
	if err != nil {
		return fail(err)
	}
	if err = emit(out, d); err != nil {
		return fail(err)
	}
	return 0
}
