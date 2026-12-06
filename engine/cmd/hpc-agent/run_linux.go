//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"homelab-policy-controller/internal/components"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/netnslab"
)

func platform(o options) error {
	if o.action == "runtime-dns" {
		if o.duration < time.Second || o.duration > 10*time.Minute {
			return fmt.Errorf("bounded private runtime duration required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), o.duration)
		defer cancel()
		return netnslab.ServeRuntimeDNS(ctx, o.dir)
	}
	if o.action == "probe" || o.action == "link-probe" || o.action == "dns-fetch" {
		if e := netnslab.CheckComponentProbe(o.role, o.intent); e != nil {
			return e
		}
		if o.action == "link-probe" {
			return components.ProbeLink()
		}
		if o.action == "dns-fetch" {
			raw, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
			if e != nil {
				return e
			}
			wire, e := components.FetchDNS(o.proxyProfile, raw)
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"wire": wire})
		}
		return components.Probe(o.role, o.intent)
	}
	if e := netnslab.CheckHost(); e != nil {
		return e
	}
	if o.dir == "" {
		return fmt.Errorf("explicit state-dir required")
	}
	if o.action == "runtime" {
		return serveRuntime(o)
	}
	if o.action == "watchdog" {
		if o.duration < time.Second || o.duration > 10*time.Minute {
			return fmt.Errorf("watchdog duration must be 1s..10m")
		}
		ctx, cancel := context.WithTimeout(context.Background(), o.duration)
		defer cancel()
		for {
			l, e := netnslab.OpenPersistent(ctx, o.dir)
			if errors.Is(e, netnslab.ErrCoordinatorBusy) {
				e = nil
			} else if e == nil {
				_, e = l.Tick(ctx)
				_ = l.Release()
			}
			if e != nil {
				return e
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var l *netnslab.Lab
	var e error
	if o.action == "init" {
		env, err := executor.LoadEnvironment(o.environment)
		if err != nil {
			return err
		}
		if o.synthetic {
			env.Lease.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		}
		b, err := compile(o, env)
		if err != nil {
			return err
		}
		spec, err := netnslab.Prepare(&b.Network, env)
		if err != nil {
			return err
		}
		l, e = netnslab.CreateUnified(ctx, o.dir, spec, o.source)
	} else {
		l, e = netnslab.OpenPersistent(ctx, o.dir)
	}
	if e != nil {
		return e
	}
	defer l.Release()
	switch o.action {
	case "init", "status":
	case "publish":
		if !o.explicitGeneration || o.id == "" {
			return fmt.Errorf("publish requires ID and explicit expected-generation")
		}
		b, err := compile(o, l.Environment())
		if err != nil {
			return err
		}
		spec, err := netnslab.Prepare(&b.Network, l.Environment())
		if err != nil {
			return err
		}
		_, e = l.PublishComponents(ctx, spec, b, o.generation, o.id)
	case "confirm", "rollback":
		if o.id == "" || o.id != l.Status().RequestID {
			return fmt.Errorf("transaction ID mismatch")
		}
		if o.action == "confirm" {
			_, e = l.Confirm(ctx)
		} else {
			_, e = l.Rollback(ctx)
		}
	case "runtime-lease":
		e = l.RotateRuntimeLease(ctx, o.clientSource, o.clientLease)
	case "verify":
		e = l.ComponentEvidence(ctx)
	case "cleanup":
		e = l.Close()
	default:
		e = fmt.Errorf("unsupported isolated action %s", strings.TrimSpace(o.action))
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": "hpc.agent-response/v1alpha1", "mode": "isolated_components", "can_apply": false, "action": o.action, "state": l.Status()})
}

func serveRuntime(o options) error {
	if o.duration < time.Second || o.duration > 10*time.Minute {
		return fmt.Errorf("runtime duration must be 1s..10m")
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.duration)
	defer cancel()
	leases, e := netnslab.LoadRuntimeLeases(o.clients)
	if e != nil {
		return e
	}
	l, e := netnslab.OpenPersistentWait(ctx, o.dir)
	if e != nil {
		return e
	}
	epoch, e := l.StartRuntime(ctx, leases)
	if e != nil {
		l.Release()
		return e
	}
	namespace, interval, e := l.RuntimeEndpoint()
	l.Release()
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", namespace, "/hpc-agent", "runtime-dns", "--state-dir", o.dir, "--duration", o.duration.String())
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		return e
	}
	stopped := make(chan error, 1)
	go func() { stopped <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill() }()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		e = netnslab.RunRuntimeProbe(ctx, o.dir, epoch)
		if e != nil && !errors.Is(e, netnslab.ErrCoordinatorBusy) && ctx.Err() == nil {
			return e
		}
		select {
		case <-ctx.Done():
			return nil
		case e := <-stopped:
			return fmt.Errorf("private DNS worker exited: %w", e)
		case <-ticker.C:
		}
	}
}
