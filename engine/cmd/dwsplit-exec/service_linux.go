//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/netnslab"
	"homelab-policy-controller/internal/policy"
)

func serviceRun(args []string, out, errOut io.Writer) int {
	switch args[0] {
	case "daemon", "watchdog", "ctl", "cleanup", "maintain":
	default:
		fmt.Fprintln(errOut, "expected session, daemon, watchdog, ctl or cleanup")
		return 2
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(errOut)
	var o options
	f.StringVar(&o.dir, "state-dir", "", "private persistent experiment directory")
	f.StringVar(&o.config, "config", "", "offline PolicyBundle YAML")
	f.StringVar(&o.environment, "environment", "", "synthetic environment YAML")
	f.StringVar(&o.source, "dwsplit-source", "", "reviewed local source")
	f.StringVar(&o.health, "health", "", "local health snapshot")
	f.StringVar(&o.action, "action", "status", "finite local action")
	f.StringVar(&o.id, "id", "", "publication ID")
	f.Uint64Var(&o.expected, "expected-generation", 0, "optimistic coordinator generation")
	f.BoolVar(&o.current, "current-generation", false, "use current generation for finite service maintenance only")
	f.BoolVar(&o.bootstrap, "bootstrap", false, "explicitly create a fresh isolated topology only when no state exists")
	f.BoolVar(&o.synthetic, "synthetic-fixture", false, "refresh illustrative fixture timestamps only")
	if e := f.Parse(args[1:]); e != nil {
		if e == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if o.dir == "" || f.NArg() != 0 {
		fmt.Fprintln(errOut, "explicit state-dir required")
		return 2
	}
	if args[0] == "daemon" && (o.config == "" || o.source == "" || o.environment == "") {
		fmt.Fprintln(errOut, "daemon requires config, environment and source")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var e error
	switch args[0] {
	case "daemon":
		e = daemon(ctx, o, out)
	case "watchdog":
		e = watchdog(ctx, o, out)
	case "ctl":
		e = control(ctx, o, out)
	case "maintain":
		e = maintenance(ctx, o, out)
	case "cleanup":
		var l *netnslab.Lab
		l, e = netnslab.OpenPersistent(ctx, o.dir)
		if e == nil {
			e = l.Close()
		}
	}
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	return 0
}

func daemon(ctx context.Context, o options, out io.Writer) error {
	if e := netnslab.CheckHost(); e != nil {
		return e
	}
	var env executor.Environment
	l, e := netnslab.OpenPersistent(ctx, o.dir)
	if e == nil {
		env = l.Environment()
		e = l.Release()
		if e != nil {
			return e
		}
	} else {
		if !o.bootstrap || !os.IsNotExist(e) {
			return e
		}
		env, e = executor.LoadEnvironment(o.environment)
		if e != nil {
			return e
		}
		if o.synthetic {
			env.Lease.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		}
	}
	src, e := policy.InspectDWSplit(o.source)
	if e != nil {
		return e
	}
	if !src.MatchesReviewedSource {
		return fmt.Errorf("unreviewed source")
	}
	compile, cleanup, e := compiler(o, env, src)
	if e != nil {
		return e
	}
	defer cleanup()
	spec, plan, e := compile()
	if e != nil {
		return e
	}
	if _, e = os.Stat(filepath.Join(o.dir, "checkpoint.json")); os.IsNotExist(e) {
		if !o.bootstrap {
			return e
		}
		l, e = netnslab.CreateUnified(ctx, o.dir, spec, o.source)
		if e != nil {
			return e
		}
		if e = l.Release(); e != nil {
			return e
		}
	}
	// A separate daemon-lifetime lock prevents replacing a live Unix listener.
	singleton, e := os.OpenFile(filepath.Join(o.dir, "daemon.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer singleton.Close()
	if e = syscall.Flock(int(singleton.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return fmt.Errorf("daemon already running")
	}
	socket := filepath.Join(o.dir, "control.sock")
	if st, e := os.Lstat(socket); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("control path is not a socket")
		}
		if e = os.Remove(socket); e != nil {
			return e
		}
	}
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if e != nil {
		return e
	}
	defer listener.Close()
	if e = os.Chmod(socket, 0600); e != nil {
		return e
	}
	go func() { <-ctx.Done(); listener.Close() }()
	enc := json.NewEncoder(out)
	_ = enc.Encode(map[string]any{"event": "daemon_ready", "mode": "isolated_kernel", "can_apply": false})
	for {
		c, e := listener.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		c.SetDeadline(time.Now().Add(20 * time.Second))
		// SO_PEERCRED plus a mode-0600 socket: no remote listener or user-supplied target.
		raw, _ := c.SyscallConn()
		var cred *syscall.Ucred
		var ce error
		if raw == nil {
			c.Close()
			continue
		}
		raw.Control(func(fd uintptr) { cred, ce = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
		if ce != nil || cred == nil || cred.Uid != 0 {
			c.Close()
			continue
		}
		var req request
		d := json.NewDecoder(io.LimitReader(c, 64<<10))
		d.DisallowUnknownFields()
		e = d.Decode(&req)
		reply := response{Schema: "dwsplit.unified-service/v1alpha1", Mode: "isolated_kernel", Action: req.Action, Synthetic: o.synthetic}
		opctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		var h *netnslab.Lab
		if e == nil {
			h, e = netnslab.OpenPersistent(opctx, o.dir)
		}
		if e == nil {
			switch req.Action {
			case "status":
			case "compile":
				var ns *netnslab.Spec
				var np *executor.Plan
				ns, np, e = compile()
				if e == nil {
					spec, plan = ns, np
				}
			case "publish":
				if req.ExpectedGeneration == nil {
					e = fmt.Errorf("expected_generation required")
				} else {
					_, e = h.Publish(opctx, spec, *req.ExpectedGeneration, req.ID)
				}
			case "confirm", "rollback":
				if req.ID == "" || req.ID != h.Status().RequestID {
					e = fmt.Errorf("transaction ID mismatch")
				} else if req.Action == "confirm" {
					_, e = h.Confirm(opctx)
				} else {
					_, e = h.Rollback(opctx)
				}
			case "start", "stop", "refresh", "ifup", "ifdown", "reloadsets", "proxy-on", "proxy-off", "emergency", "restore", "watch-once":
				if req.CurrentGeneration {
					g := h.Status().Generation
					req.ExpectedGeneration = &g
				}
				if req.ExpectedGeneration == nil {
					e = fmt.Errorf("expected_generation required")
				} else {
					_, e = h.Legacy(opctx, req.Action, *req.ExpectedGeneration)
				}
			default:
				e = fmt.Errorf("unsupported unified action")
			}
			reply.State = h.Status()
			e = errors.Join(e, h.Release())
		}
		cancel()
		reply.PlanDigest = plan.Digest
		reply.ControllerPlanDigest = plan.ControllerPlanDigest
		reply.Blockers = plan.ControllerBlockers
		if e != nil {
			reply.Error = e.Error()
		}
		_ = json.NewEncoder(c).Encode(reply)
		c.Close()
	}
}

// This process never calls the core daemon. It owns no cached state between
// iterations and remains useful while the daemon is stopped or respawning.
func watchdog(ctx context.Context, o options, out io.Writer) error {
	if e := netnslab.CheckHost(); e != nil {
		return e
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	lastMessage := ""
	for {
		opctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		l, e := netnslab.OpenPersistent(opctx, o.dir)
		if e == nil {
			e = l.Protect(opctx)
			if e == nil {
				_, e = l.Recover(opctx)
			}
			if e == nil {
				_, e = l.Tick(opctx)
			}
			j := l.Status()
			if e == nil && j.LegacyRunning && !strings.Contains(j.Phase, "recovery") && j.Phase != "stopping_protected" {
				_, e = l.Legacy(opctx, "watch-once", j.Generation)
			}
			e = errors.Join(e, l.Release())
		}
		cancel()
		msg := "healthy"
		if e != nil {
			msg = e.Error()
		}
		if msg != lastMessage && !errors.Is(e, netnslab.ErrCoordinatorBusy) && !os.IsNotExist(e) {
			_ = json.NewEncoder(out).Encode(map[string]any{"event": "watchdog", "status": msg, "mode": "isolated_kernel", "can_apply": false})
			lastMessage = msg
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
func control(ctx context.Context, o options, out io.Writer) error {
	if e := netnslab.CheckHost(); e != nil {
		return e
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	c, e := d.DialContext(ctx, "unix", filepath.Join(o.dir, "control.sock"))
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	req := request{Action: o.action, ID: o.id, ExpectedGeneration: &o.expected, CurrentGeneration: o.current}
	if e = json.NewEncoder(c).Encode(req); e != nil {
		return e
	}
	s := bufio.NewScanner(c)
	s.Buffer(make([]byte, 4096), 2<<20)
	if !s.Scan() {
		return fmt.Errorf("no service response: %v", s.Err())
	}
	var reply response
	if e = json.Unmarshal(s.Bytes(), &reply); e != nil {
		return e
	}
	if _, e = fmt.Fprintln(out, string(s.Bytes())); e != nil {
		return e
	}
	if reply.Error != "" {
		return fmt.Errorf("%s", reply.Error)
	}
	return nil
}

func maintenance(ctx context.Context, o options, out io.Writer) error {
	switch o.action {
	case "start", "stop", "refresh", "ifup", "ifdown", "reloadsets", "proxy-on", "proxy-off", "emergency", "restore", "watch-once":
	default:
		return fmt.Errorf("unsupported service maintenance action")
	}
	end := time.Now().Add(5 * time.Second)
	for {
		l, e := netnslab.OpenPersistent(ctx, o.dir)
		if errors.Is(e, netnslab.ErrCoordinatorBusy) && time.Now().Before(end) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(25 * time.Millisecond):
				continue
			}
		}
		if e != nil {
			return e
		}
		gen := o.expected
		if o.current {
			gen = l.Status().Generation
		}
		j, e := l.Legacy(ctx, o.action, gen)
		e = errors.Join(e, l.Release())
		_ = json.NewEncoder(out).Encode(j)
		return e
	}
}
