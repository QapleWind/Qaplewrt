//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/netnslab"
	"homelab-policy-controller/internal/policy"
)

type request struct {
	Action             string  `json:"action"`
	CurrentGeneration  bool    `json:"current_generation,omitempty"`
	ID                 string  `json:"id,omitempty"`
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}
type response struct {
	Schema               string              `json:"schema"`
	Mode                 string              `json:"mode"`
	CanApply             bool                `json:"can_apply"`
	Action               string              `json:"action"`
	Error                string              `json:"error,omitempty"`
	State                netnslab.Journal    `json:"state"`
	PlanDigest           string              `json:"compiled_plan_digest,omitempty"`
	ControllerPlanDigest string              `json:"controller_plan_digest,omitempty"`
	Blockers             []policy.Diagnostic `json:"controller_blockers,omitempty"`
	CleanedUp            bool                `json:"cleaned_up,omitempty"`
	Synthetic            bool                `json:"synthetic_fixture"`
}

func session(ctx context.Context, o options, in io.Reader, out io.Writer) error {
	if e := netnslab.CheckHost(); e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e, err := executor.LoadEnvironment(o.environment)
	if err != nil {
		return err
	}
	if o.synthetic {
		e.Lease.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	}
	leaseEnd, err := time.Parse(time.RFC3339Nano, e.Lease.ExpiresAt)
	if err != nil {
		return err
	}
	if !time.Now().Add(o.duration).Before(leaseEnd) {
		return fmt.Errorf("lease must cover entire bounded experiment")
	}
	src, err := policy.InspectDWSplit(o.source)
	if err != nil {
		return err
	}
	if !src.MatchesReviewedSource {
		return fmt.Errorf("unreviewed dwsplit source")
	}
	compile, cleanup, err := compiler(o, e, src)
	if err != nil {
		return err
	}
	defer cleanup()
	spec, plan, err := compile()
	if err != nil {
		return err
	}
	lab, err := netnslab.CreateUnified(ctx, o.dir, spec, o.source)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = lab.Close()
		}
	}()
	enc := json.NewEncoder(out)
	emit := func(action string, cause error, cleanup bool) error {
		r := response{Schema: "dwsplit.unified-session/v1alpha1", Mode: "isolated_kernel", Action: action, State: lab.Status(), PlanDigest: plan.Digest, ControllerPlanDigest: plan.ControllerPlanDigest, Blockers: plan.ControllerBlockers, CleanedUp: cleanup, Synthetic: o.synthetic}
		if cause != nil {
			r.Error = cause.Error()
		}
		return enc.Encode(r)
	}
	if err = emit("ready", nil, false); err != nil {
		return err
	}
	workerErrors := make(chan error, 1)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		lastMaintenance := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				_, err := lab.Tick(ctx)
				if err == nil && time.Since(lastMaintenance) >= time.Second {
					lastMaintenance = time.Now()
					state := lab.Status()
					if state.LegacyRunning && !strings.Contains(state.Phase, "recovery") {
						_, err = lab.Legacy(ctx, "watch-once", state.Generation)
					}
				}
				if err != nil && !errors.Is(err, netnslab.ErrCoordinatorBusy) && !strings.Contains(err.Error(), "stale coordinator generation") && ctx.Err() == nil {
					workerErrors <- err
					return
				}
			}
		}
	}()
	lines := make(chan []byte)
	readerErrors := make(chan error, 1)
	go func() {
		s := bufio.NewScanner(in)
		s.Buffer(make([]byte, 1024), 64<<10)
		for s.Scan() {
			b := append([]byte(nil), s.Bytes()...)
			select {
			case lines <- b:
			case <-ctx.Done():
				return
			}
		}
		readerErrors <- s.Err()
	}()
	finish := func(cause error) error {
		cancel()
		<-workerDone
		if lab.Status().Phase == "applied_pending_confirm" {
			recovery, stop := context.WithTimeout(context.Background(), 10*time.Second)
			_, re := lab.Rollback(recovery)
			stop()
			cause = errors.Join(cause, re)
		}
		closeErr := lab.Close()
		closed = closeErr == nil
		if e := emit("closed", errors.Join(cause, closeErr), closed); e != nil {
			return errors.Join(cause, closeErr, e)
		}
		return errors.Join(cause, closeErr)
	}
	for {
		select {
		case <-ctx.Done():
			return finish(nil)
		case err := <-workerErrors:
			return finish(err)
		case err := <-readerErrors:
			return finish(err)
		case line := <-lines:
			var req request
			d := json.NewDecoder(bytes.NewReader(line))
			d.DisallowUnknownFields()
			err := d.Decode(&req)
			if err == nil {
				var extra any
				if d.Decode(&extra) != io.EOF {
					err = fmt.Errorf("one JSON object per line required")
				}
			}
			if err == nil {
				switch req.Action {
				case "status":
				case "compile":
					nextSpec, nextPlan, compileErr := compile()
					err = compileErr
					if err == nil {
						spec, plan = nextSpec, nextPlan
					}
				case "publish":
					if req.ExpectedGeneration == nil {
						err = fmt.Errorf("expected_generation required")
					} else {
						_, err = lab.Publish(ctx, spec, *req.ExpectedGeneration, req.ID)
					}
				case "confirm", "rollback":
					if req.ID == "" || req.ID != lab.Status().RequestID {
						err = fmt.Errorf("transaction ID mismatch")
					} else if req.Action == "confirm" {
						_, err = lab.Confirm(ctx)
					} else {
						_, err = lab.Rollback(ctx)
					}
				case "start", "stop", "refresh", "ifup", "ifdown", "reloadsets", "proxy-on", "proxy-off", "emergency", "restore", "watch-once":
					if req.ExpectedGeneration == nil {
						err = fmt.Errorf("expected_generation required")
					} else {
						_, err = lab.Legacy(ctx, req.Action, *req.ExpectedGeneration)
					}
				default:
					err = fmt.Errorf("unsupported unified action")
				}
			}
			if err = emit(req.Action, err, false); err != nil {
				return finish(err)
			}
		}
	}
}
