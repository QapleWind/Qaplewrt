package executor

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

var ErrBusy = errors.New("laboratory coordinator busy")
var ErrSimulatedCrash = errors.New("simulated executor interruption")

type Faults struct {
	FailAfterStage  string
	CrashAfterStage string
}

func Status(dir string) (*State, error) {
	unlock, e := lock(dir)
	if e != nil {
		return nil, e
	}
	defer unlock()
	return loadState(dir)
}
func findResource(s *State, id string) (int, bool) {
	for i, r := range s.Resources {
		if r.ID == id {
			return i, true
		}
	}
	return -1, false
}
func upsert(s *State, r Resource) error {
	if i, ok := findResource(s, r.ID); ok {
		if s.Resources[i].Owner != Owner {
			return invalid("refuse to modify foreign resource %s", r.ID)
		}
		s.Resources[i] = clone(r)
	} else {
		s.Resources = append(s.Resources, clone(r))
	}
	sortResources(s.Resources)
	return nil
}
func owned(s *State) []Resource {
	out := []Resource{}
	for _, r := range s.Resources {
		if r.Owner == Owner {
			out = append(out, clone(r))
		}
	}
	return out
}
func foreignDigest(s *State) string {
	rs := []Resource{}
	for _, r := range s.Resources {
		if r.Owner != Owner {
			rs = append(rs, r)
		}
	}
	return hash(rs)
}
func clock(s *State, at time.Time) error {
	last, e := instant(s.LastClock)
	if e != nil || at.Before(last) {
		return invalid("laboratory clock cannot move backwards")
	}
	s.LastClock = stamp(at)
	return nil
}

func Apply(dir string, p *Plan, id string, at time.Time, f Faults) (*Transaction, error) {
	if !namePattern.MatchString(id) {
		return nil, invalid("invalid idempotency key")
	}
	unlock, err := lock(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	if err = clock(s, at); err != nil {
		return nil, err
	}
	for _, old := range s.Transactions {
		if old.ID == id {
			if old.PlanDigest != p.Digest {
				return nil, invalid("idempotency key reused with a different plan")
			}
			copy := clone(old)
			return &copy, nil
		}
	}
	if s.current() != nil {
		return nil, ErrBusy
	}
	if s.RecoveryRequired {
		return nil, invalid("manual recovery is required")
	}
	if len(s.Transactions) >= 20 {
		return nil, invalid("laboratory transaction history limit reached")
	}
	want := p.Digest
	copy := clone(*p)
	copy.Digest = ""
	if p.SchemaVersion != PlanSchema || p.Mode != Mode || p.CanApply || hash(copy) != want {
		return nil, invalid("not a valid simulation plan")
	}
	e := s.Environment
	if p.NodeID != e.NodeID || p.BootID != e.BootID || p.EnvironmentDigest != hash(e) || p.ExpectedGeneration != s.Generation || p.ExpectedStateDigest != s.baselineDigest() {
		return nil, invalid("node/boot/generation/baseline drift; rebuild the laboratory plan")
	}
	if p.LeaseID != e.Lease.ID || p.FencingToken != e.Lease.FencingToken {
		return nil, invalid("stale lease/fencing token")
	}
	created, ce := instant(p.CreatedAt)
	expires, ee := instant(p.ExpiresAt)
	leaseEnd, le := instant(e.Lease.ExpiresAt)
	deadline := at.Add(time.Duration(p.ConfirmationTimeoutSeconds) * time.Second)
	if ce != nil || ee != nil || le != nil || at.Before(created) || !at.Before(expires) || expires.After(leaseEnd) || p.ConfirmationTimeoutSeconds < 1 || p.ConfirmationTimeoutSeconds > 300 || !deadline.Before(expires) {
		return nil, invalid("plan/lease expired or insufficient confirmation window")
	}
	if err = validateOperations(p, e); err != nil {
		return nil, err
	}
	for _, op := range p.Operations {
		if i, ok := findResource(s, op.Resource.ID); ok && s.Resources[i].Owner != Owner {
			return nil, invalid("resource collision with %s", s.Resources[i].Owner)
		}
	}
	desired := []Resource{}
	for _, op := range p.Operations {
		desired = append(desired, clone(op.Resource))
	}
	t := Transaction{ID: id, PlanDigest: p.Digest, Phase: "preparing", Deadline: stamp(deadline), EnvironmentDigest: hash(e), ForeignDigest: foreignDigest(s), LeaseID: e.Lease.ID, FencingToken: e.Lease.FencingToken, BootID: e.BootID, PreviousOwned: clone(s.LastKnownGood), Desired: desired, Events: []Event{}}
	projection := clone(*s)
	projection.Transactions = append(projection.Transactions, clone(t))
	for _, op := range p.Operations {
		if err := upsert(&projection, op.Resource); err != nil {
			return nil, err
		}
		if op.Stage == "guard" {
			projection.Protections = append(projection.Protections, op.Resource)
		}
	}
	projection.LastKnownGood = owned(&projection)
	encoded, err := json.Marshal(projection)
	if err != nil {
		return nil, err
	}
	if len(encoded) > 24<<20 {
		return nil, invalid("laboratory state capacity would be exceeded; no changes applied")
	}
	event(&t, at, "preparing", "preflight passed; persist rollback snapshot before model mutation")
	s.Transactions = append(s.Transactions, t)
	if err = writeState(dir, s); err != nil {
		return nil, err
	}
	index := len(s.Transactions) - 1
	for _, op := range p.Operations {
		if op.Stage == "guard" {
			exists := slices.ContainsFunc(s.Protections, func(r Resource) bool { return r.ID == op.Resource.ID })
			if !exists {
				s.Protections = append(s.Protections, clone(op.Resource))
			}
		}
		if err = upsert(s, op.Resource); err != nil {
			return rollbackFailure(dir, s, index, at, err)
		}
		s.Transactions[index].Events = append(s.Transactions[index].Events, Event{stamp(at), "preparing", "installed simulated " + op.Stage + " " + op.Resource.ID})
		if err = writeState(dir, s); err != nil {
			return nil, err
		}
		if f.CrashAfterStage == op.Stage {
			return nil, ErrSimulatedCrash
		}
		if f.FailAfterStage == op.Stage {
			return rollbackFailure(dir, s, index, at, invalid("injected %s failure", op.Stage))
		}
	}
	s.Generation++
	s.Transactions[index].Generation = s.Generation
	event(&s.Transactions[index], at, "applied_pending_confirm", "model resources installed; controller confirmation required")
	if err = verify(s, &s.Transactions[index]); err != nil {
		return rollbackFailure(dir, s, index, at, err)
	}
	if err = writeState(dir, s); err != nil {
		return nil, err
	}
	result := clone(s.Transactions[index])
	return &result, nil
}
func rollbackFailure(dir string, s *State, index int, at time.Time, cause error) (*Transaction, error) {
	if err := rollbackState(s, index, at, "application failed: "+cause.Error()); err != nil {
		s.RecoveryRequired = true
	}
	if err := writeState(dir, s); err != nil {
		return nil, err
	}
	t := clone(s.Transactions[index])
	return &t, cause
}
func ensureProtections(s *State) error {
	for _, r := range s.Protections {
		if err := upsert(s, r); err != nil {
			return err
		}
	}
	return nil
}
func verify(s *State, t *Transaction) error {
	if hash(s.Environment) != t.EnvironmentDigest || foreignDigest(s) != t.ForeignDigest || s.Generation != t.Generation {
		return invalid("environment/foreign state/generation changed during confirmation")
	}
	for _, r := range t.Desired {
		i, ok := findResource(s, r.ID)
		if !ok || hash(s.Resources[i]) != hash(r) {
			return invalid("desired resource drift: %s", r.ID)
		}
	}
	for _, r := range s.Protections {
		i, ok := findResource(s, r.ID)
		if !ok || hash(s.Resources[i]) != hash(r) {
			return invalid("protective guard missing or changed")
		}
	}
	return nil
}
func rollbackState(s *State, index int, at time.Time, reason string) error {
	t := &s.Transactions[index]
	event(t, at, "rolling_back", reason)
	if t.LeaseID != s.Environment.Lease.ID || t.FencingToken != s.Environment.Lease.FencingToken || t.BootID != s.Environment.BootID {
		event(t, at, "needs_local_recovery", "lease/fencing/boot identity changed; refuse stale rollback writes")
		s.RecoveryRequired = true
		return invalid("stale rollback identity")
	}
	keep := []Resource{}
	for _, r := range s.Resources {
		if r.Owner != Owner || r.Kind == "guard" {
			keep = append(keep, r)
		}
	}
	s.Resources = keep
	for _, r := range t.PreviousOwned {
		if err := upsert(s, r); err != nil {
			event(t, at, "needs_local_recovery", err.Error())
			s.RecoveryRequired = true
			return err
		}
	}
	if err := ensureProtections(s); err != nil {
		event(t, at, "needs_local_recovery", err.Error())
		s.RecoveryRequired = true
		return err
	}
	s.Generation++
	t.Generation = s.Generation
	event(t, at, "rolled_back_protected", "previous HPC resources restored; all recorded guards retained; foreign resources untouched")
	return nil
}
func finish(dir, id string, at time.Time, confirm bool) (*Transaction, error) {
	unlock, err := lock(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	if err = clock(s, at); err != nil {
		return nil, err
	}
	index := -1
	for i := range s.Transactions {
		if s.Transactions[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return nil, invalid("unknown transaction")
	}
	t := &s.Transactions[index]
	if confirm && t.Phase == "confirmed" {
		result := clone(*t)
		return &result, nil
	}
	if !active(*t) {
		return nil, invalid("transaction is no longer pending")
	}
	deadline, _ := instant(t.Deadline)
	leaseEnd, _ := instant(s.Environment.Lease.ExpiresAt)
	if !confirm || !at.Before(deadline) || !at.Before(leaseEnd) {
		reason := "explicit rollback"
		if confirm {
			reason = "confirmation deadline/lease expired"
		}
		err = rollbackState(s, index, at, reason)
	} else if t.Phase != "applied_pending_confirm" {
		return nil, invalid("cannot confirm partially prepared resources")
	} else if err = verify(s, t); err != nil {
		cause := err
		_ = rollbackState(s, index, at, "verification failed: "+err.Error())
		if e := writeState(dir, s); e != nil {
			return nil, e
		}
		return nil, cause
	} else {
		event(t, at, "confirmed", "simulated readback verified; recorded as last confirmed plan")
		s.LastConfirmedDigest = t.PlanDigest
		s.LastKnownGood = owned(s)
	}
	if e := writeState(dir, s); e != nil {
		return nil, e
	}
	result := clone(s.Transactions[index])
	if confirm && result.Phase != "confirmed" && err == nil {
		err = invalid("confirmation expired; resources rolled back with guards retained")
	}
	return &result, err
}
func Confirm(dir, id string, at time.Time) (*Transaction, error)  { return finish(dir, id, at, true) }
func Rollback(dir, id string, at time.Time) (*Transaction, error) { return finish(dir, id, at, false) }

// Tick is the local watchdog step. It requires neither a controller nor a plan.
// A real device watchdog/backend is intentionally outside this laboratory.
func Tick(dir string, at time.Time) (*State, error) {
	unlock, err := lock(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	if err = clock(s, at); err != nil {
		return nil, err
	}
	if t := s.current(); t != nil && (t.LeaseID != s.Environment.Lease.ID || t.FencingToken != s.Environment.Lease.FencingToken || t.BootID != s.Environment.BootID) {
		s.RecoveryRequired = true
		event(t, at, "needs_local_recovery", "lease/fencing/boot changed; explicit recovery required")
		if e := writeState(dir, s); e != nil {
			return nil, e
		}
		return s, invalid("stale recovery identity")
	}
	if err = ensureProtections(s); err != nil {
		s.RecoveryRequired = true
		if t := s.current(); t != nil {
			event(t, at, "needs_local_recovery", err.Error())
		}
	}
	if t := s.current(); t != nil {
		deadline, _ := instant(t.Deadline)
		leaseEnd, _ := instant(s.Environment.Lease.ExpiresAt)
		if t.Phase == "preparing" || !at.Before(deadline) || !at.Before(leaseEnd) || hash(s.Environment) != t.EnvironmentDigest {
			index := len(s.Transactions) - 1
			err = rollbackState(s, index, at, "local watchdog recovered interrupted/expired/unconfirmed transaction")
		}
	}
	if e := writeState(dir, s); e != nil {
		return nil, e
	}
	return s, err
}
func Watch(ctx context.Context, dir string, poll time.Duration) error {
	if poll < 10*time.Millisecond || poll > time.Minute {
		return invalid("watch poll interval must be 10ms..1m")
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		if _, err := Tick(dir, time.Now().UTC()); err != nil && !errors.Is(err, ErrBusy) {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
