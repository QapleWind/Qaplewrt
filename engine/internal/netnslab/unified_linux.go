//go:build linux

package netnslab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"homelab-policy-controller/internal/executor"
)

var requestName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,63}$`)
var ErrCoordinatorBusy = errors.New("unified coordinator busy")

func (l *Lab) coordinate() (func(), error) {
	if l.closed {
		return nil, fmt.Errorf("experiment closed")
	}
	if l.lockHeld {
		return func() {}, nil
	}
	if e := syscall.Flock(int(l.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, fmt.Errorf("%w: %v", ErrCoordinatorBusy, e)
	}
	return func() { _ = syscall.Flock(int(l.lock.Fd()), syscall.LOCK_UN) }, nil
}

func (l *Lab) stageLegacy(ctx context.Context) error {
	for path, b := range l.legacy.files {
		dst := filepath.Join(l.dir, "legacy-source", filepath.FromSlash(path))
		if e := os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
			return e
		}
		if e := os.WriteFile(dst, b, 0600); e != nil {
			return e
		}
	}
	if e := os.WriteFile(filepath.Join(l.dir, "legacy-entry.sh"), legacyBridge, 0600); e != nil {
		return e
	}
	data := filepath.Join(l.dir, "legacy/data")
	if e := os.MkdirAll(data, 0700); e != nil {
		return e
	}
	files := map[uint32]string{101: "chinanet.list", 102: "unicom.list", 103: "cmcc.list", 104: "china.list"}
	for _, name := range files {
		if e := os.WriteFile(filepath.Join(data, name), nil, 0600); e != nil {
			return e
		}
	}
	for _, set := range l.spec.env.DWSplitSets {
		if e := os.WriteFile(filepath.Join(data, files[set.Mark]), []byte(strings.Join(set.CIDRs, "\n")+"\n"), 0600); e != nil {
			return e
		}
	}
	if _, e := l.nftIn(ctx, "table inet foreign_marker {\n chain keep { }\n}\n", "-f", "-"); e != nil {
		return e
	}
	if e := l.legacyCommand(ctx, "start"); e != nil {
		return e
	}
	l.journal.LegacyRunning = true
	return l.captureLegacy(ctx)
}

func (l *Lab) legacyCommand(ctx context.Context, action string) error {
	if e := l.identity("r"); e != nil {
		return e
	}
	args := []string{"netns", "exec", l.names["r"], "/bin/sh", filepath.Join(l.dir, "legacy-entry.sh"), filepath.Join(l.dir, "legacy-source"), l.dir, action}
	if e := l.record(append([]string{l.ip}, args...)); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, l.ip, args...)
	c.ExtraFiles = []*os.File{l.lock}
	b, e := c.CombinedOutput()
	if e != nil {
		return fmt.Errorf("dwsplit entry %s: %w: %s", action, e, b)
	}
	return nil
}

func (l *Lab) removeRules(ctx context.Context, rs []executor.Resource) error {
	for _, r := range rs {
		if r.Rule != nil {
			for _, in := range r.Rule.Ingresses {
				for _, src := range r.Rule.Sources {
					if _, e := l.ipIn(ctx, "r", ruleArgs(*r.Rule, in, src, "del")...); e != nil && !strings.Contains(e.Error(), "No such file") {
						return e
					}
				}
			}
		}
	}
	return nil
}

func legacyRow(kind string, row map[string]any) bool {
	if kind == "rule" {
		n, ok := row["priority"].(float64)
		return ok && n >= 99 && n <= 105
	}
	for _, id := range []string{"100", "101", "102", "103", "104", "105"} {
		if fmt.Sprint(row["table"]) == id {
			return true
		}
	}
	return false
}

// The legacy allowlist is an exact previous kernel footprint. Deletions may be
// repaired by the original watcher; an extra/modified entry is never flushed.
func (l *Lab) legacyFootprint(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	b, e := l.nftIn(ctx, "", "-j", "list", "table", "inet", "dwsplit")
	if e == nil {
		out["nft:"+digest(json.RawMessage(b))]++
	} else if !strings.Contains(e.Error(), "No such file") {
		return nil, e
	}
	for _, kind := range []string{"rule", "route"} {
		a := []string{"-j", "-4", kind, "show"}
		if kind == "route" {
			a = append(a, "table", "all")
		}
		b, e := l.ipIn(ctx, "r", a...)
		if e != nil {
			return nil, e
		}
		var rows []map[string]any
		if e = json.Unmarshal(b, &rows); e != nil {
			return nil, e
		}
		for _, row := range rows {
			if legacyRow(kind, row) {
				out[kind+":"+digest(row)]++
			}
		}
	}
	return out, nil
}
func (l *Lab) externalDigest(ctx context.Context) (string, error) {
	b, e := l.nftIn(ctx, "", "-j", "list", "ruleset")
	if e != nil {
		return "", e
	}
	var all struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if e = json.Unmarshal(b, &all); e != nil {
		return "", e
	}
	var objects []json.RawMessage
	for _, wrapper := range all.NFTables {
		for kind, raw := range wrapper {
			var obj map[string]any
			if e = json.Unmarshal(raw, &obj); e != nil {
				return "", e
			}
			table := fmt.Sprint(obj["table"])
			if kind == "table" {
				table = fmt.Sprint(obj["name"])
			}
			if table == "dwsplit" || table == "hpc_class" || table == "hpc_guard" || (table == "hpc_runtime" && l.runtime != nil && l.runtime.Structure != "") {
				continue
			}
			objects = append(objects, raw)
		}
	}
	for _, kind := range []string{"rule", "route"} {
		a := []string{"-j", "-4", kind, "show"}
		if kind == "route" {
			a = append(a, "table", "all")
		}
		b, e := l.ipIn(ctx, "r", a...)
		if e != nil {
			return "", e
		}
		var rows []map[string]any
		if e = json.Unmarshal(b, &rows); e != nil {
			return "", e
		}
		for _, row := range rows {
			if kind == "route" && l.runtime != nil && l.runtime.Connected[runtimeRowKey(row)] {
				continue
			}
			if legacyRow(kind, row) {
				continue
			}
			if kind == "rule" && (row["priority"] == float64(10000) || row["priority"] == float64(10001)) {
				continue
			}
			if kind == "route" && (fmt.Sprint(row["table"]) == "200" || fmt.Sprint(row["table"]) == "201") {
				continue
			}
			x, _ := json.Marshal(row)
			objects = append(objects, x)
		}
	}
	return digest(objects), nil
}

func (l *Lab) captureLegacy(ctx context.Context) error {
	scope, e := l.legacyFootprint(ctx)
	if e != nil {
		return e
	}
	l.legacyExpected = scope
	d, e := l.externalDigest(ctx)
	if e != nil {
		return e
	}
	l.externalExpected = d
	return nil
}

func (l *Lab) Legacy(ctx context.Context, action string, expected uint64) (Journal, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return deep(l.journal), e
	}
	defer unlock()
	if l.components != nil && action != "watch-once" {
		return deep(l.journal), fmt.Errorf("component-managed lifecycle requires combined coordination")
	}
	if l.legacy == nil {
		return deep(l.journal), fmt.Errorf("not a unified execution session")
	}
	switch action {
	case "start", "stop", "refresh", "ifup", "ifdown", "reloadsets", "proxy-on", "proxy-off", "emergency", "restore", "watch-once":
	default:
		return deep(l.journal), fmt.Errorf("unsupported legacy action")
	}
	if expected != l.journal.Generation {
		return deep(l.journal), fmt.Errorf("stale coordinator generation")
	}
	if strings.Contains(l.journal.Phase, "recovery") || l.journal.Phase == "preparing" {
		return deep(l.journal), fmt.Errorf("recovery required before maintenance")
	}
	if action == "start" && l.journal.LegacyRunning {
		return deep(l.journal), nil
	}
	if action != "start" && action != "stop" && !l.journal.LegacyRunning {
		return deep(l.journal), fmt.Errorf("legacy component stopped")
	}
	external, e := l.externalDigest(ctx)
	if e != nil {
		return deep(l.journal), e
	}
	if external != l.externalExpected {
		return deep(l.journal), fmt.Errorf("external resources changed before maintenance")
	}
	scope, e := l.legacyFootprint(ctx)
	if e != nil {
		return deep(l.journal), e
	}
	for item, count := range scope {
		if count > l.legacyExpected[item] {
			return deep(l.journal), fmt.Errorf("foreign collision in legacy allocation")
		}
	}
	if action == "watch-once" && digest(scope) == digest(l.legacyExpected) {
		return deep(l.journal), nil
	}
	before, e := l.readOwned(ctx)
	if e != nil {
		return deep(l.journal), e
	}
	l.journal.MaintenanceAction = action
	if e = l.persist(); e != nil {
		return deep(l.journal), e
	}
	if action == "stop" {
		// Strict intent survives stop. Stop disables selection and never deletes
		// guards; restart alone cannot silently re-enable an expired plan.
		if e = l.checkAllocations(ctx, false); e != nil {
			return deep(l.journal), e
		}
		l.journal.Phase = "stopping_protected"
		if e = l.persist(); e != nil {
			return deep(l.journal), e
		}
		if e = l.removeResources(ctx, l.journal.Resources); e != nil {
			return deep(l.journal), e
		}
		l.journal.Resources = nil
		l.journal.LastKnownGood = nil
	}
	if e = l.legacyCommand(ctx, action); e != nil {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return deep(l.journal), e
	}
	external, e = l.externalDigest(ctx)
	if e != nil {
		return deep(l.journal), e
	}
	if external != l.externalExpected {
		l.journal.Phase = "needs_local_recovery"
		_ = l.persist()
		return deep(l.journal), fmt.Errorf("legacy action changed external resources")
	}
	if action != "stop" {
		after, e := l.readOwned(ctx)
		if e != nil {
			return deep(l.journal), e
		}
		if digest(before) != digest(after) {
			return deep(l.journal), fmt.Errorf("legacy action changed strict resources")
		}
	}
	if action == "stop" {
		l.journal.LegacyRunning = false
		l.journal.Phase = "stopped_protected"
	}
	if action == "start" {
		l.journal.LegacyRunning = true
		if l.journal.Phase == "stopped_protected" {
			l.journal.Phase = "ready_protected"
		}
	}
	afterScope, e := l.legacyFootprint(ctx)
	if e != nil {
		return deep(l.journal), e
	}
	if action == "watch-once" && digest(scope) == digest(afterScope) {
		l.journal.MaintenanceAction = ""
		return deep(l.journal), l.persist()
	}
	if e = l.captureLegacy(ctx); e != nil {
		return deep(l.journal), e
	}
	l.journal.ForeignDigest, e = l.foreignDigest(ctx)
	if e != nil {
		return deep(l.journal), e
	}
	l.journal.Generation++
	l.journal.Events = append(l.journal.Events, "unified dwsplit lifecycle: "+action)
	l.journal.MaintenanceAction = ""
	e = l.persist()
	return deep(l.journal), e
}
