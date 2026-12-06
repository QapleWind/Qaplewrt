//go:build linux

package netnslab

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

func runtimeRowKey(row map[string]any) string {
	c := deep(row)
	if flags, ok := c["flags"].([]any); ok {
		transient := true
		for _, flag := range flags {
			if flag != "linkdown" {
				transient = false
			}
		}
		if transient {
			delete(c, "flags")
		}
	}
	return digest(c)
}
func jsonRows(raw []byte) ([]map[string]any, error) {
	var rows []map[string]any
	e := json.Unmarshal(raw, &rows)
	return rows, e
}
func (l *Lab) initRuntimeKernel(ctx context.Context) error {
	if l.runtime.Connected != nil {
		return nil
	}
	// Register only facts already covered by the original foreign-state digest.
	// A pre-existing injection cannot become a trusted connected route.
	if e := l.checkForeign(ctx); e != nil {
		return e
	}
	raw, e := l.ipIn(ctx, "r", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	rows, e := jsonRows(raw)
	if e != nil {
		return e
	}
	l.runtime.Connected = map[string]bool{}
	for _, r := range rows {
		if fmt.Sprint(r["protocol"]) == "kernel" && slices.Contains([]string{"lo", "lan-demo", "wan-demo", "wg-demo-us1", "wg-demo-us2"}, fmt.Sprint(r["dev"])) {
			l.runtime.Connected[runtimeRowKey(r)] = true
		}
	}
	_, signature, e := l.runtimeConnected(ctx)
	if e != nil {
		return e
	}
	l.runtime.ConnectedLast = signature
	if e = l.captureLegacy(ctx); e != nil {
		return e
	}
	l.runtime.LegacyKnown = deep(l.legacyExpected)
	l.journal.ForeignDigest, e = l.foreignDigest(ctx)
	if e != nil {
		return e
	}
	return l.persist()
}
func (l *Lab) runtimeConnected(ctx context.Context) (map[string]bool, string, error) {
	raw, e := l.ipIn(ctx, "r", "-j", "-4", "route", "show", "table", "all")
	if e != nil {
		return nil, "", e
	}
	rows, e := jsonRows(raw)
	if e != nil {
		return nil, "", e
	}
	current := map[string]bool{}
	keys := []string{}
	for _, r := range rows {
		key := runtimeRowKey(r)
		if l.runtime.Connected[key] {
			current[key] = true
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return current, digest(keys), nil
}
func runtimeLinkUp(raw []byte) bool {
	var rows []struct {
		Flags []string `json:"flags"`
		State string   `json:"operstate"`
	}
	return json.Unmarshal(raw, &rows) == nil && len(rows) == 1 && slices.Contains(rows[0].Flags, "UP") && rows[0].State != "DOWN" && rows[0].State != "LOWERLAYERDOWN"
}

// Runtime route repair accepts only deletion/temporary linkdown of previously
// read-back resources. It never changes a mark's egress and never flushes a
// table itself. dwsplit exclusively repairs its tables via its original watcher.
func (l *Lab) repairRuntimeKernel(ctx context.Context) (map[string]bool, error) {
	ready := map[string]bool{}
	current, e := l.readOwned(ctx)
	if e != nil {
		return nil, e
	}
	for _, key := range []string{"hpc_guard", "hpc_class", "rules"} {
		if digest(current[key]) != digest(l.expected[key]) {
			return nil, fmt.Errorf("runtime base resource drift at %s", key)
		}
	}
	changed := false
	allUp := true
	for _, binding := range l.spec.env.Bindings {
		link, e := l.ipIn(ctx, "r", "-j", "link", "show", "dev", binding.Interface)
		if e != nil {
			return nil, e
		}
		up := runtimeLinkUp(link)
		ready[binding.Interface] = up
		allUp = allUp && up
		key := fmt.Sprint("table", binding.TableID)
		expected, e := jsonRows(l.expected[key])
		if e != nil {
			return nil, e
		}
		rows, e := jsonRows(current[key])
		if e != nil {
			return nil, e
		}
		allowed := map[string]int{}
		actual := map[string]int{}
		for _, r := range expected {
			allowed[runtimeRowKey(r)]++
		}
		for _, r := range rows {
			id := runtimeRowKey(r)
			actual[id]++
			if actual[id] > allowed[id] {
				return nil, fmt.Errorf("foreign or modified route in owned runtime table")
			}
		}
		for _, resource := range l.journal.Resources {
			if resource.Table == nil || resource.Table.ID != binding.TableID {
				continue
			}
			for _, route := range resource.Table.Routes {
				if route.Type == "unicast" && route.Interface == binding.Interface && !up {
					continue
				}
				present := false
				for _, r := range rows {
					dst := fmt.Sprint(r["dst"])
					want := route.Prefix
					if want == "0.0.0.0/0" {
						want = "default"
					}
					typ, _ := r["type"].(string)
					if typ == "" {
						typ = "unicast"
					}
					dev, _ := r["dev"].(string)
					metric, _ := r["metric"].(float64)
					if dst == want && typ == route.Type && dev == route.Interface && int(metric) == route.Metric {
						present = true
					}
				}
				if !present {
					if _, e = l.ipIn(ctx, "r", routeArgs(binding.TableID, route, "replace")...); e != nil {
						return nil, e
					}
					changed = true
				}
			}
		}
	}
	external, e := l.externalDigest(ctx)
	if e != nil {
		return nil, e
	}
	if external != l.externalExpected {
		return nil, fmt.Errorf("foreign resources changed before runtime reconciliation")
	}
	scope, e := l.legacyFootprint(ctx)
	if e != nil {
		return nil, e
	}
	for key, count := range scope {
		if count > max(l.legacyExpected[key], l.runtime.LegacyKnown[key]) {
			return nil, fmt.Errorf("foreign modification inside dwsplit allocation")
		}
	}
	_, connected, e := l.runtimeConnected(ctx)
	if e != nil {
		return nil, e
	}
	if connected != l.runtime.ConnectedLast || digest(scope) != digest(l.legacyExpected) {
		// Only this original function may rebuild dwsplit WAN/connected routes.
		if e = l.legacyCommand(ctx, "watch-once"); e != nil {
			return nil, e
		}
		after, e := l.externalDigest(ctx)
		if e != nil || after != external {
			return nil, fmt.Errorf("dwsplit reconciliation changed foreign resources")
		}
		if e = l.captureLegacy(ctx); e != nil {
			return nil, e
		}
		l.runtime.ConnectedLast = connected
		changed = true
	}
	if changed {
		l.journal.ForeignDigest, e = l.foreignDigest(ctx)
		if e != nil {
			return nil, e
		}
		if allUp {
			if e = l.captureExpected(ctx); e != nil {
				return nil, e
			}
		}
		if e = l.persist(); e != nil {
			return nil, e
		}
	}
	return ready, nil
}
