package unified

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// PolicyRouter manages policy routing rules and per-egress/per-group default-only tables
// using suppress_prefixlength 0 and atomic `ip route replace`.
type PolicyRouter struct {
	cfg     *Config
	backend NetBackend
}

// NewPolicyRouter returns a PolicyRouter for the given config and backend.
func NewPolicyRouter(cfg *Config, backend NetBackend) *PolicyRouter {
	return &PolicyRouter{cfg: cfg, backend: backend}
}

type ipRuleRow struct {
	Priority int    `json:"priority"`
	Table    string `json:"table"`
	Mark     string `json:"fwmark"`
	Mask     string `json:"fwmask"`
	Suppress *int   `json:"suppress_prefixlen"`
}

// Reconcile ensures `pref <N> lookup main suppress_prefixlength 0`, all owned fwmark rules,
// and each egress/egress_group default route exist cleanly via `ip route replace`.
func (r *PolicyRouter) Reconcile(ctx context.Context, snap RuntimeSnapshot) error {
	rules, err := r.readRules(ctx)
	if err != nil {
		return err
	}
	if err := r.ensureMainSuppressRule(ctx, rules); err != nil {
		return err
	}

	hasProxyEgress := false
	egresses := make(map[string]Egress, len(r.cfg.Egresses))
	for _, e := range r.cfg.Egresses {
		egresses[e.ID] = e
		if e.Type == "proxy_tproxy" || e.Type == "airport_group" {
			hasProxyEgress = true
			continue
		}
		if err := r.ensureFWMARKRule(ctx, rules, e.RulePriority, e.Mark, e.Table); err != nil {
			return err
		}
		if err := r.replaceDefaultRoute(ctx, e.Table, snap.Interfaces[e.ID], "unreachable"); err != nil {
			return err
		}
	}
	if hasProxyEgress {
		if err := r.ensureTProxyLocalRule(ctx, rules); err != nil {
			return err
		}
	}

	// Reconcile dynamic per-group tables (used for outbound policy + multi-level failover).
	for _, g := range r.cfg.EgressGroups {
		if err := r.ensureFWMARKRule(ctx, rules, g.RulePriority, g.Mark, g.Table); err != nil {
			return err
		}
		var info InterfaceInfo
		if activeID := snap.ActiveMember[g.ID]; activeID != "" {
			if ae, ok := egresses[activeID]; ok && ae.Type != "proxy_tproxy" && ae.Type != "airport_group" {
				info = snap.Interfaces[activeID]
			}
		}
		if err := r.replaceDefaultRoute(ctx, g.Table, info, g.FailAction); err != nil {
			return err
		}
	}
	return nil
}

// Cleanup removes only the rules and route tables owned by this PolicyRouter.
func (r *PolicyRouter) Cleanup(ctx context.Context) error {
	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	_, _ = r.backend.RunIP(ctx, "-4", "rule", "del", "pref", strconv.Itoa(r.cfg.Runtime.RulePrefMainSuppress))

	for _, e := range r.cfg.Egresses {
		if e.Type == "proxy_tproxy" || e.Type == "airport_group" {
			continue
		}
		_, _ = r.backend.RunIP(ctx, "-4", "rule", "del", "pref", strconv.Itoa(e.RulePriority))
		_, err := r.backend.RunIP(ctx, "-4", "route", "flush", "table", strconv.Itoa(e.Table))
		if err != nil && !isMissingRouteErr(err) {
			record(err)
		}
	}
	for _, g := range r.cfg.EgressGroups {
		_, _ = r.backend.RunIP(ctx, "-4", "rule", "del", "pref", strconv.Itoa(g.RulePriority))
		_, err := r.backend.RunIP(ctx, "-4", "route", "flush", "table", strconv.Itoa(g.Table))
		if err != nil && !isMissingRouteErr(err) {
			record(err)
		}
	}
	_, _ = r.backend.RunIP(ctx, "-4", "rule", "del", "pref", strconv.Itoa(r.cfg.Runtime.ProbeRulePref))
	_, _ = r.backend.RunIP(ctx, "-4", "route", "flush", "table", strconv.Itoa(r.cfg.Runtime.ProbeTable))
	_, _ = r.backend.RunIP(ctx, "-4", "rule", "del", "pref", strconv.Itoa(r.cfg.Runtime.TProxyRulePref))
	return firstErr
}

func (r *PolicyRouter) readRules(ctx context.Context) (map[int][]ipRuleRow, error) {
	raw, err := r.backend.RunIP(ctx, "-j", "-4", "rule", "show")
	if err != nil {
		return nil, err
	}
	var rows []ipRuleRow
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, fmt.Errorf("parse ip rule json: %w", err)
		}
	}
	byPref := map[int][]ipRuleRow{}
	for _, row := range rows {
		byPref[row.Priority] = append(byPref[row.Priority], row)
	}
	return byPref, nil
}

func (r *PolicyRouter) ensureMainSuppressRule(ctx context.Context, existing map[int][]ipRuleRow) error {
	pref := r.cfg.Runtime.RulePrefMainSuppress
	for _, row := range existing[pref] {
		if row.Table == "main" && row.Suppress != nil && *row.Suppress == 0 {
			return nil
		}
	}
	if len(existing[pref]) > 0 {
		return fmt.Errorf("ip rule pref %d occupied by foreign rule", pref)
	}
	_, err := r.backend.RunIP(ctx, "-4", "rule", "add", "pref", strconv.Itoa(pref), "lookup", "main", "suppress_prefixlength", "0")
	return err
}

func (r *PolicyRouter) ensureFWMARKRule(ctx context.Context, existing map[int][]ipRuleRow, pref int, mark uint32, table int) error {
	wantTable := strconv.Itoa(table)
	wantMarkHex := fmt.Sprintf("0x%x", mark)
	wantMaskHex := fmt.Sprintf("0x%x", r.cfg.Runtime.MarkMask)
	for _, row := range existing[pref] {
		if row.Table == wantTable && equalHexOrDec(row.Mark, mark) && (row.Mask == "" && r.cfg.Runtime.MarkMask == 0xffffffff || equalHexOrDec(row.Mask, r.cfg.Runtime.MarkMask)) {
			return nil
		}
	}
	if len(existing[pref]) > 0 {
		return fmt.Errorf("ip rule pref %d occupied by foreign rule", pref)
	}
	fwArg := wantMarkHex
	if r.cfg.Runtime.MarkMask != 0xffffffff {
		fwArg = wantMarkHex + "/" + wantMaskHex
	}
	_, err := r.backend.RunIP(ctx, "-4", "rule", "add", "pref", strconv.Itoa(pref), "fwmark", fwArg, "lookup", wantTable)
	return err
}

func (r *PolicyRouter) replaceDefaultRoute(ctx context.Context, table int, info InterfaceInfo, failAction string) error {
	tStr := strconv.Itoa(table)
	if !info.Up || info.Device == "" {
		if failAction == "" {
			failAction = "unreachable"
		}
		_, err := r.backend.RunIP(ctx, "-4", "route", "replace", failAction, "default", "table", tStr)
		return err
	}
	args := []string{"-4", "route", "replace", "default"}
	if info.Gateway != "" && info.Gateway != "-" {
		args = append(args, "via", info.Gateway, "dev", info.Device, "onlink")
	} else {
		args = append(args, "dev", info.Device)
	}
	args = append(args, "table", tStr)
	_, err := r.backend.RunIP(ctx, args...)
	return err
}

func (r *PolicyRouter) ensureTProxyLocalRule(ctx context.Context, existing map[int][]ipRuleRow) error {
	pref := r.cfg.Runtime.TProxyRulePref
	mark := r.cfg.Runtime.TProxyMark
	hexMark := fmt.Sprintf("0x%x", mark)
	for _, row := range existing[pref] {
		if row.Table == "local" && equalHexOrDec(row.Mark, mark) && equalHexOrDec(row.Mask, mark) {
			return nil
		}
	}
	if len(existing[pref]) > 0 {
		return fmt.Errorf("ip rule pref %d occupied by foreign rule", pref)
	}
	fwArg := hexMark + "/" + hexMark
	_, err := r.backend.RunIP(ctx, "-4", "rule", "add", "pref", strconv.Itoa(pref), "fwmark", fwArg, "lookup", "local")
	return err
}

// VerifyGroupRoutes checks that every EgressGroup has its rule and expected default route active.
func (r *PolicyRouter) VerifyGroupRoutes(ctx context.Context, snap RuntimeSnapshot) error {
	rules, err := r.readRules(ctx)
	if err != nil {
		return err
	}
	if len(rules[r.cfg.Runtime.RulePrefMainSuppress]) == 0 {
		return fmt.Errorf("missing main suppress rule pref %d", r.cfg.Runtime.RulePrefMainSuppress)
	}
	egresses := make(map[string]Egress, len(r.cfg.Egresses))
	for _, e := range r.cfg.Egresses {
		egresses[e.ID] = e
	}
	for _, g := range r.cfg.EgressGroups {
		if len(rules[g.RulePriority]) == 0 {
			return fmt.Errorf("missing group %s rule pref %d", g.ID, g.RulePriority)
		}
		activeID := snap.ActiveMember[g.ID]
		if activeID == "" {
			return fmt.Errorf("group %s has no active member", g.ID)
		}
		active := egresses[activeID]
		if active.Type == "proxy_tproxy" || active.Type == "airport_group" {
			if len(rules[r.cfg.Runtime.TProxyRulePref]) == 0 {
				return fmt.Errorf("missing tproxy local rule pref %d for group %s", r.cfg.Runtime.TProxyRulePref, g.ID)
			}
			continue
		}
		info := snap.Interfaces[activeID]
		if !info.Up || info.Device == "" {
			return fmt.Errorf("group %s has no active up interface", g.ID)
		}
		raw, err := r.backend.RunIP(ctx, "-j", "-4", "route", "show", "table", strconv.Itoa(g.Table))
		if err != nil {
			return err
		}
		var routes []map[string]any
		if err := json.Unmarshal(raw, &routes); err != nil {
			return err
		}
		matched := slices.ContainsFunc(routes, func(row map[string]any) bool {
			return fmt.Sprint(row["dst"]) == "default" && fmt.Sprint(row["dev"]) == info.Device
		})
		if !matched {
			return fmt.Errorf("table %d default route does not point to %s", g.Table, info.Device)
		}
	}
	return nil
}

func equalHexOrDec(raw string, want uint32) bool {
	if raw == "" {
		return false
	}
	val, err := strconv.ParseUint(raw, 0, 32)
	return err == nil && uint32(val) == want
}

func isMissingRouteErr(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "FIB table does not exist") || strings.Contains(msg, "No such file") || strings.Contains(msg, "No such process")
}
