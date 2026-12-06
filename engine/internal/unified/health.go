package unified

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// EgressHealth tracks multi-target probing and hysteresis state for a single egress.
type EgressHealth struct {
	EgressID     string    `json:"egress_id"`
	Interface    string    `json:"interface"`
	Device       string    `json:"device"`
	LinkUp       bool      `json:"link_up"`
	Healthy      bool      `json:"healthy"`
	State        string    `json:"state"` // unknown | healthy | recovering | down
	Successes    int       `json:"successes"`
	Failures     int       `json:"failures"`
	LastTarget   string    `json:"last_target,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	LastProbeAt  time.Time `json:"last_probe_at,omitempty"`
	RecoverAfter time.Time `json:"recover_after,omitempty"`
}

// HealthMonitor executes multi-target probes with debounced failover/recovery
// and isolated per-interface probe routing.
type HealthMonitor struct {
	mu      sync.Mutex
	probeMu sync.Mutex
	cfg     *Config
	backend NetBackend
	nowFn   func() time.Time
	states  map[string]*EgressHealth
}

// NewHealthMonitor initializes health tracking for all configured egresses.
func NewHealthMonitor(cfg *Config, backend NetBackend) *HealthMonitor {
	states := make(map[string]*EgressHealth, len(cfg.Egresses))
	for _, e := range cfg.Egresses {
		states[e.ID] = &EgressHealth{
			EgressID:  e.ID,
			Interface: e.Interface,
			Device:    e.Device,
			State:     "unknown",
		}
	}
	return &HealthMonitor{
		cfg:     cfg,
		backend: backend,
		nowFn:   time.Now,
		states:  states,
	}
}

// ProbeAll runs one probe cycle for every egress against current interface info and
// returns true if any egress transitioned between healthy and non-healthy.
func (h *HealthMonitor) ProbeAll(ctx context.Context, ifaces map[string]InterfaceInfo) bool {
	changed := false
	for _, e := range h.cfg.Egresses {
		info := ifaces[e.ID]
		if h.ProbeOne(ctx, e, info) {
			changed = true
		}
	}
	return changed
}

// ProbeOne executes multi-target probing for one egress and updates its debounce state.
func (h *HealthMonitor) ProbeOne(ctx context.Context, e Egress, info InterfaceInfo) bool {
	now := h.nowFn()
	isLocalProxy := e.Type == "proxy_tproxy" || e.Type == "airport_group"
	if isLocalProxy {
		info = InterfaceInfo{Logical: "lo", Device: "lo", Up: true}
	} else if !info.Up || info.Device == "" {
		return h.recordSample(e, info, false, "", fmt.Errorf("interface %s is down or missing device", e.Interface), now)
	}
	if e.Probe.Method == "link" {
		return h.recordSample(e, info, true, info.Device, nil, now)
	}

	timeout := time.Duration(e.Probe.TimeoutSeconds) * time.Second
	var lastTarget string
	var lastErr error
	for _, target := range e.Probe.Targets {
		lastTarget = target
		var err error
		switch e.Probe.Method {
		case "icmp":
			if isLocalProxy {
				err = h.backend.ProbeICMP(ctx, "lo", target, timeout)
			} else {
				err = h.probeICMPWithIsolatedRoute(ctx, info, target, timeout)
			}
		case "tcp":
			err = h.backend.ProbeTCP(ctx, info.Device, target, e.Probe.Port, timeout)
		case "http":
			err = h.backend.ProbeHTTP(ctx, info.Device, target, e.Probe.Port, e.Probe.HTTPPath, timeout)
		default:
			err = fmt.Errorf("unsupported probe method %q", e.Probe.Method)
		}
		if err == nil {
			return h.recordSample(e, info, true, target, nil, now)
		}
		lastErr = err
	}
	return h.recordSample(e, info, false, lastTarget, lastErr, now)
}

func (h *HealthMonitor) probeICMPWithIsolatedRoute(ctx context.Context, info InterfaceInfo, target string, timeout time.Duration) error {
	h.probeMu.Lock()
	defer h.probeMu.Unlock()

	tStr := strconv.Itoa(h.cfg.Runtime.ProbeTable)
	pStr := strconv.Itoa(h.cfg.Runtime.ProbeRulePref)
	_, _ = h.backend.RunIP(ctx, "-4", "rule", "del", "pref", pStr)
	_, _ = h.backend.RunIP(ctx, "-4", "route", "flush", "table", tStr)

	defer func() {
		_, _ = h.backend.RunIP(context.Background(), "-4", "rule", "del", "pref", pStr)
		_, _ = h.backend.RunIP(context.Background(), "-4", "route", "flush", "table", tStr)
	}()

	args := []string{"-4", "route", "replace", target + "/32"}
	if info.Gateway != "" && info.Gateway != "-" {
		args = append(args, "via", info.Gateway, "dev", info.Device, "onlink")
	} else {
		args = append(args, "dev", info.Device)
	}
	args = append(args, "table", tStr)
	if _, err := h.backend.RunIP(ctx, args...); err != nil {
		return err
	}
	if _, err := h.backend.RunIP(ctx, "-4", "route", "replace", "unreachable", "default", "table", tStr); err != nil {
		return err
	}
	if _, err := h.backend.RunIP(ctx, "-4", "rule", "add", "pref", pStr, "iif", "lo", "oif", info.Device, "to", target+"/32", "ipproto", "icmp", "table", tStr); err != nil {
		return err
	}
	return h.backend.ProbeICMP(ctx, info.Device, target, timeout)
}

func (h *HealthMonitor) recordSample(e Egress, info InterfaceInfo, ok bool, target string, err error, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	st := h.states[e.ID]
	if st == nil {
		st = &EgressHealth{EgressID: e.ID, State: "unknown"}
		h.states[e.ID] = st
	}
	prevHealthy := st.Healthy
	st.Interface = e.Interface
	st.Device = info.Device
	st.LinkUp = info.Up
	st.LastProbeAt = now
	st.LastTarget = target

	if !info.Up || info.Device == "" {
		st.Healthy = false
		st.State = "down"
		st.Successes = 0
		st.Failures++
		st.RecoverAfter = now.Add(time.Duration(e.Probe.HoldDownSeconds) * time.Second)
		if err != nil {
			st.LastError = err.Error()
		}
		return prevHealthy != st.Healthy
	}

	if ok {
		st.Failures = 0
		st.Successes++
		st.LastError = ""
		if st.Successes >= e.Probe.SuccessesToUp && !now.Before(st.RecoverAfter) {
			st.Healthy = true
			st.State = "healthy"
		} else if !st.Healthy {
			st.State = "recovering"
		}
	} else {
		st.Successes = 0
		st.Failures++
		if err != nil {
			st.LastError = err.Error()
		}
		if st.State == "unknown" || st.Failures >= e.Probe.FailuresToDown {
			st.Healthy = false
			st.State = "down"
			st.RecoverAfter = now.Add(time.Duration(e.Probe.HoldDownSeconds) * time.Second)
		}
	}
	return prevHealthy != st.Healthy
}

// Snapshot returns a copy of all egress health records.
func (h *HealthMonitor) Snapshot() map[string]EgressHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]EgressHealth, len(h.states))
	for k, v := range h.states {
		out[k] = *v
	}
	return out
}

// SelectActiveMembers evaluates every EgressGroup's ordered fallback chain against
// live health, interface availability, and per-group AllowAirportFallback guard.
func (h *HealthMonitor) SelectActiveMembers(ifaces map[string]InterfaceInfo) map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	egresses := make(map[string]Egress, len(h.cfg.Egresses))
	for _, e := range h.cfg.Egresses {
		egresses[e.ID] = e
	}
	out := make(map[string]string, len(h.cfg.EgressGroups))
	for _, g := range h.cfg.EgressGroups {
		allowAirport := g.AllowAirportFallback == nil || *g.AllowAirportFallback
		selected := ""
		for _, memberID := range g.Members {
			eg := egresses[memberID]
			if !allowAirport && (eg.Tier == "airport_fallback" || eg.Type == "airport_group") {
				continue
			}
			st := h.states[memberID]
			if st == nil || !st.Healthy {
				continue
			}
			if eg.Type == "proxy_tproxy" || eg.Type == "airport_group" {
				selected = memberID
				break
			}
			info := ifaces[memberID]
			if info.Up && info.Device != "" {
				selected = memberID
				break
			}
		}
		out[g.ID] = selected
	}
	return out
}
