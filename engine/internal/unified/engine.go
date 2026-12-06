package unified

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// GroupStatus summarizes live member selection and failover state for one EgressGroup.
type GroupStatus struct {
	ID             string `json:"id"`
	ActiveMember   string `json:"active_member"`
	PrimaryMember  string `json:"primary_member"`
	FallbackActive bool   `json:"fallback_active"`
	Emergency      bool   `json:"emergency"`
	Table          int    `json:"table"`
	Mark           uint32 `json:"mark"`
}

// EngineStatus is the machine- and UI-readable snapshot of the unified engine.
type EngineStatus struct {
	Version         string             `json:"version"`
	Running         bool               `json:"running"`
	BootGuardArmed  bool               `json:"boot_guard_armed"`
	BootReleased    bool               `json:"boot_released"`
	EmergencyActive bool               `json:"emergency_active"`
	OffloadEnabled  bool               `json:"offload_enabled"`
	HardwareOffload bool               `json:"hardware_offload"`
	Message         string             `json:"message"`
	UpdatedAt       string             `json:"updated_at"`
	ListCounts      map[string]int     `json:"list_counts"`
	GeoCounts       map[string]int     `json:"geo_counts,omitempty"`
	Interfaces      map[string]string  `json:"interfaces"`
	Egresses        []EgressHealth     `json:"egresses"`
	Groups          []GroupStatus      `json:"groups"`
	DDNS            []DDNSRecordStatus `json:"ddns,omitempty"`
	DNSRouter       *DNSRouterStatus   `json:"dns_router,omitempty"`
	SingBox         map[string]any     `json:"singbox,omitempty"`
	ProxyNodes      int                `json:"proxy_nodes,omitempty"`
}

// Engine coordinates data plane nftables/routes, health probing, carrier & geo lists,
// boot-guard lifecycle, multi-dimensional DNS router, managed sing-box, and smart DDNS.
type Engine struct {
	mu         sync.Mutex
	cfg        *Config
	cfgPath    string
	backend    NetBackend
	bootGuard  *BootGuardManager
	router     *PolicyRouter
	lists      *ListManager
	health     *HealthMonitor
	ddns       *DDNSManager
	ddnsCustom DNSProvider
	geo        *GeoIndex
	singbox    *SingBoxManager
	dnsRouter  *DNSRouter
	proxyNodes []ProxyNode

	running     bool
	startedAt   time.Time
	lastProbeAt map[string]time.Time
	lastListUpd time.Time
	lastDDNSSyn time.Time
	lastMsg     string
	snap        RuntimeSnapshot
	syncCh      chan struct{}
}

// EngineOption customizes Engine dependencies (for testing or custom DNS providers).
type EngineOption func(*Engine)

// WithConfigPath records the YAML path used for config reloads.
func WithConfigPath(path string) EngineOption {
	return func(e *Engine) { e.cfgPath = path }
}

// WithDNSProvider injects a custom DNSProvider (e.g. mock server) instead of AlidnsClient.
func WithDNSProvider(p DNSProvider) EngineOption {
	return func(e *Engine) { e.ddnsCustom = p }
}

// NewEngine constructs a unified Engine for cfg and backend.
func NewEngine(cfg *Config, backend NetBackend, opts ...EngineOption) (*Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if backend == nil {
		backend = NewOSBackend()
	}
	e := &Engine{
		cfg:         cfg,
		backend:     backend,
		lastProbeAt: map[string]time.Time{},
		syncCh:      make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(e)
	}
	if err := e.initSubsystems(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) initSubsystems() error {
	e.bootGuard = NewBootGuardManager(e.cfg, e.backend)
	e.router = NewPolicyRouter(e.cfg, e.backend)
	e.lists = NewListManager(e.cfg, e.backend, nil)
	e.health = NewHealthMonitor(e.cfg, e.backend)
	geo, err := BuildGeoIndex(e.cfg)
	if err != nil {
		return err
	}
	e.geo = geo
	e.singbox = NewSingBoxManager(e.cfg)
	e.dnsRouter = NewDNSRouter(e.cfg, e.backend)
	e.proxyNodes = slices.Clone(e.cfg.ProxyNodes)
	ddnsMgr, err := NewDDNSManager(e.cfg, e.ddnsCustom)
	if err != nil {
		return err
	}
	e.ddns = ddnsMgr
	return nil
}

// Start initializes boot-guard, managed sing-box/DNS router, resolves interfaces, probes
// initial health, installs nftables rules and carrier/geo sets, reconciles routes, and checks boot release.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(ctx)
}

func (e *Engine) startLocked(ctx context.Context) error {
	if e.cfg.BootGuard.Enabled && !e.bootGuard.IsReleased() {
		if err := e.bootGuard.Arm(ctx); err != nil {
			return fmt.Errorf("arm boot guard: %w", err)
		}
	}

	e.startedAt = time.Now()
	var singboxWarn string
	if hasAnyProxyEgress(e.cfg) {
		nodes, err := LoadAllProxyNodes(ctx, e.cfg, nil)
		if err != nil {
			singboxWarn = err.Error()
		}
		if len(nodes) > 0 {
			e.proxyNodes = nodes
		}
		if err := e.singbox.Sync(ctx, e.proxyNodes); err != nil {
			if singboxWarn == "" {
				singboxWarn = err.Error()
			}
		}
	}
	if e.cfg.DNSRouter.Enabled {
		if err := e.dnsRouter.Start(ctx); err != nil {
			return fmt.Errorf("start dns router: %w", err)
		}
	}

	ifaces, devs, err := e.discoverInterfaces(ctx)
	if err != nil {
		return err
	}
	// Run initial probes before creating final policy routes so unhealthy UP lines don't get preferred.
	e.health.ProbeAll(ctx, ifaces)
	now := time.Now()
	for _, eg := range e.cfg.Egresses {
		e.lastProbeAt[eg.ID] = now
	}
	active := e.health.SelectActiveMembers(ifaces)
	e.snap = RuntimeSnapshot{
		Interfaces:   ifaces,
		ActiveMember: active,
		ExistDevices: devs,
	}

	exists, _, err := e.backend.ListNFTTable(ctx, e.cfg.Runtime.NFTTable)
	if err != nil {
		return err
	}
	if !exists {
		if _, err := e.backend.RunNFT(ctx, RenderTableInit(e.cfg, e.snap)); err != nil {
			return fmt.Errorf("init nft table: %w", err)
		}
	} else {
		if _, err := e.backend.RunNFT(ctx, RenderChainSync(e.cfg, e.snap)); err != nil {
			return fmt.Errorf("sync nft chains: %w", err)
		}
	}

	if err := e.lists.LoadSets(ctx); err != nil {
		return fmt.Errorf("load carrier sets: %w", err)
	}
	if err := e.lists.LoadGeoSets(ctx, e.geo.RequiredSets(e.cfg)); err != nil {
		return fmt.Errorf("load geo sets: %w", err)
	}
	if err := e.router.Reconcile(ctx, e.snap); err != nil {
		return fmt.Errorf("reconcile policy routes: %w", err)
	}
	if err := e.ddns.Reconcile(ctx, ifaces, e.health.Snapshot()); err != nil {
		e.lastMsg = "started (ddns warning: " + err.Error() + ")"
	} else if singboxWarn != "" {
		e.lastMsg = "started (sing-box/airport warning: " + singboxWarn + ")"
	} else {
		e.lastMsg = "running"
	}

	e.running = true
	_ = e.tryReleaseBootGuardLocked(ctx)
	_ = e.writeStatusLocked()
	return nil
}

// Stop removes the unified nftables table, managed subprocess/DNS listeners, and owned policy routes.
// When armBootGuard is true (shutdown path), it arms boot_guard before deleting routes.
func (e *Engine) Stop(ctx context.Context, armBootGuard bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stopLocked(ctx, armBootGuard)
}

func (e *Engine) stopLocked(ctx context.Context, armBootGuard bool) error {
	if armBootGuard && e.cfg.BootGuard.Enabled {
		if err := e.bootGuard.Arm(ctx); err != nil {
			return fmt.Errorf("arm shutdown guard before teardown: %w", err)
		}
	}
	if e.dnsRouter != nil {
		e.dnsRouter.Stop()
	}
	if e.singbox != nil {
		e.singbox.Stop()
	}
	var errs []error
	if err := e.backend.DeleteNFTTable(ctx, e.cfg.Runtime.NFTTable); err != nil {
		errs = append(errs, err)
	}
	if err := e.router.Cleanup(ctx); err != nil {
		errs = append(errs, err)
	}
	e.running = false
	e.lastMsg = "stopped"
	_ = e.writeStatusLocked()
	if len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// Toggle starts or stops runtime forwarding without modifying config files.
func (e *Engine) Toggle(ctx context.Context, enable *bool) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	want := !e.running
	if enable != nil {
		want = *enable
	}
	if want == e.running {
		return e.running, nil
	}
	if want {
		err := e.startLocked(ctx)
		return e.running, err
	}
	err := e.stopLocked(ctx, false)
	return e.running, err
}

// Reconcile runs one full state-sync pass: interface discovery, optional probe,
// active member selection, atomic nft chain sync, policy route replacement,
// boot-guard release check, and status snapshot write.
func (e *Engine) Reconcile(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return nil
	}
	return e.reconcileLocked(ctx, false)
}

func (e *Engine) reconcileLocked(ctx context.Context, forceProbe bool) error {
	ifaces, devs, err := e.discoverInterfaces(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	if forceProbe {
		e.health.ProbeAll(ctx, ifaces)
		for _, eg := range e.cfg.Egresses {
			e.lastProbeAt[eg.ID] = now
		}
	} else {
		for _, eg := range e.cfg.Egresses {
			last := e.lastProbeAt[eg.ID]
			if now.Sub(last) >= time.Duration(eg.Probe.IntervalSeconds)*time.Second {
				e.health.ProbeOne(ctx, eg, ifaces[eg.ID])
				e.lastProbeAt[eg.ID] = now
			}
		}
	}

	active := e.health.SelectActiveMembers(ifaces)
	e.snap = RuntimeSnapshot{
		Interfaces:   ifaces,
		ActiveMember: active,
		ExistDevices: devs,
	}

	exists, _, err := e.backend.ListNFTTable(ctx, e.cfg.Runtime.NFTTable)
	if err != nil {
		return err
	}
	if !exists {
		if _, err := e.backend.RunNFT(ctx, RenderTableInit(e.cfg, e.snap)); err != nil {
			return err
		}
		if err := e.lists.LoadSets(ctx); err != nil {
			return err
		}
		if err := e.lists.LoadGeoSets(ctx, e.geo.RequiredSets(e.cfg)); err != nil {
			return err
		}
	} else {
		if _, err := e.backend.RunNFT(ctx, RenderChainSync(e.cfg, e.snap)); err != nil {
			return err
		}
	}

	if err := e.router.Reconcile(ctx, e.snap); err != nil {
		return err
	}
	if !e.cfg.DDNS.Enabled || now.Sub(e.lastDDNSSyn) >= time.Duration(e.cfg.DDNS.SyncIntervalSeconds)*time.Second {
		if err := e.ddns.Reconcile(ctx, ifaces, e.health.Snapshot()); err != nil {
			e.lastMsg = "reconciled (ddns error: " + err.Error() + ")"
		} else {
			e.lastMsg = "running"
		}
		e.lastDDNSSyn = now
	}
	_ = e.tryReleaseBootGuardLocked(ctx)
	_ = e.writeStatusLocked()
	return nil
}

// Run starts the engine and keeps reconciling on kernel netlink events, health
// intervals, and DDNS sync intervals until ctx is canceled.
func (e *Engine) Run(ctx context.Context) error {
	if err := e.Start(ctx); err != nil {
		return err
	}
	events, err := e.backend.SubscribeEvents(ctx)
	if err != nil {
		events = nil
	}

	// If any required list is missing at initial startup and auto_update is enabled,
	// fetch in the background without blocking local router management.
	if e.cfg.CarrierLists.AutoUpdate && e.lists.SetsReady(ctx) != nil {
		go func() {
			_, _ = e.UpdateLists(ctx)
		}()
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return e.Stop(cleanCtx, e.cfg.BootGuard.Enabled)
		case _, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			e.mu.Lock()
			if e.running {
				_ = e.reconcileLocked(ctx, true)
			}
			e.mu.Unlock()
		case <-e.syncCh:
			e.mu.Lock()
			if e.running {
				_ = e.reconcileLocked(ctx, false)
			}
			e.mu.Unlock()
		case <-tick.C:
			var triggerListUpdate bool
			e.mu.Lock()
			if e.running {
				_ = e.reconcileLocked(ctx, false)
				if e.cfg.CarrierLists.AutoUpdate && !e.lastListUpd.IsZero() && time.Since(e.lastListUpd) >= 7*24*time.Hour {
					e.lastListUpd = time.Now()
					triggerListUpdate = true
				}
			}
			e.mu.Unlock()
			if triggerListUpdate {
				go func() {
					_, _ = e.UpdateLists(ctx)
				}()
			}
		}
	}
}

// TriggerSync wakes the Run loop asynchronously.
func (e *Engine) TriggerSync() {
	select {
	case e.syncCh <- struct{}{}:
	default:
	}
}

// UpdateLists downloads/validates all carrier lists, reloads nft sets, and checks boot release.
func (e *Engine) UpdateLists(ctx context.Context) (ListUpdateResult, error) {
	res, err := e.lists.UpdateAll(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil {
		e.lastListUpd = time.Now()
		e.lastMsg = "lists updated"
	} else {
		e.lastMsg = "list update warning: " + err.Error()
	}
	_ = e.tryReleaseBootGuardLocked(ctx)
	_ = e.writeStatusLocked()
	return res, err
}

// SyncDDNS immediately reconciles DDNS records with current interface IPs and health.
func (e *Engine) SyncDDNS(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ifaces, _, err := e.discoverInterfaces(ctx)
	if err != nil {
		return err
	}
	err = e.ddns.Reconcile(ctx, ifaces, e.health.Snapshot())
	e.lastDDNSSyn = time.Now()
	_ = e.writeStatusLocked()
	return err
}

// ReloadConfig validates a new YAML configuration and applies it atomically.
func (e *Engine) ReloadConfig(ctx context.Context, rawYAML []byte) error {
	nextCfg, err := ParseYAML(rawYAML)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	wasRunning := e.running
	if e.dnsRouter != nil {
		e.dnsRouter.Stop()
	}
	if e.singbox != nil {
		e.singbox.Stop()
	}
	if wasRunning && nextCfg.Runtime.NFTTable != e.cfg.Runtime.NFTTable {
		_ = e.stopLocked(ctx, false)
	}
	e.cfg = nextCfg
	if err := e.initSubsystems(); err != nil {
		return err
	}
	e.lastProbeAt = map[string]time.Time{}
	if wasRunning {
		return e.startLocked(ctx)
	}
	return nil
}

// ExplainFlow evaluates live multi-dimensional policies against q for diagnostics.
func (e *Engine) ExplainFlow(q ExplainQuery) ExplainResult {
	e.mu.Lock()
	cfg := e.cfg
	geo := e.geo
	var active map[string]string
	if e.running && len(e.snap.ActiveMember) > 0 {
		active = make(map[string]string, len(e.snap.ActiveMember))
		for k, v := range e.snap.ActiveMember {
			active[k] = v
		}
	}
	e.mu.Unlock()
	st := ExplainState{
		Geo:           geo,
		CarrierCIDRs:  LoadCarrierPrefixesFromDir(cfg),
		ActiveMembers: active,
	}
	return Explain(cfg, st, q)
}

// RuleCounters returns live per-policy packet/byte hit counters from the kernel nftables table.
func (e *Engine) RuleCounters(ctx context.Context) (map[string]RuleCounter, error) {
	e.mu.Lock()
	table := e.cfg.Runtime.NFTTable
	backend := e.backend
	e.mu.Unlock()
	exists, raw, err := backend.ListNFTTable(ctx, table)
	if err != nil {
		return nil, err
	}
	if !exists {
		return map[string]RuleCounter{}, nil
	}
	return ParseRuleCounters(raw), nil
}

// UpdateGeo refreshes country CIDR datasets, rebuilds the geo index, and reloads nft geo sets.
func (e *Engine) UpdateGeo(ctx context.Context) (map[string]int, error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	counts, fetchErr := UpdateCountryLists(ctx, cfg, nil)
	geo, err := BuildGeoIndex(cfg)
	if err != nil {
		return counts, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.geo = geo
	if e.running {
		if err := e.lists.LoadGeoSets(ctx, e.geo.RequiredSets(e.cfg)); err != nil && fetchErr == nil {
			fetchErr = err
		}
	}
	if fetchErr == nil {
		e.lastMsg = "geo datasets updated"
	} else {
		e.lastMsg = "geo update warning: " + fetchErr.Error()
	}
	_ = e.writeStatusLocked()
	return counts, fetchErr
}

// SyncAirports re-fetches/parses proxy subscriptions, recompiles sing-box config, and reconciles the daemon.
func (e *Engine) SyncAirports(ctx context.Context) (map[string]any, error) {
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	nodes, fetchErr := LoadAllProxyNodes(ctx, cfg, nil)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(nodes) > 0 || fetchErr == nil {
		e.proxyNodes = nodes
	}
	syncErr := e.singbox.Sync(ctx, e.proxyNodes)
	if fetchErr == nil && syncErr != nil {
		fetchErr = syncErr
	}
	if fetchErr == nil {
		e.lastMsg = fmt.Sprintf("airports synced (%d nodes)", len(e.proxyNodes))
	} else {
		e.lastMsg = "airport sync warning: " + fetchErr.Error()
	}
	_ = e.writeStatusLocked()
	st := e.singbox.Status()
	st["node_count"] = len(e.proxyNodes)
	return st, fetchErr
}

// DNSRouterStatus returns current multi-dimensional DNS router counters and state.
func (e *Engine) DNSRouterStatus() DNSRouterStatus {
	e.mu.Lock()
	dr := e.dnsRouter
	e.mu.Unlock()
	if dr == nil {
		return DNSRouterStatus{}
	}
	return dr.Status()
}

// SingBoxStatus returns managed sing-box runtime status.
func (e *Engine) SingBoxStatus() map[string]any {
	e.mu.Lock()
	sb := e.singbox
	n := len(e.proxyNodes)
	e.mu.Unlock()
	if sb == nil {
		return map[string]any{"running": false, "node_count": n}
	}
	st := sb.Status()
	st["node_count"] = n
	return st
}

// ReloadFromDisk reads e.cfgPath and reloads the engine.
func (e *Engine) ReloadFromDisk(ctx context.Context) error {
	if e.cfgPath == "" {
		return fmt.Errorf("no config path registered for reload")
	}
	b, err := os.ReadFile(e.cfgPath)
	if err != nil {
		return err
	}
	return e.ReloadConfig(ctx, b)
}

// BootReady verifies that required carrier sets and primary group routes are ready.
func (e *Engine) BootReady(ctx context.Context) error {
	if !e.running {
		return fmt.Errorf("engine is not running")
	}
	if err := e.lists.SetsReady(ctx); err != nil {
		return err
	}
	return e.router.VerifyGroupRoutes(ctx, e.snap)
}

func (e *Engine) tryReleaseBootGuardLocked(ctx context.Context) error {
	if !e.cfg.BootGuard.Enabled || e.bootGuard.IsReleased() {
		return nil
	}
	readyErr := e.BootReady(ctx)
	if readyErr == nil {
		if err := e.bootGuard.Release(ctx); err != nil {
			return err
		}
		e.lastMsg = "boot guard released"
		return nil
	}
	if e.cfg.BootGuard.MaxWaitSeconds > 0 && time.Since(e.startedAt) >= time.Duration(e.cfg.BootGuard.MaxWaitSeconds)*time.Second {
		if err := e.bootGuard.Release(ctx); err != nil {
			return err
		}
		e.lastMsg = fmt.Sprintf("boot guard force-released after %ds timeout", e.cfg.BootGuard.MaxWaitSeconds)
		return nil
	}
	return readyErr
}

// Status returns a consistent EngineStatus snapshot.
func (e *Engine) Status() EngineStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.statusLocked()
}

func (e *Engine) statusLocked() EngineStatus {
	healthSnap := e.health.Snapshot()
	egresses := make([]EgressHealth, 0, len(e.cfg.Egresses))
	ifacesOut := make(map[string]string, len(e.cfg.Egresses))
	for _, eg := range e.cfg.Egresses {
		if h, ok := healthSnap[eg.ID]; ok {
			egresses = append(egresses, h)
		}
		if info, ok := e.snap.Interfaces[eg.ID]; ok {
			ifacesOut[eg.ID] = fmt.Sprintf("%s (%s)", info.Device, info.PrimaryIPv4())
		}
	}

	egMap := map[string]Egress{}
	for _, eg := range e.cfg.Egresses {
		egMap[eg.ID] = eg
	}

	emergencyActive := false
	groups := make([]GroupStatus, 0, len(e.cfg.EgressGroups))
	for _, g := range e.cfg.EgressGroups {
		active := e.snap.ActiveMember[g.ID]
		primary := g.Members[0]
		isEmg := active != "" && egMap[active].EmergencyOnly
		if isEmg {
			emergencyActive = true
		}
		groups = append(groups, GroupStatus{
			ID:             g.ID,
			ActiveMember:   active,
			PrimaryMember:  primary,
			FallbackActive: active != "" && active != primary,
			Emergency:      isEmg,
			Table:          g.Table,
			Mark:           g.Mark,
		})
	}

	var geoCounts map[string]int
	if e.geo != nil {
		geoCounts = e.geo.Counts()
	}
	var dnsStat *DNSRouterStatus
	if e.dnsRouter != nil {
		s := e.dnsRouter.Status()
		dnsStat = &s
	}
	var sbStat map[string]any
	if e.singbox != nil {
		sbStat = e.singbox.Status()
	}

	return EngineStatus{
		Version:         e.cfg.Metadata.Version,
		Running:         e.running,
		BootGuardArmed:  e.cfg.BootGuard.Enabled,
		BootReleased:    e.bootGuard.IsReleased(),
		EmergencyActive: emergencyActive,
		OffloadEnabled:  e.cfg.Runtime.OffloadFlowtable.Enabled,
		HardwareOffload: e.cfg.Runtime.OffloadFlowtable.HardwareOffload,
		Message:         e.lastMsg,
		UpdatedAt:       time.Now().UTC().Format(time.RFC3339),
		ListCounts:      e.lists.Counts(),
		GeoCounts:       geoCounts,
		Interfaces:      ifacesOut,
		Egresses:        egresses,
		Groups:          groups,
		DDNS:            e.ddns.Status(),
		DNSRouter:       dnsStat,
		SingBox:         sbStat,
		ProxyNodes:      len(e.proxyNodes),
	}
}

func (e *Engine) writeStatusLocked() error {
	if e.cfg.Runtime.StatusFile == "" {
		return nil
	}
	b, err := json.MarshalIndent(e.statusLocked(), "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(e.cfg.Runtime.StatusFile, append(b, '\n'), 0644)
}

func (e *Engine) discoverInterfaces(ctx context.Context) (map[string]InterfaceInfo, map[string]bool, error) {
	devs, err := e.backend.ExistingDevices(ctx)
	if err != nil {
		devs = map[string]bool{}
	}
	out := make(map[string]InterfaceInfo, len(e.cfg.Egresses))
	for _, eg := range e.cfg.Egresses {
		info, err := e.backend.ResolveInterface(ctx, eg.Interface, eg.Device)
		if err != nil {
			info = InterfaceInfo{Logical: eg.Interface, Device: eg.Device, Up: false}
		}
		out[eg.ID] = info
	}
	return out, devs, nil
}

// EnsureSysupgradePersistence ensures Runtime.PersistPaths entries exist in Runtime.SysupgradeConf
// so firmware upgrades on OpenWrt preserve unified policy and carrier lists.
func EnsureSysupgradePersistence(cfg *Config) (added []string, err error) {
	confPath := cfg.Runtime.SysupgradeConf
	if confPath == "" || len(cfg.Runtime.PersistPaths) == 0 {
		return nil, nil
	}
	var existing []string
	if raw, err := os.ReadFile(confPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t != "" {
				existing = append(existing, t)
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	next := slices.Clone(existing)
	for _, p := range cfg.Runtime.PersistPaths {
		p = filepath.Clean(p)
		if !slices.Contains(existing, p) && !slices.Contains(existing, p+"/") {
			next = append(next, p)
			added = append(added, p)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	if err := atomicWriteFile(confPath, []byte(strings.Join(next, "\n")+"\n"), 0644); err != nil {
		return nil, err
	}
	return added, nil
}
