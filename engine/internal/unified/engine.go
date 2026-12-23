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
	wgFlows    *WGFlowTracker
	bandwidth  *BandwidthMonitor
	appMonitor *AppFlowMonitor
	proxyNodes []ProxyNode

	running      bool
	startedAt    time.Time
	lastProbeAt  map[string]time.Time
	lastListUpd  time.Time
	lastDDNSSyn  time.Time
	ddnsInFlight *DDNSManager
	lastMsg      string
	snap         RuntimeSnapshot
	syncCh       chan struct{}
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
	if e.wgFlows == nil {
		e.wgFlows = NewWGFlowTracker(e.cfg)
	} else {
		e.wgFlows.UpdateConfig(e.cfg, RuntimeSnapshot{})
	}
	if e.bandwidth == nil {
		e.bandwidth = NewBandwidthMonitor(e.cfg)
	} else {
		e.bandwidth.UpdateConfig(e.cfg, RuntimeSnapshot{})
	}
	var dnsLookup func(string) string
	if e.dnsRouter != nil {
		dr := e.dnsRouter
		dnsLookup = dr.LookupDomainByIP
	}
	if e.appMonitor == nil {
		e.appMonitor = NewAppFlowMonitor(e.cfg, dnsLookup)
	} else {
		e.appMonitor.UpdateConfig(e.cfg, RuntimeSnapshot{}, dnsLookup)
	}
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
	if e.wgFlows != nil {
		e.wgFlows.UpdateConfig(e.cfg, e.snap)
	}
	if e.bandwidth != nil {
		e.bandwidth.UpdateConfig(e.cfg, e.snap)
	}
	if e.appMonitor != nil {
		var dnsLookup func(string) string
		if e.dnsRouter != nil {
			dr := e.dnsRouter
			dnsLookup = dr.LookupDomainByIP
		}
		e.appMonitor.UpdateConfig(e.cfg, e.snap, dnsLookup)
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
	if singboxWarn != "" {
		e.lastMsg = "started (sing-box/airport warning: " + singboxWarn + ")"
	} else {
		e.lastMsg = "running"
	}

	e.running = true
	e.triggerDDNSSyncLocked(ifaces, e.health.Snapshot())
	if e.cfg.DNSRouter.Enabled && e.dnsRouter != nil && e.cfgPath != "" {
		go func(dr *DNSRouter) {
			wctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			dr.WarmupPolicies(wctx)
		}(e.dnsRouter)
	}
	if e.wgFlows != nil {
		e.wgFlows.Start()
	}
	if e.bandwidth != nil {
		e.bandwidth.Start()
	}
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
	if e.wgFlows != nil {
		e.wgFlows.Stop()
	}
	if e.bandwidth != nil {
		e.bandwidth.Stop()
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
	if e.wgFlows != nil {
		e.wgFlows.UpdateConfig(e.cfg, e.snap)
	}
	if e.bandwidth != nil {
		e.bandwidth.UpdateConfig(e.cfg, e.snap)
	}
	if e.appMonitor != nil {
		var dnsLookup func(string) string
		if e.dnsRouter != nil {
			dr := e.dnsRouter
			dnsLookup = dr.LookupDomainByIP
		}
		e.appMonitor.UpdateConfig(e.cfg, e.snap, dnsLookup)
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
	if e.cfg.DDNS.Enabled && now.Sub(e.lastDDNSSyn) >= time.Duration(e.cfg.DDNS.SyncIntervalSeconds)*time.Second {
		e.triggerDDNSSyncLocked(ifaces, e.health.Snapshot())
	} else if !e.cfg.DDNS.Enabled && strings.Contains(e.lastMsg, "ddns") {
		e.lastMsg = "running"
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
		if e.dnsRouter != nil {
			e.dnsRouter.ReloadCNPrefixes()
		}
		e.lastListUpd = time.Now()
		e.lastMsg = "lists updated"
	} else {
		e.lastMsg = "list update warning: " + err.Error()
	}
	_ = e.tryReleaseBootGuardLocked(ctx)
	_ = e.writeStatusLocked()
	return res, err
}

// SyncDDNS immediately reconciles DDNS records with current interface IPs and health
// without holding e.mu across network calls.
func (e *Engine) SyncDDNS(ctx context.Context) error {
	e.mu.Lock()
	mgr := e.ddns
	health := e.health
	backend := e.backend
	var egresses []Egress
	if e.cfg != nil {
		egresses = slices.Clone(e.cfg.Egresses)
	}
	e.mu.Unlock()
	if mgr == nil || backend == nil {
		return nil
	}
	ifaces, _, err := discoverInterfacesFor(ctx, backend, egresses)
	if err != nil {
		return err
	}
	var healthSnap map[string]EgressHealth
	if health != nil {
		healthSnap = health.Snapshot()
	}
	err = mgr.Reconcile(ctx, ifaces, healthSnap)

	e.mu.Lock()
	if e.ddns == mgr {
		e.lastDDNSSyn = time.Now()
		if err != nil {
			e.lastMsg = "reconciled (ddns error: " + err.Error() + ")"
		} else if strings.Contains(e.lastMsg, "ddns") {
			e.lastMsg = "running"
		}
		_ = e.writeStatusLocked()
	}
	e.mu.Unlock()
	return err
}

func (e *Engine) triggerDDNSSyncLocked(ifaces map[string]InterfaceInfo, health map[string]EgressHealth) {
	if e.cfg == nil || !e.cfg.DDNS.Enabled || e.ddns == nil || e.ddnsInFlight == e.ddns {
		return
	}
	mgr := e.ddns
	e.ddnsInFlight = mgr
	e.lastDDNSSyn = time.Now()
	ifacesCopy := cloneInterfaceMap(ifaces)
	healthCopy := cloneHealthMap(health)

	go func() {
		dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := mgr.Reconcile(dctx, ifacesCopy, healthCopy)

		e.mu.Lock()
		defer e.mu.Unlock()
		if e.ddnsInFlight == mgr {
			e.ddnsInFlight = nil
		}
		if e.running && e.ddns == mgr {
			if err != nil {
				e.lastMsg = "reconciled (ddns error: " + err.Error() + ")"
			} else if strings.Contains(e.lastMsg, "ddns") {
				e.lastMsg = "running"
			}
			e.lastDDNSSyn = time.Now()
			_ = e.writeStatusLocked()
		}
	}()
}

func cloneInterfaceMap(src map[string]InterfaceInfo) map[string]InterfaceInfo {
	out := make(map[string]InterfaceInfo, len(src))
	for k, v := range src {
		v.IPv4Addrs = slices.Clone(v.IPv4Addrs)
		out[k] = v
	}
	return out
}

func cloneHealthMap(src map[string]EgressHealth) map[string]EgressHealth {
	out := make(map[string]EgressHealth, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// DDNSConfigView returns the current DDNS configuration with credentials masked
// plus the list of available egresses for building carrier-line bindings in the UI.
func (e *Engine) DDNSConfigView() DDNSConfigView {
	e.mu.Lock()
	cfg := e.cfg
	var ifaces map[string]InterfaceInfo
	if len(e.snap.Interfaces) > 0 {
		ifaces = make(map[string]InterfaceInfo, len(e.snap.Interfaces))
		for k, v := range e.snap.Interfaces {
			ifaces[k] = v
		}
	}
	e.mu.Unlock()

	view := DDNSConfigView{
		Provider:            "alidns",
		TTL:                 600,
		SyncIntervalSeconds: 30,
		Records:             []DDNSRecord{},
		AvailableEgresses:   []DDNSEgressOption{},
	}
	if cfg == nil {
		return view
	}

	view.Enabled = cfg.DDNS.Enabled
	if cfg.DDNS.Provider != "" {
		view.Provider = cfg.DDNS.Provider
	}
	view.Domain = cfg.DDNS.Domain
	if cfg.DDNS.TTL > 0 {
		view.TTL = cfg.DDNS.TTL
	}
	if cfg.DDNS.SyncIntervalSeconds > 0 {
		view.SyncIntervalSeconds = cfg.DDNS.SyncIntervalSeconds
	}
	view.AccessKeyIDRef = cfg.DDNS.AccessKeyIDRef
	view.AccessKeySecretRef = cfg.DDNS.AccessKeySecretRef

	if cfg.DDNS.AccessKeyIDRef != "" {
		if val, err := resolveSecretRef(cfg.DDNS.AccessKeyIDRef); err == nil {
			view.AccessKeyIDSet = true
			view.AccessKeyIDHint = maskSecret(val, true)
		}
	}
	if cfg.DDNS.AccessKeySecretRef != "" {
		if val, err := resolveSecretRef(cfg.DDNS.AccessKeySecretRef); err == nil {
			view.AccessKeySecretSet = true
			view.AccessKeySecretHint = maskSecret(val, false)
		}
	}

	for _, r := range cfg.DDNS.Records {
		view.Records = append(view.Records, DDNSRecord{
			RR:               r.RR,
			Line:             r.Line,
			Egress:           r.Egress,
			FallbackEgresses: slices.Clone(r.FallbackEgresses),
		})
	}
	for _, eg := range cfg.Egresses {
		var ip string
		if info, ok := ifaces[eg.ID]; ok {
			ip = info.PrimaryIPv4()
		}
		view.AvailableEgresses = append(view.AvailableEgresses, DDNSEgressOption{
			ID:        eg.ID,
			Interface: eg.Interface,
			Device:    eg.Device,
			Type:      eg.Type,
			DDNSLine:  eg.DDNSLine,
			IP:        ip,
		})
	}
	return view
}

// SaveDDNSConfig validates and persists DDNS settings (writing any pasted credentials to
// 0600 files under a 0700 secrets directory), hot-swaps the DDNS manager without disrupting
// data-plane routes/nftables, and optionally triggers an immediate sync.
func (e *Engine) SaveDDNSConfig(ctx context.Context, upd DDNSConfigUpdate) (DDNSConfigView, EngineStatus, string, error) {
	e.mu.Lock()
	cfg := e.cfg
	cfgPath := e.cfgPath
	ddnsCustom := e.ddnsCustom
	e.mu.Unlock()

	if cfg == nil {
		return DDNSConfigView{}, EngineStatus{}, "", fmt.Errorf("engine config is not initialized")
	}

	provider := strings.TrimSpace(upd.Provider)
	if provider == "" {
		provider = "alidns"
	}
	domain := strings.TrimSpace(upd.Domain)
	ttl := upd.TTL
	if ttl <= 0 {
		ttl = 600
	}
	syncInterval := upd.SyncIntervalSeconds
	if syncInterval <= 0 {
		syncInterval = 30
	}
	ak := strings.TrimSpace(upd.AccessKeyID)
	sk := strings.TrimSpace(upd.AccessKeySecret)

	records := make([]DDNSRecord, 0, len(upd.Records))
	for _, r := range upd.Records {
		rr := strings.TrimSpace(r.RR)
		line := strings.TrimSpace(r.Line)
		egress := strings.TrimSpace(r.Egress)
		var fbs []string
		seenFB := map[string]bool{}
		for _, fb := range r.FallbackEgresses {
			fb = strings.TrimSpace(fb)
			if fb == "" || fb == egress || seenFB[fb] {
				continue
			}
			seenFB[fb] = true
			fbs = append(fbs, fb)
		}
		records = append(records, DDNSRecord{
			RR:               rr,
			Line:             line,
			Egress:           egress,
			FallbackEgresses: fbs,
		})
	}

	secretsDir := "/etc/sdwan-unified/secrets"
	if cfgPath != "" {
		secretsDir = filepath.Join(filepath.Dir(cfgPath), "secrets")
	} else if cfg.Runtime.StateDir != "" {
		secretsDir = filepath.Join(cfg.Runtime.StateDir, "secrets")
	}

	nextDDNS := DDNSConfig{
		Enabled:             upd.Enabled,
		Provider:            provider,
		Domain:              domain,
		TTL:                 ttl,
		SyncIntervalSeconds: syncInterval,
		Endpoint:            cfg.DDNS.Endpoint,
		AccessKeyIDRef:      cfg.DDNS.AccessKeyIDRef,
		AccessKeySecretRef:  cfg.DDNS.AccessKeySecretRef,
		Records:             records,
	}
	if ak != "" {
		nextDDNS.AccessKeyIDRef = "file://" + filepath.Join(secretsDir, "alidns_access_key_id")
	}
	if sk != "" {
		nextDDNS.AccessKeySecretRef = "file://" + filepath.Join(secretsDir, "alidns_access_key_secret")
	}

	rawYAML, err := e.ReadConfigYAML()
	if err != nil {
		return DDNSConfigView{}, EngineStatus{}, "", fmt.Errorf("read current config: %w", err)
	}
	patchedYAML, err := patchDDNSInYAML(rawYAML, nextDDNS)
	if err != nil {
		return DDNSConfigView{}, EngineStatus{}, "", err
	}
	nextCfg, err := ParseYAML(patchedYAML)
	if err != nil {
		return DDNSConfigView{}, EngineStatus{}, "", err
	}

	if ak != "" || sk != "" {
		if err := os.MkdirAll(secretsDir, 0700); err != nil {
			return DDNSConfigView{}, EngineStatus{}, "", fmt.Errorf("create secrets dir: %w", err)
		}
		_ = os.Chmod(secretsDir, 0700)
		if ak != "" {
			akPath := filepath.Join(secretsDir, "alidns_access_key_id")
			if err := atomicWriteFile(akPath, []byte(ak+"\n"), 0600); err != nil {
				return DDNSConfigView{}, EngineStatus{}, "", fmt.Errorf("write access_key_id secret: %w", err)
			}
		}
		if sk != "" {
			skPath := filepath.Join(secretsDir, "alidns_access_key_secret")
			if err := atomicWriteFile(skPath, []byte(sk+"\n"), 0600); err != nil {
				return DDNSConfigView{}, EngineStatus{}, "", fmt.Errorf("write access_key_secret secret: %w", err)
			}
		}
	}

	nextMgr, err := NewDDNSManager(nextCfg, ddnsCustom)
	if err != nil {
		return DDNSConfigView{}, EngineStatus{}, "", err
	}

	if cfgPath != "" {
		if err := atomicWriteFile(cfgPath, patchedYAML, 0644); err != nil {
			return DDNSConfigView{}, EngineStatus{}, "", fmt.Errorf("write config: %w", err)
		}
	}

	e.mu.Lock()
	e.cfg.DDNS = nextCfg.DDNS
	e.ddns = nextMgr
	e.lastDDNSSyn = time.Time{}
	e.lastMsg = "ddns config updated"
	_ = e.writeStatusLocked()
	e.mu.Unlock()

	var syncErr string
	if upd.SyncNow && nextCfg.DDNS.Enabled {
		if err := e.SyncDDNS(ctx); err != nil {
			syncErr = err.Error()
		}
	}
	return e.DDNSConfigView(), e.Status(), syncErr, nil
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
	if e.wgFlows != nil {
		e.wgFlows.Stop()
	}
	if e.bandwidth != nil {
		e.bandwidth.Stop()
	}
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

// WGFlows returns metered WireGuard usage, top IP rankings, and per-flow records.
func (e *Engine) WGFlows(filter WGFlowFilter) WGFlowSnapshot {
	e.mu.Lock()
	wt := e.wgFlows
	e.mu.Unlock()
	if wt == nil {
		return WGFlowSnapshot{
			Mode:       "idle",
			Egresses:   []WGEgressUsage{},
			TopSources: []WGIPRank{},
			TopDests:   []WGIPRank{},
			Flows:      []WGFlowRecord{},
		}
	}
	return wt.Snapshot(filter)
}

// ClearWGFlows clears recorded WireGuard flow history and optionally resets metered counters.
func (e *Engine) ClearWGFlows(resetUsage bool, egressID string) WGFlowSnapshot {
	e.mu.Lock()
	wt := e.wgFlows
	e.mu.Unlock()
	if wt == nil {
		return WGFlowSnapshot{
			Mode:       "idle",
			Egresses:   []WGEgressUsage{},
			TopSources: []WGIPRank{},
			TopDests:   []WGIPRank{},
			Flows:      []WGFlowRecord{},
		}
	}
	return wt.Clear(resetUsage, egressID)
}

// BandwidthSnapshot returns real-time and recent per-egress interface throughput from /proc/net/dev.
func (e *Engine) BandwidthSnapshot() BandwidthSnapshot {
	e.mu.Lock()
	bm := e.bandwidth
	e.mu.Unlock()
	if bm == nil {
		return BandwidthSnapshot{
			IntervalSec:  int(bandwidthSampleInterval.Seconds()),
			WindowPoints: bandwidthMaxPoints,
			Egresses:     []BandwidthEgressSummary{},
			Points:       []BandwidthPoint{},
		}
	}
	return bm.Snapshot()
}

// AppMonitor returns active client/application visibility built from DNS cache + conntrack.
func (e *Engine) AppMonitor(filter AppMonitorFilter) AppMonitorSnapshot {
	e.mu.Lock()
	am := e.appMonitor
	e.mu.Unlock()
	if am == nil {
		return AppMonitorSnapshot{
			TopApps:    []AppRankEntry{},
			TopClients: []ClientRankEntry{},
			Flows:      []AppFlowItem{},
		}
	}
	return am.Snapshot(filter)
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

// ReadConfigYAML returns the raw YAML configuration from disk (or marshals the live config if no path is set).
func (e *Engine) ReadConfigYAML() ([]byte, error) {
	if e.cfgPath != "" {
		if b, err := os.ReadFile(e.cfgPath); err == nil {
			return b, nil
		}
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	if cfg == nil {
		return nil, fmt.Errorf("no active config")
	}
	return cfg.MarshalYAML()
}

// SaveAndReloadConfig validates rawYAML, persists it atomically to e.cfgPath (when set), and hot-reloads the engine.
func (e *Engine) SaveAndReloadConfig(ctx context.Context, rawYAML []byte) error {
	if _, err := ParseYAML(rawYAML); err != nil {
		return err
	}
	if e.cfgPath != "" {
		tmpPath := e.cfgPath + ".tmp"
		if err := os.WriteFile(tmpPath, rawYAML, 0644); err != nil {
			return fmt.Errorf("write temp config: %w", err)
		}
		if err := os.Rename(tmpPath, e.cfgPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("commit config: %w", err)
		}
	}
	return e.ReloadConfig(ctx, rawYAML)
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
	return discoverInterfacesFor(ctx, e.backend, e.cfg.Egresses)
}

func discoverInterfacesFor(ctx context.Context, backend NetBackend, egresses []Egress) (map[string]InterfaceInfo, map[string]bool, error) {
	devs, err := backend.ExistingDevices(ctx)
	if err != nil {
		devs = map[string]bool{}
	}
	out := make(map[string]InterfaceInfo, len(egresses))
	for _, eg := range egresses {
		info, err := backend.ResolveInterface(ctx, eg.Interface, eg.Device)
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
