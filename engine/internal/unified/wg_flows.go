package unified

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wgMaxHistory          = 5000
	wgMaxIPRankEntries    = 8000
	wgPersistInterval     = 15 * time.Minute
	wgProcRefreshInterval = 3 * time.Second
	wgSnapshotMinProcAge  = 1500 * time.Millisecond
)

// WGFlowRecord represents one tracked connection routed through a WireGuard egress.
// SrcIP/SrcPort record the original pre-NAT client endpoint from conntrack.
type WGFlowRecord struct {
	ID        uint64     `json:"id"`
	EgressID  string     `json:"egress_id"`
	Device    string     `json:"device"`
	Proto     string     `json:"proto"`
	SrcIP     string     `json:"src_ip"`
	SrcPort   uint16     `json:"src_port"`
	DstIP     string     `json:"dst_ip"`
	DstPort   uint16     `json:"dst_port"`
	TxBytes   uint64     `json:"tx_bytes"`
	RxBytes   uint64     `json:"rx_bytes"`
	TxPackets uint64     `json:"tx_packets"`
	RxPackets uint64     `json:"rx_packets"`
	State     string     `json:"state,omitempty"`
	Active    bool       `json:"active"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// WGEgressUsage tracks independent metered traffic counters for a single WireGuard egress.
type WGEgressUsage struct {
	EgressID     string    `json:"egress_id"`
	Device       string    `json:"device"`
	TunnelIP     string    `json:"tunnel_ip,omitempty"`
	ActiveFlows  int       `json:"active_flows"`
	TodayKey     string    `json:"today_key"`
	TodayTxBytes uint64    `json:"today_tx_bytes"`
	TodayRxBytes uint64    `json:"today_rx_bytes"`
	TodayFlows   uint64    `json:"today_flows"`
	MonthKey     string    `json:"month_key"`
	MonthTxBytes uint64    `json:"month_tx_bytes"`
	MonthRxBytes uint64    `json:"month_rx_bytes"`
	MonthFlows   uint64    `json:"month_flows"`
	TotalTxBytes uint64    `json:"total_tx_bytes"`
	TotalRxBytes uint64    `json:"total_rx_bytes"`
	TotalFlows   uint64    `json:"total_flows"`
	TxRateBps    float64   `json:"tx_rate_bps"`
	RxRateBps    float64   `json:"rx_rate_bps"`
	ResetAt      time.Time `json:"reset_at,omitempty"`
}

// WGIPRank aggregates traffic totals per source or destination IP address.
type WGIPRank struct {
	IP          string `json:"ip"`
	Flows       uint64 `json:"flows"`
	ActiveFlows int    `json:"active_flows"`
	TxBytes     uint64 `json:"tx_bytes"`
	RxBytes     uint64 `json:"rx_bytes"`
	TotalBytes  uint64 `json:"total_bytes"`
}

// WGFlowSummary summarizes aggregate WireGuard traffic across all WG egresses.
type WGFlowSummary struct {
	ActiveFlows   int     `json:"active_flows"`
	RecordedFlows int     `json:"recorded_flows"`
	TotalFlows    uint64  `json:"total_flows"`
	TxBytes       uint64  `json:"tx_bytes"`
	RxBytes       uint64  `json:"rx_bytes"`
	TodayTxBytes  uint64  `json:"today_tx_bytes"`
	TodayRxBytes  uint64  `json:"today_rx_bytes"`
	MonthTxBytes  uint64  `json:"month_tx_bytes"`
	MonthRxBytes  uint64  `json:"month_rx_bytes"`
	TxRateBps     float64 `json:"tx_rate_bps"`
	RxRateBps     float64 `json:"rx_rate_bps"`
}

// WGFlowSnapshot is the API response returned by GET /api/v1/wg/flows.
type WGFlowSnapshot struct {
	Enabled    bool            `json:"enabled"`
	Mode       string          `json:"mode"`
	TrackMask  string          `json:"track_mask,omitempty"`
	UpdatedAt  time.Time       `json:"updated_at"`
	Summary    WGFlowSummary   `json:"summary"`
	Egresses   []WGEgressUsage `json:"egresses"`
	TopSources []WGIPRank      `json:"top_sources"`
	TopDests   []WGIPRank      `json:"top_dests"`
	Flows      []WGFlowRecord  `json:"flows"`
}

// WGFlowFilter constrains the flows and IP rankings returned in a snapshot.
type WGFlowFilter struct {
	EgressID   string
	ActiveOnly bool
	Query      string
	Limit      int
}

// CTEntry is a normalized IPv4 conntrack event or snapshot row.
type CTEntry struct {
	Event      string // new | update | destroy | snapshot
	CTID       uint32
	Proto      string // tcp | udp | icmp | numeric
	OrigSrc    string
	OrigDst    string
	OrigSport  uint16
	OrigDport  uint16
	ReplySrc   string
	ReplyDst   string
	ReplySport uint16
	ReplyDport uint16
	TxPackets  uint64
	TxBytes    uint64
	RxPackets  uint64
	RxBytes    uint64
	Mark       uint32
	TCPState   string
}

type wgFlowKey struct {
	proto string
	srcIP string
	srcPt uint16
	dstIP string
	dstPt uint16
}

type wgActiveFlow struct {
	Rec         WGFlowRecord
	CTID        uint32
	acctTx      uint64
	acctRx      uint64
	acctTxPkts  uint64
	acctRxPkts  uint64
}

type wgEgressIPKey struct {
	egressID string
	ip       string
}

type wgIPTotals struct {
	flows   uint64
	txBytes uint64
	rxBytes uint64
}

type wgRateBaseline struct {
	tx uint64
	rx uint64
}

type persistedWGUsage struct {
	Version int                       `json:"version"`
	SavedAt time.Time                 `json:"saved_at"`
	Egress  map[string]*WGEgressUsage `json:"egress"`
}

// WGFlowTracker tracks per-connection WireGuard egress traffic in memory and persists
// per-egress daily/monthly/total metered usage without high-frequency flash writes.
type WGFlowTracker struct {
	mu           sync.Mutex
	spec         WGTrackSpec
	mode         string
	usagePath    string
	dirty        bool
	nextID       uint64
	nowFn        func() time.Time
	active       map[wgFlowKey]*wgActiveFlow
	closed       []WGFlowRecord
	usage        map[string]*WGEgressUsage
	srcTotals    map[wgEgressIPKey]*wgIPTotals
	dstTotals    map[wgEgressIPKey]*wgIPTotals
	ratePrev     map[string]wgRateBaseline
	lastRateAt   time.Time
	lastProcSync time.Time

	loopMu sync.Mutex
	cancel context.CancelFunc
	doneCh chan struct{}
}

// NewWGFlowTracker constructs a WGFlowTracker for cfg and loads persisted usage counters if present.
func NewWGFlowTracker(cfg *Config) *WGFlowTracker {
	return newWGFlowTrackerWithClock(cfg, time.Now)
}

func newWGFlowTrackerWithClock(cfg *Config, nowFn func() time.Time) *WGFlowTracker {
	if nowFn == nil {
		nowFn = time.Now
	}
	t := &WGFlowTracker{
		mode:      "idle",
		nowFn:     nowFn,
		active:    make(map[wgFlowKey]*wgActiveFlow),
		usage:     make(map[string]*WGEgressUsage),
		srcTotals: make(map[wgEgressIPKey]*wgIPTotals),
		dstTotals: make(map[wgEgressIPKey]*wgIPTotals),
		ratePrev:  make(map[string]wgRateBaseline),
	}
	if cfg != nil && cfg.Runtime.DataDir != "" {
		t.usagePath = filepath.Join(filepath.Dir(cfg.Runtime.DataDir), "wg-usage.json")
	}
	t.loadUsageLocked()
	t.UpdateConfig(cfg, RuntimeSnapshot{})
	return t
}

// UpdateConfig refreshes WireGuard egress slot mapping and metered usage entries.
func (t *WGFlowTracker) UpdateConfig(cfg *Config, snap RuntimeSnapshot) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if cfg != nil && cfg.Runtime.DataDir != "" {
		newPath := filepath.Join(filepath.Dir(cfg.Runtime.DataDir), "wg-usage.json")
		if newPath != t.usagePath {
			t.usagePath = newPath
			t.loadUsageLocked()
		}
	}

	t.spec = ComputeWGTrackSpec(cfg, snap)
	now := t.nowFn()
	today := now.Format("2006-01-02")
	month := now.Format("2006-01")

	for _, slot := range t.spec.Slots {
		u, ok := t.usage[slot.EgressID]
		if !ok {
			u = &WGEgressUsage{
				EgressID: slot.EgressID,
				TodayKey: today,
				MonthKey: month,
				ResetAt:  now,
			}
			t.usage[slot.EgressID] = u
		}
		if slot.Device != "" {
			u.Device = slot.Device
		}
		if len(slot.TunnelIPs) > 0 {
			u.TunnelIP = slot.TunnelIPs[0]
		}
		rolloverUsageLocked(u, now)
	}
}

// Start begins background netlink/conntrack collection and periodic usage persistence.
func (t *WGFlowTracker) Start() {
	t.loopMu.Lock()
	defer t.loopMu.Unlock()
	if t.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.cancel = cancel
	t.doneCh = done
	go func() {
		defer close(done)
		t.startPlatformLoops(ctx)
	}()
}

// Stop terminates background collection and flushes dirty usage counters to disk.
func (t *WGFlowTracker) Stop() {
	t.loopMu.Lock()
	cancel := t.cancel
	done := t.doneCh
	t.cancel = nil
	t.doneCh = nil
	t.loopMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}

	t.mu.Lock()
	t.flushUsageLocked()
	t.mu.Unlock()
}

// IngestEvent processes a single conntrack event (new, update, or destroy).
func (t *WGFlowTracker) IngestEvent(entry CTEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ingestEventLocked(entry, t.nowFn())
}

// IngestSnapshot reconciles active flows against a full conntrack snapshot.
func (t *WGFlowTracker) IngestSnapshot(entries []CTEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFn()
	seen := make(map[wgFlowKey]bool, len(entries))
	for _, entry := range entries {
		slot, ok := t.matchEgressLocked(entry)
		if !ok {
			continue
		}
		key := makeFlowKey(entry)
		seen[key] = true
		t.upsertActiveLocked(slot, key, entry, now)
	}

	for key, af := range t.active {
		if seen[key] {
			continue
		}
		// Keep very recent netlink-created flows briefly in case /proc read raced slightly ahead.
		if now.Sub(af.Rec.FirstSeen) < 2*time.Second {
			continue
		}
		t.finalizeActiveLocked(key, af, now)
	}
	t.lastProcSync = now
	t.sampleRatesLocked(now)
}

// Snapshot returns metered usage, top IP rankings, and filtered per-flow records.
func (t *WGFlowTracker) Snapshot(filter WGFlowFilter) WGFlowSnapshot {
	t.maybeRefreshProc()

	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFn()
	t.sampleRatesLocked(now)

	activeCounts := make(map[string]int)
	for _, af := range t.active {
		activeCounts[af.Rec.EgressID]++
	}

	egresses := make([]WGEgressUsage, 0, len(t.spec.Slots))
	var summary WGFlowSummary
	for _, slot := range t.spec.Slots {
		u := t.ensureUsageLocked(slot, now)
		rolloverUsageLocked(u, now)
		cp := *u
		cp.ActiveFlows = activeCounts[slot.EgressID]
		egresses = append(egresses, cp)

		summary.ActiveFlows += cp.ActiveFlows
		summary.TotalFlows += cp.TotalFlows
		summary.TxBytes += cp.TotalTxBytes
		summary.RxBytes += cp.TotalRxBytes
		summary.TodayTxBytes += cp.TodayTxBytes
		summary.TodayRxBytes += cp.TodayRxBytes
		summary.MonthTxBytes += cp.MonthTxBytes
		summary.MonthRxBytes += cp.MonthRxBytes
		summary.TxRateBps += cp.TxRateBps
		summary.RxRateBps += cp.RxRateBps
	}

	query := strings.ToLower(strings.TrimSpace(filter.Query))
	flows := make([]WGFlowRecord, 0, len(t.active)+len(t.closed))
	for _, af := range t.active {
		if matchesFlowFilter(af.Rec, filter.EgressID, filter.ActiveOnly, query) {
			flows = append(flows, af.Rec)
		}
	}
	if !filter.ActiveOnly {
		for _, rec := range t.closed {
			if matchesFlowFilter(rec, filter.EgressID, false, query) {
				flows = append(flows, rec)
			}
		}
	}
	slices.SortStableFunc(flows, func(a, b WGFlowRecord) int {
		if a.Active != b.Active {
			if a.Active {
				return -1
			}
			return 1
		}
		if c := b.LastSeen.Compare(a.LastSeen); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})

	summary.RecordedFlows = len(t.active) + len(t.closed)
	limit := filter.Limit
	if limit <= 0 {
		limit = 500
	}
	if limit > wgMaxHistory {
		limit = wgMaxHistory
	}
	if len(flows) > limit {
		flows = flows[:limit]
	}

	maskStr := ""
	if t.spec.Mask != 0 {
		maskStr = "0x" + strconv.FormatUint(uint64(t.spec.Mask), 16)
	}

	return WGFlowSnapshot{
		Enabled:    len(t.spec.Slots) > 0 && t.spec.Mask != 0,
		Mode:       t.mode,
		TrackMask:  maskStr,
		UpdatedAt:  now.UTC(),
		Summary:    summary,
		Egresses:   egresses,
		TopSources: buildIPRanks(t.srcTotals, t.active, filter.EgressID, true, 50),
		TopDests:   buildIPRanks(t.dstTotals, t.active, filter.EgressID, false, 50),
		Flows:      flows,
	}
}

// Clear clears recorded flow history and IP rankings (preserving active connections).
// When resetUsage is true, it also resets persistent metered counters and writes to disk.
func (t *WGFlowTracker) Clear(resetUsage bool, egressID string) WGFlowSnapshot {
	t.mu.Lock()
	now := t.nowFn()
	if egressID == "" {
		t.closed = nil
		t.srcTotals = make(map[wgEgressIPKey]*wgIPTotals)
		t.dstTotals = make(map[wgEgressIPKey]*wgIPTotals)
	} else {
		kept := t.closed[:0]
		for _, rec := range t.closed {
			if rec.EgressID != egressID {
				kept = append(kept, rec)
			}
		}
		t.closed = kept
		for k := range t.srcTotals {
			if k.egressID == egressID {
				delete(t.srcTotals, k)
			}
		}
		for k := range t.dstTotals {
			if k.egressID == egressID {
				delete(t.dstTotals, k)
			}
		}
	}

	// Re-seed rankings from active flows so rankings remain consistent with live flows.
	for _, af := range t.active {
		if egressID != "" && af.Rec.EgressID != egressID {
			continue
		}
		addIPTotalsLocked(t.srcTotals, af.Rec.EgressID, af.Rec.SrcIP, 1, af.Rec.TxBytes, af.Rec.RxBytes)
		addIPTotalsLocked(t.dstTotals, af.Rec.EgressID, af.Rec.DstIP, 1, af.Rec.TxBytes, af.Rec.RxBytes)
	}

	if resetUsage {
		today := now.Format("2006-01-02")
		month := now.Format("2006-01")
		for id, u := range t.usage {
			if egressID != "" && id != egressID {
				continue
			}
			u.TodayKey = today
			u.TodayTxBytes = 0
			u.TodayRxBytes = 0
			u.TodayFlows = 0
			u.MonthKey = month
			u.MonthTxBytes = 0
			u.MonthRxBytes = 0
			u.MonthFlows = 0
			u.TotalTxBytes = 0
			u.TotalRxBytes = 0
			u.TotalFlows = 0
			u.TxRateBps = 0
			u.RxRateBps = 0
			u.ResetAt = now
			t.ratePrev[id] = wgRateBaseline{}
		}
		t.dirty = true
		t.flushUsageLocked()
	}
	t.mu.Unlock()
	return t.Snapshot(WGFlowFilter{EgressID: egressID})
}

func (t *WGFlowTracker) ingestEventLocked(entry CTEntry, now time.Time) {
	if entry.OrigSrc == "" || entry.OrigDst == "" || entry.Proto == "" {
		return
	}
	key := makeFlowKey(entry)

	if entry.Event == "destroy" {
		if af, ok := t.active[key]; ok {
			t.applyFlowCountersLocked(af, entry, now)
			t.finalizeActiveLocked(key, af, now)
			return
		}
		if entry.CTID != 0 {
			for k, af := range t.active {
				if af.CTID == entry.CTID {
					t.applyFlowCountersLocked(af, entry, now)
					t.finalizeActiveLocked(k, af, now)
					return
				}
			}
		}
		slot, ok := t.matchEgressLocked(entry)
		if !ok {
			return
		}
		t.nextID++
		rec := WGFlowRecord{
			ID:        t.nextID,
			EgressID:  slot.EgressID,
			Device:    slot.Device,
			Proto:     entry.Proto,
			SrcIP:     entry.OrigSrc,
			SrcPort:   entry.OrigSport,
			DstIP:     entry.OrigDst,
			DstPort:   entry.OrigDport,
			TxBytes:   entry.TxBytes,
			RxBytes:   entry.RxBytes,
			TxPackets: entry.TxPackets,
			RxPackets: entry.RxPackets,
			State:     entry.TCPState,
			Active:    false,
			FirstSeen: now,
			LastSeen:  now,
			EndedAt:   &now,
		}
		u := t.ensureUsageLocked(slot, now)
		applyUsageDeltaLocked(u, 1, entry.TxBytes, entry.RxBytes, now)
		t.dirty = true
		addIPTotalsLocked(t.srcTotals, slot.EgressID, rec.SrcIP, 1, entry.TxBytes, entry.RxBytes)
		addIPTotalsLocked(t.dstTotals, slot.EgressID, rec.DstIP, 1, entry.TxBytes, entry.RxBytes)
		t.appendClosedLocked(rec)
		return
	}

	slot, ok := t.matchEgressLocked(entry)
	if !ok {
		return
	}
	t.upsertActiveLocked(slot, key, entry, now)
}

func (t *WGFlowTracker) upsertActiveLocked(slot WGTrackSlot, key wgFlowKey, entry CTEntry, now time.Time) {
	if existing, ok := t.active[key]; ok {
		ctidReplaced := existing.CTID != 0 && entry.CTID != 0 && existing.CTID != entry.CTID
		counterReset := (entry.TxBytes > 0 && entry.TxBytes < existing.acctTx) || (entry.RxBytes > 0 && entry.RxBytes < existing.acctRx)
		if ctidReplaced || counterReset {
			t.finalizeActiveLocked(key, existing, now)
		} else {
			if entry.CTID != 0 && existing.CTID == 0 {
				existing.CTID = entry.CTID
			}
			t.applyFlowCountersLocked(existing, entry, now)
			return
		}
	}

	t.nextID++
	af := &wgActiveFlow{
		Rec: WGFlowRecord{
			ID:        t.nextID,
			EgressID:  slot.EgressID,
			Device:    slot.Device,
			Proto:     entry.Proto,
			SrcIP:     entry.OrigSrc,
			SrcPort:   entry.OrigSport,
			DstIP:     entry.OrigDst,
			DstPort:   entry.OrigDport,
			TxBytes:   entry.TxBytes,
			RxBytes:   entry.RxBytes,
			TxPackets: entry.TxPackets,
			RxPackets: entry.RxPackets,
			State:     entry.TCPState,
			Active:    true,
			FirstSeen: now,
			LastSeen:  now,
		},
		CTID:       entry.CTID,
		acctTx:     entry.TxBytes,
		acctRx:     entry.RxBytes,
		acctTxPkts: entry.TxPackets,
		acctRxPkts: entry.RxPackets,
	}
	t.active[key] = af

	u := t.ensureUsageLocked(slot, now)
	applyUsageDeltaLocked(u, 1, entry.TxBytes, entry.RxBytes, now)
	t.dirty = true
	addIPTotalsLocked(t.srcTotals, slot.EgressID, af.Rec.SrcIP, 1, entry.TxBytes, entry.RxBytes)
	addIPTotalsLocked(t.dstTotals, slot.EgressID, af.Rec.DstIP, 1, entry.TxBytes, entry.RxBytes)
}

func (t *WGFlowTracker) applyFlowCountersLocked(af *wgActiveFlow, entry CTEntry, now time.Time) {
	var dTx, dRx uint64
	if entry.TxBytes > af.acctTx {
		dTx = entry.TxBytes - af.acctTx
		af.acctTx = entry.TxBytes
		af.Rec.TxBytes = entry.TxBytes
	}
	if entry.RxBytes > af.acctRx {
		dRx = entry.RxBytes - af.acctRx
		af.acctRx = entry.RxBytes
		af.Rec.RxBytes = entry.RxBytes
	}
	if entry.TxPackets > af.acctTxPkts {
		af.acctTxPkts = entry.TxPackets
		af.Rec.TxPackets = entry.TxPackets
	}
	if entry.RxPackets > af.acctRxPkts {
		af.acctRxPkts = entry.RxPackets
		af.Rec.RxPackets = entry.RxPackets
	}
	if entry.TCPState != "" {
		af.Rec.State = entry.TCPState
	}
	if dTx > 0 || dRx > 0 || entry.Event == "new" || entry.Event == "update" {
		af.Rec.LastSeen = now
	}
	if dTx > 0 || dRx > 0 {
		u := t.ensureUsageLocked(WGTrackSlot{EgressID: af.Rec.EgressID, Device: af.Rec.Device}, now)
		applyUsageDeltaLocked(u, 0, dTx, dRx, now)
		t.dirty = true
		addIPTotalsLocked(t.srcTotals, af.Rec.EgressID, af.Rec.SrcIP, 0, dTx, dRx)
		addIPTotalsLocked(t.dstTotals, af.Rec.EgressID, af.Rec.DstIP, 0, dTx, dRx)
	}
}

func (t *WGFlowTracker) finalizeActiveLocked(key wgFlowKey, af *wgActiveFlow, now time.Time) {
	delete(t.active, key)
	rec := af.Rec
	rec.Active = false
	ended := now
	rec.EndedAt = &ended
	if rec.LastSeen.Before(ended) {
		rec.LastSeen = ended
	}
	t.appendClosedLocked(rec)
}

func (t *WGFlowTracker) appendClosedLocked(rec WGFlowRecord) {
	t.closed = append(t.closed, rec)
	if len(t.closed) >= wgMaxHistory*2 {
		copy(t.closed, t.closed[len(t.closed)-wgMaxHistory:])
		t.closed = t.closed[:wgMaxHistory]
	}
}

func (t *WGFlowTracker) matchEgressLocked(entry CTEntry) (WGTrackSlot, bool) {
	if t.spec.Mask != 0 && (entry.Mark&t.spec.Mask) != 0 {
		slotNum := (entry.Mark & t.spec.Mask) >> t.spec.Shift
		if slot, ok := t.spec.BySlot[slotNum]; ok {
			return slot, true
		}
	}
	if entry.ReplyDst != "" && entry.OrigSrc != "" && entry.OrigSrc != entry.ReplyDst {
		if slot, ok := t.spec.ByTunnelIP[entry.ReplyDst]; ok {
			return slot, true
		}
	}
	return WGTrackSlot{}, false
}

func (t *WGFlowTracker) ensureUsageLocked(slot WGTrackSlot, now time.Time) *WGEgressUsage {
	u, ok := t.usage[slot.EgressID]
	if !ok {
		u = &WGEgressUsage{
			EgressID: slot.EgressID,
			Device:   slot.Device,
			TodayKey: now.Format("2006-01-02"),
			MonthKey: now.Format("2006-01"),
			ResetAt:  now,
		}
		t.usage[slot.EgressID] = u
	}
	return u
}

func (t *WGFlowTracker) sampleRatesLocked(now time.Time) {
	if t.lastRateAt.IsZero() {
		t.lastRateAt = now
		for id, u := range t.usage {
			t.ratePrev[id] = wgRateBaseline{tx: u.TotalTxBytes, rx: u.TotalRxBytes}
		}
		return
	}
	dt := now.Sub(t.lastRateAt).Seconds()
	if dt < 1.0 {
		return
	}
	for id, u := range t.usage {
		prev := t.ratePrev[id]
		var dTx, dRx uint64
		if u.TotalTxBytes >= prev.tx {
			dTx = u.TotalTxBytes - prev.tx
		}
		if u.TotalRxBytes >= prev.rx {
			dRx = u.TotalRxBytes - prev.rx
		}
		u.TxRateBps = float64(dTx) / dt
		u.RxRateBps = float64(dRx) / dt
		t.ratePrev[id] = wgRateBaseline{tx: u.TotalTxBytes, rx: u.TotalRxBytes}
	}
	t.lastRateAt = now
}

func (t *WGFlowTracker) loadUsageLocked() {
	if t.usagePath == "" {
		return
	}
	raw, err := os.ReadFile(t.usagePath)
	if err != nil {
		return
	}
	var doc persistedWGUsage
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Egress == nil {
		return
	}
	for id, u := range doc.Egress {
		if u == nil {
			continue
		}
		u.EgressID = id
		u.ActiveFlows = 0
		u.TxRateBps = 0
		u.RxRateBps = 0
		t.usage[id] = u
	}
}

func (t *WGFlowTracker) flushUsageLocked() {
	if !t.dirty || t.usagePath == "" {
		return
	}
	doc := persistedWGUsage{
		Version: 1,
		SavedAt: t.nowFn().UTC(),
		Egress:  make(map[string]*WGEgressUsage, len(t.usage)),
	}
	for id, u := range t.usage {
		cp := *u
		cp.ActiveFlows = 0
		cp.TxRateBps = 0
		cp.RxRateBps = 0
		doc.Egress[id] = &cp
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return
	}
	if err := atomicWriteFile(t.usagePath, append(raw, '\n'), 0644); err == nil {
		t.dirty = false
	}
}

func rolloverUsageLocked(u *WGEgressUsage, now time.Time) {
	today := now.Format("2006-01-02")
	month := now.Format("2006-01")
	if u.TodayKey != today {
		u.TodayKey = today
		u.TodayTxBytes = 0
		u.TodayRxBytes = 0
		u.TodayFlows = 0
	}
	if u.MonthKey != month {
		u.MonthKey = month
		u.MonthTxBytes = 0
		u.MonthRxBytes = 0
		u.MonthFlows = 0
	}
}

func applyUsageDeltaLocked(u *WGEgressUsage, flows, txBytes, rxBytes uint64, now time.Time) {
	rolloverUsageLocked(u, now)
	u.TodayFlows += flows
	u.TodayTxBytes += txBytes
	u.TodayRxBytes += rxBytes
	u.MonthFlows += flows
	u.MonthTxBytes += txBytes
	u.MonthRxBytes += rxBytes
	u.TotalFlows += flows
	u.TotalTxBytes += txBytes
	u.TotalRxBytes += rxBytes
}

func addIPTotalsLocked(m map[wgEgressIPKey]*wgIPTotals, egressID, ip string, flows, tx, rx uint64) {
	if ip == "" {
		return
	}
	k := wgEgressIPKey{egressID: egressID, ip: ip}
	tot, ok := m[k]
	if !ok {
		if len(m) >= wgMaxIPRankEntries {
			pruneSmallestIPTotals(m, wgMaxIPRankEntries/2)
		}
		tot = &wgIPTotals{}
		m[k] = tot
	}
	tot.flows += flows
	tot.txBytes += tx
	tot.rxBytes += rx
}

func pruneSmallestIPTotals(m map[wgEgressIPKey]*wgIPTotals, keep int) {
	type row struct {
		key wgEgressIPKey
		tot uint64
	}
	rows := make([]row, 0, len(m))
	for k, v := range m {
		rows = append(rows, row{key: k, tot: v.txBytes + v.rxBytes})
	}
	slices.SortFunc(rows, func(a, b row) int {
		return cmp.Compare(b.tot, a.tot)
	})
	for i := keep; i < len(rows); i++ {
		delete(m, rows[i].key)
	}
}

func buildIPRanks(m map[wgEgressIPKey]*wgIPTotals, active map[wgFlowKey]*wgActiveFlow, egressID string, bySrc bool, limit int) []WGIPRank {
	agg := make(map[string]*WGIPRank)
	for k, v := range m {
		if egressID != "" && k.egressID != egressID {
			continue
		}
		r, ok := agg[k.ip]
		if !ok {
			r = &WGIPRank{IP: k.ip}
			agg[k.ip] = r
		}
		r.Flows += v.flows
		r.TxBytes += v.txBytes
		r.RxBytes += v.rxBytes
		r.TotalBytes += v.txBytes + v.rxBytes
	}
	for _, af := range active {
		if egressID != "" && af.Rec.EgressID != egressID {
			continue
		}
		ip := af.Rec.DstIP
		if bySrc {
			ip = af.Rec.SrcIP
		}
		if r, ok := agg[ip]; ok {
			r.ActiveFlows++
		}
	}
	out := make([]WGIPRank, 0, len(agg))
	for _, r := range agg {
		out = append(out, *r)
	}
	slices.SortStableFunc(out, func(a, b WGIPRank) int {
		if c := cmp.Compare(b.TotalBytes, a.TotalBytes); c != 0 {
			return c
		}
		return cmp.Compare(a.IP, b.IP)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func makeFlowKey(e CTEntry) wgFlowKey {
	return wgFlowKey{
		proto: e.Proto,
		srcIP: e.OrigSrc,
		srcPt: e.OrigSport,
		dstIP: e.OrigDst,
		dstPt: e.OrigDport,
	}
}

func matchesFlowFilter(r WGFlowRecord, egressID string, activeOnly bool, query string) bool {
	if egressID != "" && r.EgressID != egressID {
		return false
	}
	if activeOnly && !r.Active {
		return false
	}
	if query == "" {
		return true
	}
	return strings.Contains(strings.ToLower(r.SrcIP), query) ||
		strings.Contains(strings.ToLower(r.DstIP), query) ||
		strings.Contains(strconv.Itoa(int(r.SrcPort)), query) ||
		strings.Contains(strconv.Itoa(int(r.DstPort)), query) ||
		strings.Contains(strings.ToLower(r.Proto), query) ||
		strings.Contains(strings.ToLower(r.EgressID), query) ||
		strings.Contains(strings.ToLower(r.State), query)
}

// ParseProcConntrack parses all IPv4 entries from a /proc/net/nf_conntrack reader.
func ParseProcConntrack(r io.Reader) []CTEntry {
	var out []CTEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for sc.Scan() {
		if entry, ok := ParseProcConntrackLine(sc.Text()); ok {
			out = append(out, entry)
		}
	}
	return out
}

// ParseProcConntrackLine parses one line from /proc/net/nf_conntrack.
func ParseProcConntrackLine(line string) (CTEntry, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 6 || fields[0] != "ipv4" {
		return CTEntry{}, false
	}
	entry := CTEntry{
		Event: "snapshot",
		Proto: strings.ToLower(fields[2]),
	}
	idx := 4
	if idx < len(fields) {
		if _, err := strconv.Atoi(fields[idx]); err == nil {
			idx++
		}
	}
	// TCP lines include an uppercase state token after timeout seconds.
	if idx < len(fields) && !strings.Contains(fields[idx], "=") && !strings.HasPrefix(fields[idx], "[") {
		entry.TCPState = fields[idx]
		idx++
	}

	seenOrigSrc := false
	inReply := false
	for ; idx < len(fields); idx++ {
		tok := fields[idx]
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "src":
			if !seenOrigSrc {
				seenOrigSrc = true
				entry.OrigSrc = v
			} else {
				inReply = true
				entry.ReplySrc = v
			}
		case "dst":
			if inReply {
				entry.ReplyDst = v
			} else {
				entry.OrigDst = v
			}
		case "sport":
			if p, err := strconv.ParseUint(v, 10, 16); err == nil {
				if inReply {
					entry.ReplySport = uint16(p)
				} else {
					entry.OrigSport = uint16(p)
				}
			}
		case "dport":
			if p, err := strconv.ParseUint(v, 10, 16); err == nil {
				if inReply {
					entry.ReplyDport = uint16(p)
				} else {
					entry.OrigDport = uint16(p)
				}
			}
		case "packets":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				if inReply {
					entry.RxPackets = n
				} else {
					entry.TxPackets = n
				}
			}
		case "bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				if inReply {
					entry.RxBytes = n
				} else {
					entry.TxBytes = n
				}
			}
		case "mark":
			if m, err := strconv.ParseUint(v, 10, 32); err == nil {
				entry.Mark = uint32(m)
			}
		}
	}

	if entry.OrigSrc == "" || entry.OrigDst == "" || entry.Proto == "" {
		return CTEntry{}, false
	}
	return entry, true
}

// ParseCTNetlinkMsg decodes one NETLINK_NETFILTER nf_conntrack_netlink message payload.
func ParseCTNetlinkMsg(msgType uint16, payload []byte) (CTEntry, bool) {
	const (
		nfnlSubsysCTNetlink = 1
		ipctnlMsgCTNew      = 0
		ipctnlMsgCTDelete   = 2
		afInet              = 2
	)
	subsys := msgType >> 8
	op := msgType & 0xff
	if subsys != nfnlSubsysCTNetlink || (op != ipctnlMsgCTNew && op != ipctnlMsgCTDelete) {
		return CTEntry{}, false
	}
	if len(payload) < 4 || payload[0] != afInet {
		return CTEntry{}, false
	}

	entry := CTEntry{Event: "new"}
	if op == ipctnlMsgCTDelete {
		entry.Event = "destroy"
	}

	var origProto, replyProto string
	walkNLAttrs(payload[4:], func(typ uint16, val []byte) {
		switch typ {
		case 1: // CTA_TUPLE_ORIG
			entry.OrigSrc, entry.OrigDst, entry.OrigSport, entry.OrigDport, origProto = parseCTTuple(val)
		case 2: // CTA_TUPLE_REPLY
			entry.ReplySrc, entry.ReplyDst, entry.ReplySport, entry.ReplyDport, replyProto = parseCTTuple(val)
		case 4: // CTA_PROTOINFO
			walkNLAttrs(val, func(pt uint16, pv []byte) {
				if pt == 1 { // CTA_PROTOINFO_TCP
					walkNLAttrs(pv, func(tt uint16, tv []byte) {
						if tt == 1 && len(tv) >= 1 { // CTA_PROTOINFO_TCP_STATE
							entry.TCPState = tcpStateName(tv[0])
						}
					})
				}
			})
		case 8: // CTA_MARK
			if len(val) == 4 {
				entry.Mark = binary.BigEndian.Uint32(val)
			}
		case 9: // CTA_COUNTERS_ORIG
			entry.TxPackets, entry.TxBytes = parseCTCounters(val)
		case 10: // CTA_COUNTERS_REPLY
			entry.RxPackets, entry.RxBytes = parseCTCounters(val)
		case 12: // CTA_ID
			if len(val) == 4 {
				entry.CTID = binary.BigEndian.Uint32(val)
			}
		}
	})

	entry.Proto = origProto
	if entry.Proto == "" {
		entry.Proto = replyProto
	}
	if entry.OrigSrc == "" || entry.OrigDst == "" || entry.Proto == "" {
		return CTEntry{}, false
	}
	return entry, true
}

func walkNLAttrs(b []byte, fn func(typ uint16, val []byte)) {
	for len(b) >= 4 {
		nlaLen := int(binary.NativeEndian.Uint16(b[0:2]))
		nlaType := binary.NativeEndian.Uint16(b[2:4]) & 0x3fff
		if nlaLen < 4 || nlaLen > len(b) {
			break
		}
		fn(nlaType, b[4:nlaLen])
		aligned := (nlaLen + 3) &^ 3
		if aligned > len(b) {
			break
		}
		b = b[aligned:]
	}
}

func parseCTTuple(b []byte) (src, dst string, sport, dport uint16, proto string) {
	walkNLAttrs(b, func(typ uint16, val []byte) {
		switch typ {
		case 1: // CTA_TUPLE_IP
			walkNLAttrs(val, func(it uint16, iv []byte) {
				switch it {
				case 1: // CTA_IP_V4_SRC
					if len(iv) == 4 {
						src = netip.AddrFrom4([4]byte(iv)).String()
					}
				case 2: // CTA_IP_V4_DST
					if len(iv) == 4 {
						dst = netip.AddrFrom4([4]byte(iv)).String()
					}
				}
			})
		case 2: // CTA_TUPLE_PROTO
			walkNLAttrs(val, func(pt uint16, pv []byte) {
				switch pt {
				case 1: // CTA_PROTO_NUM
					if len(pv) >= 1 {
						proto = protoNumberName(pv[0])
					}
				case 2: // CTA_PROTO_SRC_PORT
					if len(pv) == 2 {
						sport = binary.BigEndian.Uint16(pv)
					}
				case 3: // CTA_PROTO_DST_PORT
					if len(pv) == 2 {
						dport = binary.BigEndian.Uint16(pv)
					}
				}
			})
		}
	})
	return src, dst, sport, dport, proto
}

func parseCTCounters(b []byte) (packets, bytes uint64) {
	walkNLAttrs(b, func(typ uint16, val []byte) {
		switch typ {
		case 1: // CTA_COUNTERS_PACKETS
			if len(val) == 8 {
				packets = binary.BigEndian.Uint64(val)
			}
		case 2: // CTA_COUNTERS_BYTES
			if len(val) == 8 {
				bytes = binary.BigEndian.Uint64(val)
			}
		case 3: // CTA_COUNTERS32_PACKETS
			if len(val) == 4 && packets == 0 {
				packets = uint64(binary.BigEndian.Uint32(val))
			}
		case 4: // CTA_COUNTERS32_BYTES
			if len(val) == 4 && bytes == 0 {
				bytes = uint64(binary.BigEndian.Uint32(val))
			}
		}
	})
	return packets, bytes
}

func protoNumberName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	default:
		return strconv.Itoa(int(p))
	}
}

func tcpStateName(s uint8) string {
	switch s {
	case 1:
		return "SYN_SENT"
	case 2:
		return "SYN_RECV"
	case 3:
		return "ESTABLISHED"
	case 4:
		return "FIN_WAIT"
	case 5:
		return "CLOSE_WAIT"
	case 6:
		return "LAST_ACK"
	case 7:
		return "TIME_WAIT"
	case 8:
		return "CLOSE"
	case 9:
		return "SYN_SENT2"
	default:
		return ""
	}
}
