package unified

import (
	"bufio"
	"cmp"
	"context"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	bandwidthSampleInterval = 2 * time.Second
	bandwidthMaxPoints      = 120 // 4 minutes @ 2s
	appFlowMinRefreshAge    = 2 * time.Second
	defaultAppFlowLimit     = 120
	maxAppFlowLimit         = 500
)

// EgressRatePoint holds rx/tx byte-per-second samples for one egress at a timestamp.
type EgressRatePoint struct {
	RxBps float64 `json:"rx_bps"`
	TxBps float64 `json:"tx_bps"`
}

// BandwidthPoint is one timestamped sample across all monitored egresses.
type BandwidthPoint struct {
	TS       int64                      `json:"ts"` // unix milliseconds
	Egresses map[string]EgressRatePoint `json:"egresses"`
	TotalRx  float64                    `json:"total_rx_bps"`
	TotalTx  float64                    `json:"total_tx_bps"`
}

// BandwidthEgressSummary summarizes live and peak rates for one egress interface.
type BandwidthEgressSummary struct {
	ID        string  `json:"id"`
	Device    string  `json:"device"`
	RxBps     float64 `json:"rx_bps"`
	TxBps     float64 `json:"tx_bps"`
	PeakRxBps float64 `json:"peak_rx_bps"`
	PeakTxBps float64 `json:"peak_tx_bps"`
}

// BandwidthSnapshot is returned by GET /api/v1/monitor/bandwidth.
type BandwidthSnapshot struct {
	IntervalSec  int                      `json:"interval_sec"`
	WindowPoints int                      `json:"window_points"`
	UpdatedAt    time.Time                `json:"updated_at"`
	Egresses     []BandwidthEgressSummary `json:"egresses"`
	TotalRxBps   float64                  `json:"total_rx_bps"`
	TotalTxBps   float64                  `json:"total_tx_bps"`
	PeakRxBps    float64                  `json:"peak_rx_bps"`
	PeakTxBps    float64                  `json:"peak_tx_bps"`
	Points       []BandwidthPoint         `json:"points"`
}

type bwPrevCounter struct {
	rxBytes uint64
	txBytes uint64
	at      time.Time
}

// ParseProcNetDev parses /proc/net/dev and returns dev -> [rxBytes, txBytes].
func ParseProcNetDev(r io.Reader) map[string][2]uint64 {
	out := map[string][2]uint64{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		dev := strings.TrimSpace(line[:colon])
		if dev == "" || strings.Contains(dev, "|") {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out[dev] = [2]uint64{rx, tx}
	}
	return out
}

func defaultReadProcNetDev() (map[string][2]uint64, error) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseProcNetDev(f), nil
}

// BandwidthMonitor periodically samples /proc/net/dev for each configured egress
// without touching nftables or NSS hardware offload paths.
type BandwidthMonitor struct {
	mu           sync.Mutex
	egressOrder  []string
	egressDevice map[string]string // egressID -> kernel device name
	prev         map[string]bwPrevCounter
	points       []BandwidthPoint
	updatedAt    time.Time

	readCounters func() (map[string][2]uint64, error)
	nowFn        func() time.Time
	cancel       context.CancelFunc
	done         chan struct{}
}

// NewBandwidthMonitor constructs a BandwidthMonitor for cfg.
func NewBandwidthMonitor(cfg *Config) *BandwidthMonitor {
	m := &BandwidthMonitor{
		egressDevice: map[string]string{},
		prev:         map[string]bwPrevCounter{},
		points:       make([]BandwidthPoint, 0, bandwidthMaxPoints),
		readCounters: defaultReadProcNetDev,
		nowFn:        time.Now,
	}
	m.UpdateConfig(cfg, RuntimeSnapshot{})
	return m
}

// UpdateConfig refreshes the tracked egress -> kernel device mapping.
func (m *BandwidthMonitor) UpdateConfig(cfg *Config, snap RuntimeSnapshot) {
	if cfg == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	order := make([]string, 0, len(cfg.Egresses))
	devs := make(map[string]string, len(cfg.Egresses))
	for _, eg := range cfg.Egresses {
		order = append(order, eg.ID)
		dev := ""
		if info, ok := snap.Interfaces[eg.ID]; ok && strings.TrimSpace(info.Device) != "" {
			dev = strings.TrimSpace(info.Device)
		}
		if dev == "" {
			dev = strings.TrimSpace(eg.Device)
		}
		if dev == "" {
			dev = strings.TrimSpace(eg.Interface)
		}
		devs[eg.ID] = dev
	}
	m.egressOrder = order
	m.egressDevice = devs
}

// Start launches the background /proc/net/dev sampling loop.
func (m *BandwidthMonitor) Start() {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.cancel = cancel
	m.done = done
	m.mu.Unlock()

	go func() {
		defer close(done)
		m.SampleNow()
		tk := time.NewTicker(bandwidthSampleInterval)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				m.SampleNow()
			}
		}
	}()
}

// Stop stops the background sampling loop.
func (m *BandwidthMonitor) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	done := m.done
	m.cancel = nil
	m.done = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// SampleNow reads interface counters once and appends a rate point to the ring buffer.
func (m *BandwidthMonitor) SampleNow() {
	m.mu.Lock()
	reader := m.readCounters
	nowFn := m.nowFn
	m.mu.Unlock()

	counters, err := reader()
	if err != nil {
		return
	}
	now := nowFn()

	m.mu.Lock()
	defer m.mu.Unlock()

	pt := BandwidthPoint{
		TS:       now.UnixMilli(),
		Egresses: make(map[string]EgressRatePoint, len(m.egressOrder)),
	}
	anyDelta := false
	for _, id := range m.egressOrder {
		dev := m.egressDevice[id]
		if dev == "" {
			pt.Egresses[id] = EgressRatePoint{}
			continue
		}
		c, ok := counters[dev]
		if !ok {
			pt.Egresses[id] = EgressRatePoint{}
			continue
		}
		prev, hasPrev := m.prev[id]
		m.prev[id] = bwPrevCounter{rxBytes: c[0], txBytes: c[1], at: now}
		if !hasPrev {
			pt.Egresses[id] = EgressRatePoint{}
			continue
		}
		dt := now.Sub(prev.at).Seconds()
		if dt <= 0 {
			pt.Egresses[id] = EgressRatePoint{}
			continue
		}
		anyDelta = true
		var rxBps, txBps float64
		if c[0] >= prev.rxBytes {
			rxBps = float64(c[0]-prev.rxBytes) / dt
		}
		if c[1] >= prev.txBytes {
			txBps = float64(c[1]-prev.txBytes) / dt
		}
		pt.Egresses[id] = EgressRatePoint{RxBps: rxBps, TxBps: txBps}
		pt.TotalRx += rxBps
		pt.TotalTx += txBps
	}

	m.updatedAt = now
	if !anyDelta && len(m.points) == 0 {
		// Wait for second sample before pushing non-zero deltas, unless callers already polled.
		return
	}
	if len(m.points) >= bandwidthMaxPoints {
		copy(m.points, m.points[1:])
		m.points[len(m.points)-1] = pt
	} else {
		m.points = append(m.points, pt)
	}
}

// Snapshot returns the current bandwidth ring buffer and per-egress summary.
func (m *BandwidthMonitor) Snapshot() BandwidthSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	pts := make([]BandwidthPoint, len(m.points))
	for i, p := range m.points {
		egCopy := make(map[string]EgressRatePoint, len(p.Egresses))
		for k, v := range p.Egresses {
			egCopy[k] = v
		}
		pts[i] = BandwidthPoint{
			TS:       p.TS,
			Egresses: egCopy,
			TotalRx:  p.TotalRx,
			TotalTx:  p.TotalTx,
		}
	}

	summaries := make([]BandwidthEgressSummary, 0, len(m.egressOrder))
	var totalRx, totalTx, peakRx, peakTx float64
	if len(pts) > 0 {
		last := pts[len(pts)-1]
		totalRx = last.TotalRx
		totalTx = last.TotalTx
		for _, p := range pts {
			if p.TotalRx > peakRx {
				peakRx = p.TotalRx
			}
			if p.TotalTx > peakTx {
				peakTx = p.TotalTx
			}
		}
	}
	for _, id := range m.egressOrder {
		s := BandwidthEgressSummary{
			ID:     id,
			Device: m.egressDevice[id],
		}
		for _, p := range pts {
			if ep, ok := p.Egresses[id]; ok {
				if ep.RxBps > s.PeakRxBps {
					s.PeakRxBps = ep.RxBps
				}
				if ep.TxBps > s.PeakTxBps {
					s.PeakTxBps = ep.TxBps
				}
			}
		}
		if len(pts) > 0 {
			if ep, ok := pts[len(pts)-1].Egresses[id]; ok {
				s.RxBps = ep.RxBps
				s.TxBps = ep.TxBps
			}
		}
		summaries = append(summaries, s)
	}

	upd := m.updatedAt
	if upd.IsZero() {
		upd = m.nowFn()
	}
	return BandwidthSnapshot{
		IntervalSec:  int(bandwidthSampleInterval.Seconds()),
		WindowPoints: bandwidthMaxPoints,
		UpdatedAt:    upd,
		Egresses:     summaries,
		TotalRxBps:   totalRx,
		TotalTxBps:   totalTx,
		PeakRxBps:    peakRx,
		PeakTxBps:    peakTx,
		Points:       pts,
	}
}

// -----------------------------------------------------------------------------
// DNS Reverse-Lookup + Conntrack Application Monitor
// -----------------------------------------------------------------------------

// AppMonitorFilter filters the snapshot returned by GET /api/v1/monitor/apps.
type AppMonitorFilter struct {
	App      string
	Client   string
	EgressID string
	Query    string
	Limit    int
}

// AppMonitorSummary summarizes active client/application activity.
type AppMonitorSummary struct {
	ActiveFlows     int     `json:"active_flows"`
	ClientCount     int     `json:"client_count"`
	AppCount        int     `json:"app_count"`
	TotalBytes      uint64  `json:"total_bytes"`
	RxBytes         uint64  `json:"rx_bytes"`
	TxBytes         uint64  `json:"tx_bytes"`
	IdentifiedFlows int     `json:"identified_flows"`
	IdentifiedRatio float64 `json:"identified_ratio"`
}

// AppRankEntry aggregates active conntrack traffic by classified application.
type AppRankEntry struct {
	App        string   `json:"app"`
	Category   string   `json:"category"`
	Flows      int      `json:"flows"`
	Clients    int      `json:"clients"`
	TxBytes    uint64   `json:"tx_bytes"`
	RxBytes    uint64   `json:"rx_bytes"`
	TotalBytes uint64   `json:"total_bytes"`
	MainEgress string   `json:"main_egress"`
	TopDomains []string `json:"top_domains,omitempty"`
}

// ClientRankEntry aggregates active conntrack traffic by LAN source IP.
type ClientRankEntry struct {
	ClientIP   string   `json:"client_ip"`
	Flows      int      `json:"flows"`
	TxBytes    uint64   `json:"tx_bytes"`
	RxBytes    uint64   `json:"rx_bytes"`
	TotalBytes uint64   `json:"total_bytes"`
	TopApps    []string `json:"top_apps,omitempty"`
}

// AppFlowItem represents one active connection enriched with DNS reverse-lookup and app classification.
type AppFlowItem struct {
	ClientIP   string `json:"client_ip"`
	App        string `json:"app"`
	Category   string `json:"category"`
	Domain     string `json:"domain,omitempty"`
	DstIP      string `json:"dst_ip"`
	DstPort    uint16 `json:"dst_port"`
	Proto      string `json:"proto"`
	EgressID   string `json:"egress_id"`
	TxBytes    uint64 `json:"tx_bytes"`
	RxBytes    uint64 `json:"rx_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
	State      string `json:"state,omitempty"`
}

// AppMonitorSnapshot is returned by GET /api/v1/monitor/apps.
type AppMonitorSnapshot struct {
	UpdatedAt  time.Time         `json:"updated_at"`
	Summary    AppMonitorSummary `json:"summary"`
	TopApps    []AppRankEntry    `json:"top_apps"`
	TopClients []ClientRankEntry `json:"top_clients"`
	Flows      []AppFlowItem     `json:"flows"`
}

type appSig struct {
	suffix   string
	app      string
	category string
}

var builtinAppSignatures = []appSig{
	{"openai.com", "OpenAI / ChatGPT", "AI"},
	{"chatgpt.com", "OpenAI / ChatGPT", "AI"},
	{"oaistatic.com", "OpenAI / ChatGPT", "AI"},
	{"anthropic.com", "Claude", "AI"},
	{"claude.ai", "Claude", "AI"},
	{"gemini.google.com", "Google Gemini", "AI"},
	{"generativelanguage.googleapis.com", "Google Gemini", "AI"},
	{"deepseek.com", "DeepSeek", "AI"},
	{"youtube.com", "YouTube", "视频"},
	{"googlevideo.com", "YouTube", "视频"},
	{"ytimg.com", "YouTube", "视频"},
	{"bilibili.com", "哔哩哔哩", "视频"},
	{"bilivideo.com", "哔哩哔哩", "视频"},
	{"hdslb.com", "哔哩哔哩", "视频"},
	{"douyin.com", "抖音", "视频"},
	{"douyinvod.com", "抖音", "视频"},
	{"bytedance.com", "字节跳动", "视频"},
	{"tiktok.com", "TikTok", "视频"},
	{"netflix.com", "Netflix", "视频"},
	{"nflxvideo.net", "Netflix", "视频"},
	{"iqiyi.com", "爱奇艺", "视频"},
	{"v.qq.com", "腾讯视频", "视频"},
	{"github.com", "GitHub", "开发"},
	{"githubusercontent.com", "GitHub", "开发"},
	{"githubassets.com", "GitHub", "开发"},
	{"docker.io", "Docker", "开发"},
	{"docker.com", "Docker", "开发"},
	{"npmjs.org", "npm", "开发"},
	{"pypi.org", "PyPI", "开发"},
	{"weixin.qq.com", "微信", "社交"},
	{"wechat.com", "微信", "社交"},
	{"wx.qq.com", "微信", "社交"},
	{"qq.com", "腾讯 / QQ", "社交"},
	{"telegram.org", "Telegram", "社交"},
	{"t.me", "Telegram", "社交"},
	{"x.com", "X / Twitter", "社交"},
	{"twitter.com", "X / Twitter", "社交"},
	{"twimg.com", "X / Twitter", "社交"},
	{"discord.com", "Discord", "社交"},
	{"discordapp.com", "Discord", "社交"},
	{"feishu.cn", "飞书", "办公"},
	{"dingtalk.com", "钉钉", "办公"},
	{"apple.com", "Apple / iCloud", "系统"},
	{"icloud.com", "Apple / iCloud", "系统"},
	{"mzstatic.com", "Apple / iCloud", "系统"},
	{"microsoft.com", "Microsoft", "办公"},
	{"office.com", "Microsoft", "办公"},
	{"live.com", "Microsoft", "办公"},
	{"windowsupdate.com", "Microsoft", "系统"},
	{"google.com", "Google", "搜索与云"},
	{"googleapis.com", "Google", "搜索与云"},
	{"gstatic.com", "Google", "搜索与云"},
	{"baidu.com", "百度", "搜索与云"},
	{"bdstatic.com", "百度", "搜索与云"},
	{"taobao.com", "淘宝 / 阿里", "购物"},
	{"tmall.com", "淘宝 / 阿里", "购物"},
	{"alicdn.com", "阿里云 / 淘宝", "云服务"},
	{"aliyun.com", "阿里云", "云服务"},
	{"aliyuncs.com", "阿里云", "云服务"},
	{"jd.com", "京东", "购物"},
	{"163.com", "网易", "资讯与娱乐"},
	{"126.net", "网易", "资讯与娱乐"},
	{"steampowered.com", "Steam", "游戏"},
	{"steamcontent.com", "Steam", "游戏"},
	{"steamcommunity.com", "Steam", "游戏"},
	{"cloudflare.com", "Cloudflare", "云服务"},
	{"cloudflare-dns.com", "Cloudflare", "云服务"},
	{"amazonaws.com", "AWS", "云服务"},
}

// ClassifyApplication maps a reverse-looked-up domain or fallback port to a human-readable app and category.
func ClassifyApplication(domain, dstIP, proto string, dstPort uint16) (app string, category string) {
	d := normalizeDomainName(domain)
	if d != "" {
		for _, sig := range builtinAppSignatures {
			if d == sig.suffix || strings.HasSuffix(d, "."+sig.suffix) {
				return sig.app, sig.category
			}
		}
		return rootDomainLabel(d), "网站"
	}
	switch dstPort {
	case 53, 853:
		return "DNS 查询", "基础设施"
	case 123:
		return "NTP 校时", "基础设施"
	case 22:
		return "SSH 远程", "开发"
	case 51820:
		return "WireGuard", "隧道"
	case 443:
		if strings.EqualFold(proto, "udp") {
			return "QUIC 直连", "直连"
		}
		return "HTTPS 直连", "直连"
	case 80:
		return "HTTP 直连", "直连"
	default:
		if dstIP != "" {
			return "直连 IP", "直连"
		}
		return "未知流量", "其他"
	}
}

func rootDomainLabel(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if last2 == "com.cn" || last2 == "net.cn" || last2 == "org.cn" || last2 == "co.uk" || last2 == "co.jp" {
		if len(parts) >= 3 {
			return parts[len(parts)-3] + "." + last2
		}
	}
	return last2
}

// AppFlowMonitor combines DNSRouter reverse IP->domain cache with periodic /proc/net/nf_conntrack
// snapshots to provide lightweight, zero-NSS-impact client/application visibility.
type AppFlowMonitor struct {
	mu           sync.Mutex
	lanPrefixes  []netip.Prefix
	markMask     uint32
	markToEgress map[uint32]string
	entries      []CTEntry
	lastSync     time.Time

	dnsLookup   func(ip string) string
	readCT      func() ([]CTEntry, error)
	nowFn       func() time.Time
}

func defaultReadProcConntrack() ([]CTEntry, error) {
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseProcConntrack(f), nil
}

// NewAppFlowMonitor constructs an AppFlowMonitor for cfg and optional dnsLookup.
func NewAppFlowMonitor(cfg *Config, dnsLookup func(string) string) *AppFlowMonitor {
	m := &AppFlowMonitor{
		markMask:     0xffff,
		markToEgress: map[uint32]string{},
		dnsLookup:    dnsLookup,
		readCT:       defaultReadProcConntrack,
		nowFn:        time.Now,
	}
	m.UpdateConfig(cfg, RuntimeSnapshot{}, dnsLookup)
	return m
}

// UpdateConfig refreshes LAN source scopes, mark->egress mapping, and DNS lookup function.
func (m *AppFlowMonitor) UpdateConfig(cfg *Config, snap RuntimeSnapshot, dnsLookup func(string) string) {
	if cfg == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if dnsLookup != nil {
		m.dnsLookup = dnsLookup
	}
	mask := cfg.Runtime.MarkMask
	if mask == 0 {
		mask = 0xffff
	}
	m.markMask = mask

	var prefixes []netip.Prefix
	for _, sc := range cfg.SourceScopes {
		for _, cidr := range sc.SourceCIDRs {
			if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
				prefixes = append(prefixes, p)
			}
		}
	}
	m.lanPrefixes = prefixes

	m2e := map[uint32]string{}
	for _, eg := range cfg.Egresses {
		if eg.Mark > 0 {
			m2e[eg.Mark&mask] = eg.ID
		}
	}
	for _, g := range cfg.EgressGroups {
		if g.Mark == 0 {
			continue
		}
		egID := snap.ActiveMember[g.ID]
		if egID == "" && len(g.Members) > 0 {
			egID = g.Members[0]
		}
		if egID != "" {
			m2e[g.Mark&mask] = egID
		}
	}
	m.markToEgress = m2e
}

// SetEntries replaces the cached conntrack entries (primarily for tests).
func (m *AppFlowMonitor) SetEntries(entries []CTEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = slices.Clone(entries)
	m.lastSync = m.nowFn()
}

func (m *AppFlowMonitor) maybeRefresh() {
	m.mu.Lock()
	age := m.nowFn().Sub(m.lastSync)
	reader := m.readCT
	m.mu.Unlock()
	if age < appFlowMinRefreshAge && !m.lastSync.IsZero() {
		return
	}
	entries, err := reader()
	if err != nil {
		return
	}
	m.mu.Lock()
	m.entries = entries
	m.lastSync = m.nowFn()
	m.mu.Unlock()
}

func (m *AppFlowMonitor) isLANIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return false
	}
	if len(m.lanPrefixes) > 0 {
		for _, p := range m.lanPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	return addr.IsPrivate()
}

func isExternalDstIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsPrivate() || addr.IsUnspecified() {
		return false
	}
	return true
}

// Snapshot builds a filtered client/application snapshot from conntrack + DNS reverse lookup.
func (m *AppFlowMonitor) Snapshot(filter AppMonitorFilter) AppMonitorSnapshot {
	m.maybeRefresh()

	m.mu.Lock()
	entries := slices.Clone(m.entries)
	mask := m.markMask
	m2e := make(map[uint32]string, len(m.markToEgress))
	for k, v := range m.markToEgress {
		m2e[k] = v
	}
	dnsLookup := m.dnsLookup
	updatedAt := m.lastSync
	if updatedAt.IsZero() {
		updatedAt = m.nowFn()
	}
	m.mu.Unlock()

	if filter.Limit <= 0 {
		filter.Limit = defaultAppFlowLimit
	}
	if filter.Limit > maxAppFlowLimit {
		filter.Limit = maxAppFlowLimit
	}
	q := strings.ToLower(strings.TrimSpace(filter.Query))
	appFilter := strings.TrimSpace(filter.App)
	clientFilter := strings.TrimSpace(filter.Client)
	egFilter := strings.TrimSpace(filter.EgressID)

	type appAgg struct {
		category string
		flows    int
		clients  map[string]struct{}
		tx       uint64
		rx       uint64
		egBytes  map[string]uint64
		domBytes map[string]uint64
	}
	type clientAgg struct {
		flows    int
		tx       uint64
		rx       uint64
		appBytes map[string]uint64
	}

	appMap := map[string]*appAgg{}
	clientMap := map[string]*clientAgg{}
	allItems := make([]AppFlowItem, 0, len(entries))

	var summary AppMonitorSummary

	for _, e := range entries {
		if !m.isLANIP(e.OrigSrc) || !isExternalDstIP(e.OrigDst) {
			continue
		}
		domain := ""
		if dnsLookup != nil {
			domain = dnsLookup(e.OrigDst)
		}
		appName, category := ClassifyApplication(domain, e.OrigDst, e.Proto, e.OrigDport)
		egID := m2e[e.Mark&mask]
		if egID == "" {
			egID = "default"
		}
		total := e.TxBytes + e.RxBytes

		summary.ActiveFlows++
		summary.TxBytes += e.TxBytes
		summary.RxBytes += e.RxBytes
		summary.TotalBytes += total
		if domain != "" {
			summary.IdentifiedFlows++
		}

		aa := appMap[appName]
		if aa == nil {
			aa = &appAgg{
				category: category,
				clients:  map[string]struct{}{},
				egBytes:  map[string]uint64{},
				domBytes: map[string]uint64{},
			}
			appMap[appName] = aa
		}
		aa.flows++
		aa.clients[e.OrigSrc] = struct{}{}
		aa.tx += e.TxBytes
		aa.rx += e.RxBytes
		aa.egBytes[egID] += total + 1
		if domain != "" {
			aa.domBytes[domain] += total + 1
		}

		ca := clientMap[e.OrigSrc]
		if ca == nil {
			ca = &clientAgg{appBytes: map[string]uint64{}}
			clientMap[e.OrigSrc] = ca
		}
		ca.flows++
		ca.tx += e.TxBytes
		ca.rx += e.RxBytes
		ca.appBytes[appName] += total + 1

		item := AppFlowItem{
			ClientIP:   e.OrigSrc,
			App:        appName,
			Category:   category,
			Domain:     domain,
			DstIP:      e.OrigDst,
			DstPort:    e.OrigDport,
			Proto:      e.Proto,
			EgressID:   egID,
			TxBytes:    e.TxBytes,
			RxBytes:    e.RxBytes,
			TotalBytes: total,
			State:      e.TCPState,
		}
		if appFilter != "" && !strings.EqualFold(item.App, appFilter) {
			continue
		}
		if clientFilter != "" && item.ClientIP != clientFilter {
			continue
		}
		if egFilter != "" && item.EgressID != egFilter {
			continue
		}
		if q != "" {
			hay := strings.ToLower(item.ClientIP + " " + item.App + " " + item.Category + " " + item.Domain + " " + item.DstIP + ":" + strconv.Itoa(int(item.DstPort)) + " " + item.EgressID)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		allItems = append(allItems, item)
	}

	summary.ClientCount = len(clientMap)
	summary.AppCount = len(appMap)
	if summary.ActiveFlows > 0 {
		summary.IdentifiedRatio = float64(summary.IdentifiedFlows) / float64(summary.ActiveFlows)
	}

	topApps := make([]AppRankEntry, 0, len(appMap))
	for name, a := range appMap {
		mainEg := ""
		var maxEg uint64
		for eg, b := range a.egBytes {
			if b > maxEg {
				maxEg = b
				mainEg = eg
			}
		}
		topApps = append(topApps, AppRankEntry{
			App:        name,
			Category:   a.category,
			Flows:      a.flows,
			Clients:    len(a.clients),
			TxBytes:    a.tx,
			RxBytes:    a.rx,
			TotalBytes: a.tx + a.rx,
			MainEgress: mainEg,
			TopDomains: topKeysByUint64(a.domBytes, 3),
		})
	}
	slices.SortFunc(topApps, func(a, b AppRankEntry) int {
		if c := cmp.Compare(b.TotalBytes, a.TotalBytes); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Flows, a.Flows); c != 0 {
			return c
		}
		return cmp.Compare(a.App, b.App)
	})
	if len(topApps) > 20 {
		topApps = topApps[:20]
	}

	topClients := make([]ClientRankEntry, 0, len(clientMap))
	for ip, c := range clientMap {
		topClients = append(topClients, ClientRankEntry{
			ClientIP:   ip,
			Flows:      c.flows,
			TxBytes:    c.tx,
			RxBytes:    c.rx,
			TotalBytes: c.tx + c.rx,
			TopApps:    topKeysByUint64(c.appBytes, 3),
		})
	}
	slices.SortFunc(topClients, func(a, b ClientRankEntry) int {
		if c := cmp.Compare(b.TotalBytes, a.TotalBytes); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Flows, a.Flows); c != 0 {
			return c
		}
		return cmp.Compare(a.ClientIP, b.ClientIP)
	})
	if len(topClients) > 20 {
		topClients = topClients[:20]
	}

	slices.SortFunc(allItems, func(a, b AppFlowItem) int {
		if c := cmp.Compare(b.TotalBytes, a.TotalBytes); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ClientIP, b.ClientIP); c != 0 {
			return c
		}
		return cmp.Compare(a.DstIP, b.DstIP)
	})
	if len(allItems) > filter.Limit {
		allItems = allItems[:filter.Limit]
	}

	return AppMonitorSnapshot{
		UpdatedAt:  updatedAt,
		Summary:    summary,
		TopApps:    topApps,
		TopClients: topClients,
		Flows:      allItems,
	}
}

func topKeysByUint64(m map[string]uint64, n int) []string {
	if len(m) == 0 || n <= 0 {
		return nil
	}
	type kv struct {
		k string
		v uint64
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		arr = append(arr, kv{k: k, v: v})
	}
	slices.SortFunc(arr, func(a, b kv) int {
		if c := cmp.Compare(b.v, a.v); c != 0 {
			return c
		}
		return cmp.Compare(a.k, b.k)
	})
	if len(arr) > n {
		arr = arr[:n]
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		out[i] = item.k
	}
	return out
}
