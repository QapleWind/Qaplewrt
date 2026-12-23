package unified

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DynamicSetName returns the deterministic nftables set name for a policy's dynamic DNS IPs.
func DynamicSetName(policyID string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_':
			return r
		case r == '-':
			return '_'
		default:
			return '_'
		}
	}, policyID)
	name := "dyn_p_" + clean
	if len(name) <= 58 && !strings.Contains(policyID, "-") {
		return name
	}
	// Include short hash when '-' normalization or truncation occurs to guarantee uniqueness.
	sum := sha1.Sum([]byte(policyID))
	suffix := hex.EncodeToString(sum[:3])
	if len(clean) > 48 {
		clean = clean[:48]
	}
	return fmt.Sprintf("dyn_p_%s_%s", clean, suffix)
}

// policyRequiresDynSet reports whether an enabled policy has domain or application-domain rules.
func policyRequiresDynSet(cfg *Config, p Policy) bool {
	if len(p.Match.Domains.Exact) > 0 || len(p.Match.Domains.Suffix) > 0 {
		return true
	}
	for _, aid := range p.Match.Applications {
		for _, a := range cfg.Applications {
			if a.ID == aid && (len(a.Domains.Exact) > 0 || len(a.Domains.Suffix) > 0) {
				return true
			}
		}
	}
	return false
}

// DynamicSetNames returns sorted nftables set names needed for domain-driven policies.
func DynamicSetNames(cfg *Config) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range cfg.Policies {
		if !p.Enabled || !policyRequiresDynSet(cfg, p) {
			continue
		}
		name := DynamicSetName(p.ID)
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

type compiledDomainPolicy struct {
	policy        Policy
	setName       string
	priority      int
	groupID       string
	useRemoteDNS  bool
	domains       []DomainMatch
	sourceScopes  []SourceScope
}

type dnsBinding struct {
	PolicyID  string
	Priority  int
	GroupID   string
	ExpiresAt time.Time
}

// DNSRouterStatus summarizes live metrics for the multi-dimensional DNS router.
type DNSRouterStatus struct {
	Enabled          bool   `json:"enabled"`
	Running          bool   `json:"running"`
	Listen           string `json:"listen,omitempty"`
	PerSourceBinding bool   `json:"per_source_binding"`
	CNIPSplit        bool   `json:"cn_ip_split,omitempty"`
	CNPrefixes       int    `json:"cn_prefixes,omitempty"`
	Queries          uint64 `json:"queries"`
	DomesticQueries  uint64 `json:"domestic_queries"`
	RemoteQueries    uint64 `json:"remote_queries"`
	InjectedElements uint64 `json:"injected_elements"`
	ConflictsAvoided uint64 `json:"conflicts_avoided"`
	NFTFailures      uint64 `json:"nft_failures"`
	UpstreamFailures uint64 `json:"upstream_failures"`
	ActiveBindings   int    `json:"active_bindings"`
}

type ipv4Range struct {
	start uint32
	end   uint32
}

type domainLocalityEntry struct {
	domestic  bool
	expiresAt time.Time
}

type ipDomainEntry struct {
	domain    string
	expiresAt time.Time
}

const (
	domainLocalityTTL       = 10 * time.Minute
	maxLocalityCacheEntries = 4096
	minIPDomainCacheTTL     = 10 * time.Minute
	maxIPDomainCacheEntries = 8192
)

// DNSRouter inspects DNS queries, routes upstream resolution (domestic vs remote),
// installs matching destination IPs into kernel nftables timeout sets BEFORE answering
// clients, and isolates shared CDN IP conflicts across policies/clients.
type DNSRouter struct {
	cfg      *Config
	backend  NetBackend
	policies []compiledDomainPolicy
	nowFn    func() time.Time

	mu            sync.Mutex
	bindings      map[string]dnsBinding // key: "<scopeKey>|<ip>"
	cnRanges      []ipv4Range
	cnPrefixCount int
	localityCache map[string]domainLocalityEntry
	ipDomains     map[string]ipDomainEntry
	udpConn       *net.UDPConn
	tcpLn         net.Listener
	running       bool
	stopCh        chan struct{}
	cancel        context.CancelFunc

	queries          atomic.Uint64
	domesticQueries  atomic.Uint64
	remoteQueries    atomic.Uint64
	injectedElements atomic.Uint64
	conflictsAvoided atomic.Uint64
	nftFailures      atomic.Uint64
	upstreamFailures atomic.Uint64
}

// NewDNSRouter constructs a DNSRouter for cfg and backend.
func NewDNSRouter(cfg *Config, backend NetBackend) *DNSRouter {
	r := &DNSRouter{
		cfg:           cfg,
		backend:       backend,
		nowFn:         time.Now,
		bindings:      map[string]dnsBinding{},
		localityCache: map[string]domainLocalityEntry{},
		ipDomains:     map[string]ipDomainEntry{},
	}
	r.compilePolicies()
	r.ReloadCNPrefixes()
	return r
}

func (r *DNSRouter) compilePolicies() {
	groups := map[string]EgressGroup{}
	for _, g := range r.cfg.EgressGroups {
		groups[g.ID] = g
	}
	egresses := map[string]Egress{}
	for _, e := range r.cfg.Egresses {
		egresses[e.ID] = e
	}
	apps := map[string]Application{}
	for _, a := range r.cfg.Applications {
		apps[a.ID] = a
	}
	scopes := map[string]SourceScope{}
	for _, s := range r.cfg.SourceScopes {
		scopes[s.ID] = s
	}

	policies := slices.Clone(r.cfg.Policies)
	slices.SortStableFunc(policies, func(a, b Policy) int {
		if a.Priority != b.Priority {
			if a.Priority < b.Priority {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	for _, p := range policies {
		if !p.Enabled || !policyRequiresDynSet(r.cfg, p) {
			continue
		}
		var dms []DomainMatch
		if len(p.Match.Domains.Exact) > 0 || len(p.Match.Domains.Suffix) > 0 {
			dms = append(dms, p.Match.Domains)
		}
		for _, aid := range p.Match.Applications {
			a, ok := apps[aid]
			if !ok {
				continue
			}
			if len(a.Domains.Exact) > 0 || len(a.Domains.Suffix) > 0 {
				dms = append(dms, a.Domains)
			}
		}

		var expandedScopes []SourceScope
		if len(p.Match.SourceScopes) > 0 || len(p.Match.SourceCIDRs) > 0 || len(p.Match.IIFNames) > 0 || len(p.Match.SourceMACs) > 0 {
			combined := SourceScope{
				ID:          p.ID,
				IIFNames:    slices.Clone(p.Match.IIFNames),
				SourceCIDRs: slices.Clone(p.Match.SourceCIDRs),
				SourceMACs:  slices.Clone(p.Match.SourceMACs),
			}
			for _, sid := range p.Match.SourceScopes {
				exp, err := ExpandSourceScope(scopes, sid, map[string]bool{})
				if err == nil {
					combined.IIFNames = append(combined.IIFNames, exp.IIFNames...)
					combined.SourceCIDRs = append(combined.SourceCIDRs, exp.SourceCIDRs...)
					combined.SourceMACs = append(combined.SourceMACs, exp.SourceMACs...)
				}
			}
			expandedScopes = append(expandedScopes, combined)
		}

		useRemote := false
		if !p.Action.Block {
			g := groups[p.Action.EgressGroup]
			for _, mid := range g.Members {
				eg := egresses[mid]
				if eg.Type == "proxy_tproxy" || eg.Type == "airport_group" || eg.Type == "wireguard" || eg.Type == "tun" {
					useRemote = true
					break
				}
			}
			switch strings.ToLower(strings.TrimSpace(p.Action.DNSUpstream)) {
			case "remote":
				useRemote = true
			case "domestic":
				useRemote = false
			}
		}

		r.policies = append(r.policies, compiledDomainPolicy{
			policy:       p,
			setName:      DynamicSetName(p.ID),
			priority:     p.Priority,
			groupID:      p.Action.EgressGroup,
			useRemoteDNS: useRemote,
			domains:      dms,
			sourceScopes: expandedScopes,
		})
	}
}

// Start binds UDP and TCP listeners on DNSRouter.Listen and serves queries asynchronously.
func (r *DNSRouter) Start(_ context.Context) error {
	if !r.cfg.DNSRouter.Enabled {
		return nil
	}
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return nil
	}
	listen := r.cfg.DNSRouter.Listen
	udpAddr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("resolve dns listen udp %s: %w", listen, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		r.mu.Unlock()
		return fmt.Errorf("listen dns udp %s: %w", listen, err)
	}
	tcpLn, err := net.Listen("tcp", listen)
	if err != nil {
		_ = udpConn.Close()
		r.mu.Unlock()
		return fmt.Errorf("listen dns tcp %s: %w", listen, err)
	}
	srvCtx, cancel := context.WithCancel(context.Background())
	r.udpConn = udpConn
	r.tcpLn = tcpLn
	r.stopCh = make(chan struct{})
	r.cancel = cancel
	r.running = true
	r.mu.Unlock()

	go r.serveUDP(srvCtx, udpConn)
	go r.serveTCP(srvCtx, tcpLn)
	return nil
}

// Stop shuts down UDP and TCP listeners cleanly.
func (r *DNSRouter) Stop() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	close(r.stopCh)
	if r.udpConn != nil {
		_ = r.udpConn.Close()
	}
	if r.tcpLn != nil {
		_ = r.tcpLn.Close()
	}
	r.mu.Unlock()
}

// ListenAddr returns the actual bound UDP address when running, helpful for tests using :0.
func (r *DNSRouter) ListenAddr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.udpConn != nil {
		return r.udpConn.LocalAddr().String()
	}
	return r.cfg.DNSRouter.Listen
}

// Status returns live DNS router metrics.
func (r *DNSRouter) Status() DNSRouterStatus {
	r.mu.Lock()
	running := r.running
	listen := r.ListenAddrLocked()
	r.pruneExpiredLocked(r.nowFn())
	bindings := len(r.bindings)
	cnPrefixCount := r.cnPrefixCount
	r.mu.Unlock()
	return DNSRouterStatus{
		Enabled:          r.cfg.DNSRouter.Enabled,
		Running:          running,
		Listen:           listen,
		PerSourceBinding: r.cfg.DNSRouter.PerSourceBinding,
		CNIPSplit:        r.cfg.DNSRouter.CNIPSplit,
		CNPrefixes:       cnPrefixCount,
		Queries:          r.queries.Load(),
		DomesticQueries:  r.domesticQueries.Load(),
		RemoteQueries:    r.remoteQueries.Load(),
		InjectedElements: r.injectedElements.Load(),
		ConflictsAvoided: r.conflictsAvoided.Load(),
		NFTFailures:      r.nftFailures.Load(),
		UpstreamFailures: r.upstreamFailures.Load(),
		ActiveBindings:   bindings,
	}
}

// SetCNPrefixes compiles prefixes into sorted, merged IPv4 ranges for fast China-IP lookups.
func (r *DNSRouter) SetCNPrefixes(prefixes []netip.Prefix) {
	ranges := make([]ipv4Range, 0, len(prefixes))
	validCount := 0
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			continue
		}
		validCount++
		masked := p.Masked()
		b := masked.Addr().As4()
		start := binary.BigEndian.Uint32(b[:])
		bits := masked.Bits()
		var mask uint32
		if bits > 0 {
			mask = ^uint32(0) << (32 - bits)
		}
		end := start | ^mask
		ranges = append(ranges, ipv4Range{start: start, end: end})
	}
	slices.SortFunc(ranges, func(a, b ipv4Range) int {
		if c := cmp.Compare(a.start, b.start); c != 0 {
			return c
		}
		return cmp.Compare(a.end, b.end)
	})
	merged := make([]ipv4Range, 0, len(ranges))
	for _, rg := range ranges {
		if len(merged) == 0 {
			merged = append(merged, rg)
			continue
		}
		last := &merged[len(merged)-1]
		if rg.start <= last.end || (last.end < ^uint32(0) && rg.start == last.end+1) {
			if rg.end > last.end {
				last.end = rg.end
			}
		} else {
			merged = append(merged, rg)
		}
	}
	r.mu.Lock()
	r.cnRanges = merged
	r.cnPrefixCount = validCount
	r.mu.Unlock()
}

// ReloadCNPrefixes loads China IPv4 prefixes from the configured carrier list file when cn_ip_split is enabled.
func (r *DNSRouter) ReloadCNPrefixes() {
	if r == nil || r.cfg == nil {
		return
	}
	if !r.cfg.DNSRouter.CNIPSplit {
		r.SetCNPrefixes(nil)
		return
	}
	setName := strings.TrimSpace(r.cfg.DNSRouter.CNIPSet)
	if setName == "" {
		setName = "cn4"
	}
	prefixesBySet := LoadCarrierPrefixesFromDir(r.cfg)
	r.SetCNPrefixes(prefixesBySet[setName])
}

func (r *DNSRouter) hasCNRanges() bool {
	r.mu.Lock()
	has := len(r.cnRanges) > 0
	r.mu.Unlock()
	return has
}

func (r *DNSRouter) isCNIPv4(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() {
		return false
	}
	b := addr.As4()
	val := binary.BigEndian.Uint32(b[:])

	r.mu.Lock()
	ranges := r.cnRanges
	r.mu.Unlock()

	lo, hi := 0, len(ranges)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		rg := ranges[mid]
		if val < rg.start {
			hi = mid - 1
		} else if val > rg.end {
			lo = mid + 1
		} else {
			return true
		}
	}
	return false
}

func (r *DNSRouter) recordDomainLocality(qname string, domestic bool) {
	key := normalizeDomainName(qname)
	if key == "" {
		return
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.localityCache == nil {
		r.localityCache = map[string]domainLocalityEntry{}
	}
	if len(r.localityCache) >= maxLocalityCacheEntries {
		for k, v := range r.localityCache {
			if !v.expiresAt.After(now) {
				delete(r.localityCache, k)
			}
		}
		if len(r.localityCache) >= maxLocalityCacheEntries {
			for k := range r.localityCache {
				delete(r.localityCache, k)
				if len(r.localityCache) < maxLocalityCacheEntries {
					break
				}
			}
		}
	}
	r.localityCache[key] = domainLocalityEntry{
		domestic:  domestic,
		expiresAt: now.Add(domainLocalityTTL),
	}
}

func (r *DNSRouter) lookupDomainLocality(qname string) (bool, bool) {
	key := normalizeDomainName(qname)
	if key == "" {
		return false, false
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.localityCache[key]
	if !ok {
		return false, false
	}
	if !entry.expiresAt.After(now) {
		delete(r.localityCache, key)
		return false, false
	}
	return entry.domestic, true
}

func (r *DNSRouter) recordIPDomains(qname string, ipv4s []netip.Addr, ttlSeconds int) {
	domain := normalizeDomainName(qname)
	if domain == "" || len(ipv4s) == 0 {
		return
	}
	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl < minIPDomainCacheTTL {
		ttl = minIPDomainCacheTTL
	}
	now := r.nowFn()
	exp := now.Add(ttl)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ipDomains == nil {
		r.ipDomains = map[string]ipDomainEntry{}
	}
	if len(r.ipDomains)+len(ipv4s) > maxIPDomainCacheEntries {
		for k, v := range r.ipDomains {
			if !v.expiresAt.After(now) {
				delete(r.ipDomains, k)
			}
		}
		if len(r.ipDomains)+len(ipv4s) > maxIPDomainCacheEntries {
			for k := range r.ipDomains {
				delete(r.ipDomains, k)
				if len(r.ipDomains)+len(ipv4s) <= maxIPDomainCacheEntries {
					break
				}
			}
		}
	}
	for _, addr := range ipv4s {
		a := addr.Unmap()
		if !a.Is4() {
			continue
		}
		r.ipDomains[a.String()] = ipDomainEntry{
			domain:    domain,
			expiresAt: exp,
		}
	}
}

// RecordIPDomain inserts an IP->domain mapping directly (primarily for tests/seeding).
func (r *DNSRouter) RecordIPDomain(ip, domain string, ttl time.Duration) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	ttlSec := int(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = int(minIPDomainCacheTTL.Seconds())
	}
	r.recordIPDomains(domain, []netip.Addr{addr}, ttlSec)
}

// LookupDomainByIP returns the most recently resolved domain for ip if still cached.
func (r *DNSRouter) LookupDomainByIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.ipDomains[ip]
	if !ok {
		return ""
	}
	if !entry.expiresAt.After(now) {
		delete(r.ipDomains, ip)
		return ""
	}
	return entry.domain
}


func (r *DNSRouter) ListenAddrLocked() string {
	if r.udpConn != nil {
		return r.udpConn.LocalAddr().String()
	}
	return r.cfg.DNSRouter.Listen
}

func (r *DNSRouter) serveUDP(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-r.stopCh:
				return
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		pkt := slices.Clone(buf[:n])
		go func(payload []byte, remote netip.AddrPort) {
			resp, err := r.HandleWire(ctx, remote.Addr(), payload)
			if err != nil || len(resp) == 0 {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(resp, remote)
		}(pkt, addr)
	}
}

func (r *DNSRouter) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-r.stopCh:
				return
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		go r.handleTCPConn(ctx, conn)
	}
}

func (r *DNSRouter) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen <= 0 || msgLen > 65535 {
		return
	}
	req := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	var srcIP netip.Addr
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if addr, ok := netip.AddrFromSlice(ta.IP); ok {
			srcIP = addr.Unmap()
		}
	}
	resp, err := r.HandleWire(ctx, srcIP, req)
	if err != nil || len(resp) == 0 {
		return
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
	_, _ = conn.Write(hdr[:])
	_, _ = conn.Write(resp)
}

// HandleWire processes one raw DNS wire query, forwards it to domestic or remote upstreams,
// installs resolved IPv4 addresses into matching @dyn_p_<id> nftables sets BEFORE returning
// the DNS response wire payload, and clamps returned TTLs to DNSRouter TTL limits.
func (r *DNSRouter) HandleWire(ctx context.Context, clientIP netip.Addr, wire []byte) ([]byte, error) {
	r.queries.Add(1)
	clientIP = clientIP.Unmap()

	qname, qtype, hdr, err := extractDNSQuestion(wire)
	if err != nil {
		return buildDNSError(hdr, dnsmessage.RCodeFormatError), nil
	}

	explicitMatched := r.matchPoliciesForNames([]string{qname}, clientIP)
	var respWire []byte
	if len(explicitMatched) > 0 || !r.cfg.DNSRouter.CNIPSplit || !r.hasCNRanges() ||
		len(r.cfg.DNSRouter.DomesticUpstreams) == 0 || len(r.cfg.DNSRouter.RemoteUpstreams) == 0 {
		upstreams, useRemote := r.SelectUpstreams(qname, clientIP)
		if useRemote {
			r.remoteQueries.Add(1)
		} else {
			r.domesticQueries.Add(1)
		}
		if len(upstreams) == 0 {
			r.upstreamFailures.Add(1)
			return buildDNSError(hdr, dnsmessage.RCodeServerFailure), nil
		}
		respWire, err = r.forwardUpstreams(ctx, upstreams, wire)
		if err != nil {
			r.upstreamFailures.Add(1)
			return buildDNSError(hdr, dnsmessage.RCodeServerFailure), nil
		}
	} else {
		respWire, err = r.resolveWithCNIPSplit(ctx, qname, qtype, wire)
		if err != nil {
			r.upstreamFailures.Add(1)
			return buildDNSError(hdr, dnsmessage.RCodeServerFailure), nil
		}
	}

	cnames, ipv4s, minTTL, err := parseDNSAnswers(respWire)
	if err != nil || len(ipv4s) == 0 {
		return respWire, nil
	}

	names := make([]string, 0, 1+len(cnames))
	names = append(names, qname)
	for _, cn := range cnames {
		if !slices.Contains(names, cn) {
			names = append(names, cn)
		}
	}

	effectiveTTL := clampTTL(minTTL, r.cfg.DNSRouter.MinTTLSeconds, r.cfg.DNSRouter.MaxTTLSeconds)
	r.recordIPDomains(qname, ipv4s, effectiveTTL)
	matched := r.matchPoliciesForNames(names, clientIP)
	if len(matched) > 0 && r.backend != nil {
		if err := r.installBindingsBeforeReply(ctx, matched, clientIP, ipv4s, effectiveTTL); err != nil {
			r.nftFailures.Add(1)
		}
	}

	clamped, err := rewriteDNSResponseTTLs(respWire, uint32(effectiveTTL))
	if err != nil {
		return respWire, nil
	}
	return clamped, nil
}

// SelectUpstreams picks domestic or remote upstream DNS resolvers for qname and optional clientIP.
func (r *DNSRouter) SelectUpstreams(qname string, clientIP netip.Addr) (upstreams []string, remote bool) {
	matched := r.matchPoliciesForNames([]string{qname}, clientIP)
	for _, cp := range matched {
		if cp.useRemoteDNS {
			remote = true
			break
		}
		if !cp.policy.Action.Block {
			// Highest-priority matching domain rule routes directly / domestic.
			remote = false
			break
		}
	}
	if remote {
		if len(r.cfg.DNSRouter.RemoteUpstreams) > 0 {
			return slices.Clone(r.cfg.DNSRouter.RemoteUpstreams), true
		}
		return slices.Clone(r.cfg.DNSRouter.DomesticUpstreams), false
	}
	if len(r.cfg.DNSRouter.DomesticUpstreams) > 0 {
		return slices.Clone(r.cfg.DNSRouter.DomesticUpstreams), false
	}
	return slices.Clone(r.cfg.DNSRouter.RemoteUpstreams), true
}

func (r *DNSRouter) matchPoliciesForNames(names []string, clientIP netip.Addr) []compiledDomainPolicy {
	var out []compiledDomainPolicy
	for _, cp := range r.policies {
		if !clientCompatibleWithCompiledPolicy(cp, clientIP) {
			continue
		}
		matchedName := false
		for _, name := range names {
			for _, dm := range cp.domains {
				if domainMatchesRule(name, dm) {
					matchedName = true
					break
				}
			}
			if matchedName {
				break
			}
		}
		if matchedName {
			out = append(out, cp)
		}
	}
	return out
}

func clientCompatibleWithCompiledPolicy(cp compiledDomainPolicy, clientIP netip.Addr) bool {
	if !clientIP.IsValid() || !clientIP.Is4() || clientIP.IsLoopback() {
		return true
	}
	for _, exc := range cp.policy.Match.Exclude.SourceCIDRs {
		if p, err := netip.ParsePrefix(exc); err == nil && p.Contains(clientIP) {
			return false
		}
	}
	if len(cp.sourceScopes) == 0 {
		return true
	}
	hasCIDRConstraint := false
	for _, sc := range cp.sourceScopes {
		if len(sc.SourceCIDRs) > 0 {
			hasCIDRConstraint = true
			for _, raw := range sc.SourceCIDRs {
				if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(clientIP) {
					return true
				}
			}
		}
	}
	// If policy only matches interface/MAC (not CIDR), do not reject on source IP alone.
	return !hasCIDRConstraint
}

func (r *DNSRouter) installBindingsBeforeReply(ctx context.Context, matched []compiledDomainPolicy, clientIP netip.Addr, ipv4s []netip.Addr, ttlSeconds int) error {
	now := r.nowFn()
	expiresAt := now.Add(time.Duration(ttlSeconds) * time.Second)
	perSource := r.cfg.DNSRouter.PerSourceBinding && clientIP.IsValid() && clientIP.Is4() && !clientIP.IsLoopback()

	scopeKey := "global"
	if perSource {
		scopeKey = clientIP.String()
	}

	var script strings.Builder
	addedCount := 0

	r.mu.Lock()
	r.pruneExpiredLocked(now)
	for _, cp := range matched {
		if cp.policy.Action.Block {
			continue
		}
		var elems []string
		for _, ip := range ipv4s {
			bKey := scopeKey + "|" + ip.String()
			existing, ok := r.bindings[bKey]
			if ok && existing.ExpiresAt.After(now) && existing.GroupID != cp.groupID && existing.Priority <= cp.priority {
				// Prevent lower/equal-priority shared CDN IP answer from hijacking active binding.
				r.conflictsAvoided.Add(1)
				continue
			}
			r.bindings[bKey] = dnsBinding{
				PolicyID:  cp.policy.ID,
				Priority:  cp.priority,
				GroupID:   cp.groupID,
				ExpiresAt: expiresAt,
			}
			if perSource {
				elems = append(elems, fmt.Sprintf("%s . %s timeout %ds", clientIP.String(), ip.String(), ttlSeconds))
			} else {
				elems = append(elems, fmt.Sprintf("%s timeout %ds", ip.String(), ttlSeconds))
			}
		}
		if len(elems) > 0 {
			fmt.Fprintf(&script, "add element inet %s %s { %s }\n", r.cfg.Runtime.NFTTable, cp.setName, strings.Join(elems, ", "))
			addedCount += len(elems)
		}
	}
	r.mu.Unlock()

	if addedCount == 0 {
		return nil
	}
	if _, err := r.backend.RunNFT(ctx, script.String()); err != nil {
		return err
	}
	r.injectedElements.Add(uint64(addedCount))
	return nil
}

func (r *DNSRouter) pruneExpiredLocked(now time.Time) {
	for k, b := range r.bindings {
		if !b.ExpiresAt.After(now) {
			delete(r.bindings, k)
		}
	}
}

// ResolvedIPsByPolicy returns unique active dynamic IPv4 bindings grouped by policy ID.
func (r *DNSRouter) ResolvedIPsByPolicy() map[string][]string {
	out := map[string][]string{}
	if r == nil {
		return out
	}
	now := r.nowFn()
	r.mu.Lock()
	r.pruneExpiredLocked(now)
	seen := map[string]map[string]bool{}
	for key, b := range r.bindings {
		if !b.ExpiresAt.After(now) {
			continue
		}
		_, ip, ok := strings.Cut(key, "|")
		if !ok || ip == "" {
			continue
		}
		if seen[b.PolicyID] == nil {
			seen[b.PolicyID] = map[string]bool{}
		}
		if !seen[b.PolicyID][ip] {
			seen[b.PolicyID][ip] = true
			out[b.PolicyID] = append(out[b.PolicyID], ip)
		}
	}
	r.mu.Unlock()
	for pid := range out {
		slices.Sort(out[pid])
	}
	return out
}

// WarmupPolicies resolves configured policy domains so @dyn_p_<id> nftables sets are
// populated immediately without waiting for clients' cached DNS entries to expire.
func (r *DNSRouter) WarmupPolicies(ctx context.Context) {
	if r == nil || r.cfg == nil || r.cfg.DNSRouter.PerSourceBinding {
		return
	}
	r.mu.Lock()
	policies := slices.Clone(r.policies)
	r.mu.Unlock()

	seen := map[string]bool{}
	var names []string
	for _, cp := range policies {
		if cp.policy.Action.Block {
			continue
		}
		for _, dm := range cp.domains {
			for _, raw := range append(slices.Clone(dm.Exact), dm.Suffix...) {
				d := normalizeDomainName(raw)
				if d != "" && !seen[d] {
					seen[d] = true
					names = append(names, d)
				}
			}
		}
	}
	for _, d := range names {
		if ctx.Err() != nil {
			return
		}
		fqdn, err := dnsmessage.NewName(d + ".")
		if err != nil {
			continue
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x51a0, RecursionDesired: true})
		if err := b.StartQuestions(); err != nil {
			continue
		}
		if err := b.Question(dnsmessage.Question{
			Name:  fqdn,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}); err != nil {
			continue
		}
		wire, err := b.Finish()
		if err != nil {
			continue
		}
		qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _ = r.HandleWire(qCtx, netip.Addr{}, wire)
		cancel()
	}
}

func (r *DNSRouter) forwardUpstreams(ctx context.Context, upstreams []string, req []byte) ([]byte, error) {
	var lastErr error
	for _, up := range upstreams {
		resp, err := querySingleUpstream(ctx, up, req)
		if err == nil && len(resp) > 0 {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DNS response")
	}
	return nil, lastErr
}

func querySingleUpstream(ctx context.Context, upstream string, req []byte) ([]byte, error) {
	proto := "udp"
	addr := strings.TrimSpace(upstream)
	if strings.HasPrefix(addr, "tcp://") {
		proto = "tcp"
		addr = strings.TrimPrefix(addr, "tcp://")
	} else if strings.HasPrefix(addr, "udp://") {
		addr = strings.TrimPrefix(addr, "udp://")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "53")
	}

	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, proto, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	if proto == "tcp" {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(req)))
		if _, err := conn.Write(hdr[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, err
		}
		ln := int(binary.BigEndian.Uint16(hdr[:]))
		if ln <= 0 || ln > 65535 {
			return nil, fmt.Errorf("invalid tcp dns response length %d", ln)
		}
		resp := make([]byte, ln)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}

	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (r *DNSRouter) resolveWithCNIPSplit(ctx context.Context, qname string, qtype dnsmessage.Type, wire []byte) ([]byte, error) {
	if qtype == dnsmessage.TypeA {
		domResp, domErr := r.forwardUpstreams(ctx, r.cfg.DNSRouter.DomesticUpstreams, wire)
		if domErr == nil && len(domResp) > 0 {
			if _, domIPs, _, parseErr := parseDNSAnswers(domResp); parseErr == nil && len(domIPs) > 0 {
				allCN := true
				for _, ip := range domIPs {
					if !r.isCNIPv4(ip) {
						allCN = false
						break
					}
				}
				if allCN {
					r.domesticQueries.Add(1)
					r.recordDomainLocality(qname, true)
					return domResp, nil
				}
			}
		}

		r.remoteQueries.Add(1)
		r.recordDomainLocality(qname, false)
		remResp, remErr := r.forwardUpstreams(ctx, r.cfg.DNSRouter.RemoteUpstreams, wire)
		if remErr == nil && len(remResp) > 0 {
			return remResp, nil
		}
		if domErr == nil && len(domResp) > 0 {
			return domResp, nil
		}
		if remErr != nil {
			return nil, remErr
		}
		return nil, domErr
	}

	dom, ok := r.lookupDomainLocality(qname)
	if (ok && dom) || strings.HasSuffix(qname, ".cn") {
		r.domesticQueries.Add(1)
		respWire, err := r.forwardUpstreams(ctx, r.cfg.DNSRouter.DomesticUpstreams, wire)
		if err == nil && len(respWire) > 0 {
			return respWire, nil
		}
		remResp, remErr := r.forwardUpstreams(ctx, r.cfg.DNSRouter.RemoteUpstreams, wire)
		if remErr == nil && len(remResp) > 0 {
			return remResp, nil
		}
		return nil, err
	}

	r.remoteQueries.Add(1)
	respWire, err := r.forwardUpstreams(ctx, r.cfg.DNSRouter.RemoteUpstreams, wire)
	if err == nil && len(respWire) > 0 {
		return respWire, nil
	}
	domResp, domErr := r.forwardUpstreams(ctx, r.cfg.DNSRouter.DomesticUpstreams, wire)
	if domErr == nil && len(domResp) > 0 {
		return domResp, nil
	}
	return nil, err
}

func extractDNSQuestion(wire []byte) (string, dnsmessage.Type, dnsmessage.Header, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(wire)
	if err != nil {
		return "", 0, dnsmessage.Header{}, err
	}
	q, err := p.Question()
	if err != nil {
		return "", 0, hdr, err
	}
	return normalizeDomainName(q.Name.String()), q.Type, hdr, nil
}

func parseDNSAnswers(wire []byte) (cnames []string, ipv4s []netip.Addr, minTTL uint32, err error) {
	var p dnsmessage.Parser
	if _, err := p.Start(wire); err != nil {
		return nil, nil, 0, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, nil, 0, err
	}
	firstTTL := true
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, nil, 0, err
		}
		switch rh.Type {
		case dnsmessage.TypeA:
			ar, err := p.AResource()
			if err != nil {
				return nil, nil, 0, err
			}
			addr := netip.AddrFrom4(ar.A)
			ipv4s = append(ipv4s, addr)
			if firstTTL || rh.TTL < minTTL {
				minTTL = rh.TTL
				firstTTL = false
			}
		case dnsmessage.TypeCNAME:
			cr, err := p.CNAMEResource()
			if err != nil {
				return nil, nil, 0, err
			}
			cnames = append(cnames, normalizeDomainName(cr.CNAME.String()))
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, nil, 0, err
			}
		}
	}
	return cnames, ipv4s, minTTL, nil
}

func rewriteDNSResponseTTLs(wire []byte, ttl uint32) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil {
		return nil, err
	}
	for i := range msg.Answers {
		if msg.Answers[i].Header.TTL > ttl || msg.Answers[i].Header.TTL < ttl {
			msg.Answers[i].Header.TTL = ttl
		}
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	return packed, nil
}

func buildDNSError(reqHdr dnsmessage.Header, rcode dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		OpCode:             reqHdr.OpCode,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func clampTTL(ttl uint32, minSec, maxSec int) int {
	v := int(ttl)
	if minSec > 0 && v < minSec {
		v = minSec
	}
	if maxSec > 0 && v > maxSec {
		v = maxSec
	}
	if v <= 0 {
		return 30
	}
	return v
}

func normalizeDomainName(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func domainMatchesRule(qname string, dm DomainMatch) bool {
	q := normalizeDomainName(qname)
	if q == "" {
		return false
	}
	for _, ex := range dm.Exclude {
		e := normalizeDomainName(ex)
		if q == e || strings.HasSuffix(q, "."+e) {
			return false
		}
	}
	for _, exact := range dm.Exact {
		if q == normalizeDomainName(exact) {
			return true
		}
	}
	for _, suf := range dm.Suffix {
		s := normalizeDomainName(suf)
		if q == s || strings.HasSuffix(q, "."+s) {
			return true
		}
	}
	return false
}
