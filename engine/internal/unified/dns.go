package unified

import (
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
	Queries          uint64 `json:"queries"`
	DomesticQueries  uint64 `json:"domestic_queries"`
	RemoteQueries    uint64 `json:"remote_queries"`
	InjectedElements uint64 `json:"injected_elements"`
	ConflictsAvoided uint64 `json:"conflicts_avoided"`
	NFTFailures      uint64 `json:"nft_failures"`
	UpstreamFailures uint64 `json:"upstream_failures"`
	ActiveBindings   int    `json:"active_bindings"`
}

// DNSRouter inspects DNS queries, routes upstream resolution (domestic vs remote),
// installs matching destination IPs into kernel nftables timeout sets BEFORE answering
// clients, and isolates shared CDN IP conflicts across policies/clients.
type DNSRouter struct {
	cfg      *Config
	backend  NetBackend
	policies []compiledDomainPolicy
	nowFn    func() time.Time

	mu       sync.Mutex
	bindings map[string]dnsBinding // key: "<scopeKey>|<ip>"
	udpConn  *net.UDPConn
	tcpLn    net.Listener
	running  bool
	stopCh   chan struct{}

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
		cfg:      cfg,
		backend:  backend,
		nowFn:    time.Now,
		bindings: map[string]dnsBinding{},
	}
	r.compilePolicies()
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
func (r *DNSRouter) Start(ctx context.Context) error {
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
	r.udpConn = udpConn
	r.tcpLn = tcpLn
	r.stopCh = make(chan struct{})
	r.running = true
	r.mu.Unlock()

	go r.serveUDP(ctx, udpConn)
	go r.serveTCP(ctx, tcpLn)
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
	r.mu.Unlock()
	return DNSRouterStatus{
		Enabled:          r.cfg.DNSRouter.Enabled,
		Running:          running,
		Listen:           listen,
		PerSourceBinding: r.cfg.DNSRouter.PerSourceBinding,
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

	qname, hdr, err := extractDNSQuestion(wire)
	if err != nil {
		return buildDNSError(hdr, dnsmessage.RCodeFormatError), nil
	}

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

	respWire, err := r.forwardUpstreams(ctx, upstreams, wire)
	if err != nil {
		r.upstreamFailures.Add(1)
		return buildDNSError(hdr, dnsmessage.RCodeServerFailure), nil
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

func extractDNSQuestion(wire []byte) (string, dnsmessage.Header, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(wire)
	if err != nil {
		return "", dnsmessage.Header{}, err
	}
	q, err := p.Question()
	if err != nil {
		return "", hdr, err
	}
	return normalizeDomainName(q.Name.String()), hdr, nil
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
