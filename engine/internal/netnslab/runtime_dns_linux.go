//go:build linux

package netnslab

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"homelab-policy-controller/internal/flowruntime"
	"homelab-policy-controller/internal/policy"
)

func (l *Lab) RuntimeDNS(ctx context.Context, source string, wire []byte) ([]byte, error) {
	q, name, e := flowruntime.Question(wire)
	if e != nil {
		return nil, e
	}
	fail := func(err error) ([]byte, error) { return flowruntime.Failure(q, dnsmessage.RCodeServerFailure), err }
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, e := l.coordinate()
	if e != nil {
		return fail(e)
	}
	defer unlock()
	b, e := l.runtimeBundle()
	if e != nil {
		return fail(e)
	}
	if l.journal.Phase != "confirmed" || l.components.Phase != "confirmed" || l.components.Confirmed.Digest != b.Digest {
		return fail(fmt.Errorf("runtime publication is not confirmed"))
	}
	now, e := bootUptime()
	if e != nil {
		return fail(e)
	}
	state := l.runtime.State
	lease, ok := state.Clients[source]
	if !ok || lease.Blocked || lease.Until <= int64(now) {
		return fail(fmt.Errorf("DNS source has no current lease"))
	}
	l.runtime.Queries++
	// IPv4-only execution returns no AAAA data, so an unmanaged IPv6 answer can
	// never escape the policy through this front.
	if q.Questions[0].Type == dnsmessage.TypeAAAA {
		return flowruntime.Failure(q, dnsmessage.RCodeSuccess), nil
	}
	local, privatePTR := runtimeLocal(&b.Config, name, q.Questions[0].Type)
	if privatePTR {
		known := false
		for _, record := range b.Config.Management.DNSPreview.LocalRecords {
			if runtimeName(record.Name) == name && strings.EqualFold(record.Type, "PTR") {
				known = true
			}
		}
		if !known {
			return flowruntime.Failure(q, dnsmessage.RCodeNameError), nil
		}
	}
	d := policy.Decision{Outcome: "preserve_existing_behavior"}
	if !local {
		d, e = state.Decision(&b.Config, source, name, "", int64(now))
		if e != nil {
			return fail(e)
		}
		if d.EgressGroup == "" || (d.Outcome != "select_egress" && !flowruntime.Delegated(d)) {
			return fail(fmt.Errorf("no observed healthy member for DNS policy"))
		}
	}
	proxy := d.Outcome == "select_egress"
	observedInstance := ""
	if proxy {
		processes, err := l.ownedProcesses()
		if err != nil {
			return fail(err)
		}
		identity := ""
		for _, deployment := range b.Deployments {
			if deployment.Egress == d.Egress {
				for _, p := range processes {
					if p.role == deployment.Role && p.argv[0] == "/components/sing-box" {
						identity = fmt.Sprint(p.pid, ":", p.start)
					}
				}
			}
		}
		observedInstance = identity
		if identity == "" || state.Members[d.Egress].Instance != identity {
			return fail(fmt.Errorf("observed core instance has changed"))
		}
	}
	roles := []string{"t1", "t2"}
	if proxy {
		roles = nil
		for _, deployment := range b.Deployments {
			if deployment.Egress == d.Egress {
				roles = append(roles, deployment.Role)
			}
		}
	}
	// Query identifiers are independent of the caller, and ECS/additional
	// records cannot select or spoof an AGH profile.
	upstream := q
	upstream.Questions = slices.Clone(q.Questions)
	id := make([]byte, 2)
	if _, e = rand.Read(id); e != nil {
		return fail(e)
	}
	upstream.ID = binary.BigEndian.Uint16(id)
	upstream.Questions[0].Name, _ = dnsmessage.NewName(name + ".")
	request, _ := upstream.Pack()
	var reply []byte
	for _, role := range roles {
		args := []string{"netns", "exec", l.names[role], "/hpc-agent", "dns-fetch", "--role", role, "--dns-intent", l.componentDir(b, role) + "/desired-agh.yaml"}
		if proxy {
			args = append(args, "--proxy-profile")
		}
		raw, err := l.command(ctx, string(request), l.ip, args...)
		if err != nil {
			e = err
			continue
		}
		var got struct {
			Wire []byte `json:"wire"`
		}
		if err = json.Unmarshal(raw, &got); err != nil {
			e = err
			continue
		}
		reply = got.Wire
		e = nil
		break
	}
	if e != nil || len(reply) == 0 {
		return fail(fmt.Errorf("AGH backend unavailable: %w", e))
	}
	var answer dnsmessage.Message
	if answer.Unpack(reply) != nil || !answer.Response || answer.ID != upstream.ID || len(answer.Questions) != 1 || answer.Questions[0] != upstream.Questions[0] {
		return fail(fmt.Errorf("AGH response identity mismatch"))
	}
	if q.Questions[0].Type != dnsmessage.TypeA || local {
		answer.ID = q.ID
		answer.Questions = q.Questions
		answer.Additionals = nil
		answer.AuthenticData = false
		out, e := answer.Pack()
		return out, e
	}
	answer, addresses, chain, e := flowruntime.Evidence(upstream, reply)
	if e != nil {
		return fail(e)
	}
	// An alias which independently matches another explicit domain policy cannot
	// silently change the original decision. Ordinary CDN aliases inherit it.
	for i, alias := range chain {
		if i == 0 {
			continue
		}
		aliasDecision, err := state.Decision(&b.Config, source, alias, "", int64(now))
		if err != nil {
			return fail(err)
		}
		explicit := false
		for _, e := range aliasDecision.Evidence {
			if strings.Contains(e.Kind, "domain") {
				explicit = true
			}
		}
		if explicit && aliasDecision.EgressGroup != d.EgressGroup {
			return fail(fmt.Errorf("CNAME crosses conflicting policy"))
		}
	}
	if proxy {
		ps, err := l.ownedProcesses()
		if err != nil {
			return fail(err)
		}
		for _, deployment := range b.Deployments {
			if deployment.Egress == d.Egress && coreIdentity(ps, deployment.Role) != observedInstance {
				return fail(fmt.Errorf("core instance changed before DNS acknowledgement"))
			}
		}
	}
	commitTime, e := bootUptime()
	if e != nil {
		return fail(e)
	}
	next := deep(state)
	bindErr := next.Bind(&b.Config, source, name, addresses, state.Epoch, lease.ID, lease.Version, int64(commitTime))
	if bindErr != nil && !errors.Is(bindErr, flowruntime.ErrConflict) {
		return fail(bindErr)
	}
	l.runtime.State = next
	if bindErr != nil {
		l.runtime.Refused++
	}
	if e = l.runtimeApply(ctx); e != nil {
		return fail(e)
	}
	if bindErr != nil {
		pairs := map[string]bool{}
		for _, binding := range next.Bindings {
			if binding.Source == source && binding.Conflict {
				pairs[binding.Address] = true
			}
		}
		for address := range pairs {
			if err := l.clearRuntimeFlows(ctx, source, address); err != nil {
				return fail(err)
			}
		}
		return fail(bindErr)
	}
	// Do not advertise more lease lifetime than was actually acknowledged.
	end := lease.Until
	for _, a := range addresses {
		end = min(end, int64(commitTime)+int64(time.Duration(a.TTL)*time.Second))
	}
	if os.Getenv("HPC_COMPONENT_TEST") == "1" && os.Getenv("HPC_RUNTIME_TEST_ACK_DELAY") == "1" {
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(2100 * time.Millisecond):
		}
	}
	done, _ := bootUptime()
	minimum := end
	if !runtimeException(&b.Config, source) {
		minimum = min(minimum, state.Pulse+int64(flowruntime.Freshness(&b.Config)))
	}
	if proxy {
		minimum = min(minimum, state.Members[d.Egress].Observed+int64(flowruntime.Freshness(&b.Config)), state.Pulse+int64(flowruntime.Freshness(&b.Config)))
	}
	if minimum-int64(done) <= int64(150*time.Millisecond) {
		return fail(fmt.Errorf("DNS binding or supervision expired before acknowledgement"))
	}
	if proxy {
		decision, err := next.Decision(&b.Config, source, name, "", int64(done))
		if err != nil || decision.Egress != d.Egress {
			return fail(fmt.Errorf("selected egress evidence changed before acknowledgement"))
		}
	}
	remaining := uint32(0)
	if end > int64(done) {
		remaining = uint32((end - int64(done)) / int64(time.Second))
	}
	for i := range answer.Answers {
		answer.Answers[i].Header.TTL = min(answer.Answers[i].Header.TTL, remaining)
	}
	answer.ID = q.ID
	answer.Questions = q.Questions
	return answer.Pack()
}

// ServeRuntimeDNS is a bounded private helper in the owned router namespace.
// Busy coordination or queue exhaustion responds SERVFAIL; no reply precedes
// the binding transaction and kernel readback.
func ServeRuntimeDNS(ctx context.Context, dir string) error {
	l, e := openPersistentWait(ctx, dir, true)
	if e != nil {
		return e
	}
	_ = l.Release()
	udp, e := net.ListenPacket("udp4", "192.0.2.1:15553")
	if e != nil {
		return e
	}
	defer udp.Close()
	tcp, e := net.Listen("tcp4", "192.0.2.1:15553")
	if e != nil {
		return e
	}
	defer tcp.Close()
	go func() { <-ctx.Done(); udp.Close(); tcp.Close() }()
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	defer func() { udp.Close(); tcp.Close(); wg.Wait() }()
	handle := func(source string, wire []byte) []byte {
		q, _, err := flowruntime.Question(wire)
		if err != nil {
			return nil
		}
		request, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		l, err := openPersistentWait(request, dir, true)
		if err != nil {
			return flowruntime.Failure(q, dnsmessage.RCodeServerFailure)
		}
		defer l.Release()
		out, err := l.RuntimeDNS(request, source, wire)
		if err != nil && len(out) == 0 {
			return flowruntime.Failure(q, dnsmessage.RCodeServerFailure)
		}
		return out
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			wire := make([]byte, 4096)
			n, peer, err := udp.ReadFrom(wire)
			if err != nil {
				return
			}
			host, _, err := net.SplitHostPort(peer.String())
			if err != nil {
				continue
			}
			select {
			case slots <- struct{}{}:
				wg.Add(1)
				go func(data []byte, peer net.Addr, host string) {
					defer wg.Done()
					defer func() { <-slots }()
					out := handle(host, data)
					if len(out) > 512 {
						var q dnsmessage.Message
						if q.Unpack(data) == nil {
							q.Response = true
							q.Truncated = true
							q.Answers = nil
							q.Additionals = nil
							out, _ = q.Pack()
						}
					}
					if len(out) > 0 {
						_, _ = udp.WriteTo(out, peer)
					}
				}(slices.Clone(wire[:n]), peer, host)
			default:
				q, _, err := flowruntime.Question(wire[:n])
				if err == nil {
					_, _ = udp.WriteTo(flowruntime.Failure(q, dnsmessage.RCodeServerFailure), peer)
				}
			}
		}
	}()
	for {
		conn, err := tcp.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				size := make([]byte, 2)
				if _, e := io.ReadFull(conn, size); e != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(size))
				if n > 4096 || n < 12 {
					return
				}
				wire := make([]byte, n)
				if _, e := io.ReadFull(conn, wire); e != nil {
					return
				}
				host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
				out := handle(host, wire)
				binary.BigEndian.PutUint16(size, uint16(len(out)))
				_, _ = conn.Write(append(size, out...))
			}()
		default:
			conn.Close()
		}
	}
}

func runtimeLocal(c *policy.Config, name string, typ dnsmessage.Type) (bool, bool) {
	for _, suffix := range c.Management.DNSPreview.LocalNamespaces {
		suffix = runtimeName(suffix)
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true, false
		}
	}
	for _, r := range c.Management.DNSPreview.LocalRecords {
		if runtimeName(r.Name) == name {
			return true, typ == dnsmessage.TypePTR
		}
	}
	if typ == dnsmessage.TypePTR && strings.HasSuffix(name, ".in-addr.arpa") {
		labels := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
		if len(labels) == 4 {
			ip, e := netip.ParseAddr(labels[3] + "." + labels[2] + "." + labels[1] + "." + labels[0])
			if e == nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || netip.MustParsePrefix("192.0.2.0/24").Contains(ip)) {
				return true, true
			}
		}
	}
	return false, false
}

func runtimeName(value string) string {
	name, e := policy.NormalizeDomain(value)
	if e != nil {
		return ""
	}
	return name
}
