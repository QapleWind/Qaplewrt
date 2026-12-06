package appliance

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"homelab-policy-controller/internal/flowruntime"
)

func (c *Controller) query(source string, wire []byte) []byte {
	q, name, e := flowruntime.Question(wire)
	if e != nil {
		return nil
	}
	fail := func(e error) []byte {
		log.Printf("dns_servfail client=%s name=%s error=%v", source, name, e)
		return flowruntime.Failure(q, dnsmessage.RCodeServerFailure)
	}
	if !slices.Contains(c.cfg.Clients, source) {
		return flowruntime.Failure(q, dnsmessage.RCodeRefused)
	}
	if q.Questions[0].Type == dnsmessage.TypeAAAA {
		return flowruntime.Failure(q, dnsmessage.RCodeSuccess)
	}
	managed := c.cfg.Pilot == nil || slices.Contains(c.cfg.Pilot.ManagedDomains, name)
	passthrough := c.cfg.Pilot != nil && c.cfg.Pilot.DNSPassthrough
	// IPv4/TCP pilot: suppress address hints which could bypass A publication.
	if q.Questions[0].Type == 64 || q.Questions[0].Type == 65 || (managed && q.Questions[0].Type == dnsmessage.TypeCNAME) {
		return flowruntime.Failure(q, dnsmessage.RCodeSuccess)
	}
	if q.Questions[0].Type != dnsmessage.TypeA && !passthrough {
		return flowruntime.Failure(q, dnsmessage.RCodeNotImplemented)
	}
	if !managed && !passthrough {
		return flowruntime.Failure(q, dnsmessage.RCodeRefused)
	}
	if !slices.Contains([]dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeCNAME, dnsmessage.TypeTXT, dnsmessage.TypeMX, dnsmessage.TypeSRV, dnsmessage.TypePTR, dnsmessage.TypeSOA, dnsmessage.TypeNS, 257}, q.Questions[0].Type) {
		return flowruntime.Failure(q, dnsmessage.RCodeRefused)
	}
	upstream := q
	id := make([]byte, 2)
	if _, e = rand.Read(id); e != nil {
		return fail(e)
	}
	upstream.ID = binary.BigEndian.Uint16(id)
	request, e := upstream.Pack()
	if e != nil {
		return fail(e)
	}
	conn, e := net.DialTimeout("tcp", c.cfg.Upstream, 2*time.Second)
	if e != nil {
		return fail(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	frame := make([]byte, 2+len(request))
	binary.BigEndian.PutUint16(frame, uint16(len(request)))
	copy(frame[2:], request)
	if _, e = conn.Write(frame); e != nil {
		return fail(e)
	}
	head := make([]byte, 2)
	if _, e = io.ReadFull(conn, head); e != nil {
		return fail(e)
	}
	reply := make([]byte, int(binary.BigEndian.Uint16(head)))
	if _, e = io.ReadFull(conn, reply); e != nil {
		return fail(e)
	}
	if !managed || q.Questions[0].Type != dnsmessage.TypeA {
		return passthroughReply(q, upstream, reply)
	}
	m, answers, _, e := flowruntime.Evidence(upstream, reply)
	if e != nil {
		return fail(e)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := []Learned{}
	now := time.Now().Unix()
	for _, l := range c.state.Learned {
		if l.Until > now {
			next = append(next, l)
		}
	}
	for _, a := range answers {
		if !c.cfg.target(a.Address) {
			return fail(fmt.Errorf("answer outside isolated target boundary"))
		}
		l := Learned{Source: source, Name: name, Address: a.Address, Until: now + int64(a.TTL)}
		found := false
		for i, old := range next {
			if old.Source == source && old.Name == name && old.Address == a.Address {
				next[i] = l
				found = true
			}
		}
		if !found {
			next = append(next, l)
		}
	}
	if len(next) > 128 {
		return fail(fmt.Errorf("DNS binding capacity exceeded"))
	}
	p, e := c.build(c.state.Policy, next)
	if e != nil {
		return fail(e)
	}
	if e = c.publish(p); e != nil {
		return fail(e)
	}
	for _, a := range answers {
		choices, e := c.choices(c.state.Policy, source, a.Address, name)
		if e != nil {
			return fail(e)
		}
		if slices.Contains(choices, "sdwan") {
			var s Status
			if e = c.call("egress", "GET", "/v1/status", nil, &s); e != nil {
				return fail(e)
			}
			if !s.Ready || !s.Health["sdwan"] {
				return fail(fmt.Errorf("SD-WAN core not ready"))
			}
		}
	}
	old := c.state
	c.state.Learned = next
	c.state.Plan = p
	if e = c.save(); e != nil {
		c.state = old
		_ = c.install(old.Plan)
		return fail(e)
	}
	// Spend publication latency from the TTL; never give a client a cache lease
	// longer than the kernel's confirmed authorization.
	elapsed := time.Now().Unix() - now
	for i := range m.Answers {
		ttl := int64(m.Answers[i].Header.TTL) - elapsed
		if ttl <= 0 {
			return fail(fmt.Errorf("DNS evidence expired before acknowledgement"))
		}
		m.Answers[i].Header.TTL = uint32(ttl)
	}
	m.ID = q.ID
	m.RecursionAvailable = true
	result, e := m.Pack()
	if e != nil {
		return fail(e)
	}
	log.Printf("dns_rules_ack client=%s name=%s digest=%s answers=%d", source, name, p.Digest, len(answers))
	return result
}

// Ordinary DNS queries never grant routing permissions. Validate the question
// pairing and strip unsolicited additional addresses even on this path.
func passthroughReply(original, upstream dnsmessage.Message, wire []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(wire) != nil || !m.Response || m.Truncated || m.ID != upstream.ID || m.OpCode != 0 || len(m.Questions) != 1 || m.Questions[0] != upstream.Questions[0] {
		return flowruntime.Failure(original, dnsmessage.RCodeServerFailure)
	}
	m.ID = original.ID
	m.AuthenticData = false
	m.Additionals = nil
	m.RecursionAvailable = true
	b, e := m.Pack()
	if e != nil {
		return flowruntime.Failure(original, dnsmessage.RCodeServerFailure)
	}
	return b
}

func (c *Controller) startDNS() error {
	udp, e := net.ListenPacket("udp4", c.cfg.DNSListen)
	if e != nil {
		return e
	}
	tcp, e := net.Listen("tcp4", c.cfg.DNSListen)
	if e != nil {
		udp.Close()
		return e
	}
	slots := make(chan struct{}, 16)
	go func() {
		for {
			b := make([]byte, 4096)
			n, addr, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					host, _, _ := net.SplitHostPort(addr.String())
					answer := c.query(host, b[:n])
					if len(answer) > 0 {
						_, _ = udp.WriteTo(answer, addr)
					}
				}()
			default:
			}
		}
	}()
	go func() {
		for {
			conn, e := tcp.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots; conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
					head := make([]byte, 2)
					if _, e := io.ReadFull(conn, head); e != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(head))
					if n > 4096 {
						return
					}
					b := make([]byte, n)
					if _, e := io.ReadFull(conn, b); e != nil {
						return
					}
					host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
					answer := c.query(host, b)
					if len(answer) == 0 {
						return
					}
					binary.BigEndian.PutUint16(head, uint16(len(answer)))
					_, _ = conn.Write(append(head, answer...))
				}()
			default:
				conn.Close()
			}
		}
	}()
	return nil
}
