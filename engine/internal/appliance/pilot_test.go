package appliance

import (
	"encoding/binary"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"testing"
)

func TestPilotScopeIsExplicitAndSingleClient(t *testing.T) {
	path := "../../../homelab-product/examples/pve-dual/controller.json"
	c, e := Load(path)
	if e != nil {
		t.Fatal(e)
	}
	p, e := loadPolicy("../../../homelab-product/examples/pve-dual/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := (&Controller{cfg: c}).build(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range append(plan.Flows, plan.Defaults...) {
		if f.Source != "192.168.1.250" {
			t.Fatal("other client managed")
		}
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Clients = append(c.Clients, "192.168.1.251") },
		func(c *Config) { c.TargetCIDR = "0.0.0.0/0" },
		func(c *Config) { c.TargetCIDR = "192.168.159.0/24" },
		func(c *Config) { c.Listen = "0.0.0.0:18088" },
		func(c *Config) { c.Agents["edge"] = Endpoint{URL: "http://192.168.159.1:18090", TokenFile: "x"} },
	} {
		bad, e := Load(path)
		if e != nil {
			t.Fatal(e)
		}
		mutate(&bad)
		if bad.validate() == nil {
			t.Fatal("escaped pilot boundary")
		}
	}
	c.Lab = false
	c.TargetCIDR = "203.0.113.0/24" // configuration portability, no network calls
	for i := range c.Guards {
		c.Guards[i].CIDR = c.TargetCIDR
	}
	c.StaticTargets = []string{"203.0.113.30"}
	if e = c.validate(); e != nil {
		t.Fatal(e)
	}
}

func TestPilotDNSNormalQueriesAndResponsePairing(t *testing.T) {
	cfg, e := Load("../../../homelab-product/examples/pve-dual/controller.json")
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	cfg.Upstream = listener.Addr().String()
	c := &Controller{cfg: cfg}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		head := make([]byte, 2)
		if _, e = io.ReadFull(conn, head); e != nil {
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(head))
		if _, e = io.ReadFull(conn, buf); e != nil {
			return
		}
		var m dnsmessage.Message
		_ = m.Unpack(buf)
		m.Response = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.TXTResource{TXT: []string{"ordinary-ok"}}}}
		b, _ := m.Pack()
		binary.BigEndian.PutUint16(head, uint16(len(b)))
		_, _ = conn.Write(append(head, b...))
	}()
	query := func(source, name string, typ dnsmessage.Type) dnsmessage.Message {
		n, _ := dnsmessage.NewName(name + ".")
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
		wire, _ := q.Pack()
		var got dnsmessage.Message
		if e = got.Unpack(c.query(source, wire)); e != nil {
			t.Fatal(e)
		}
		return got
	}
	got := query("192.168.1.250", "ordinary.lab.test", dnsmessage.TypeTXT)
	if got.ID != 42 || len(got.Answers) != 1 || len(c.state.Learned) != 0 {
		t.Fatal("ordinary query lost or granted routing")
	}
	<-done
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, 64, 65} {
		got = query("192.168.1.250", "login.lab.test", typ)
		if got.RCode != dnsmessage.RCodeSuccess || len(got.Answers) != 0 {
			t.Fatal("IPv4-only pilot leaked address hints")
		}
	}
	got = query("192.168.1.251", "ordinary.lab.test", dnsmessage.TypeA)
	if got.RCode != dnsmessage.RCodeRefused {
		t.Fatal("non-pilot client accepted")
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 12}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("ordinary.lab.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	bad := q
	bad.ID++
	bad.Response = true
	wire, _ := bad.Pack()
	var m dnsmessage.Message
	_ = m.Unpack(passthroughReply(q, q, wire))
	if m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("unmatched answer accepted")
	}
}
