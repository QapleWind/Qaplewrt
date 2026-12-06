package flowruntime

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

func runtimeFixture(t *testing.T) (*policy.Config, *State, int64) {
	t.Helper()
	c, e := policy.Load("../../examples/runtime.yaml")
	if e != nil {
		t.Fatal(e)
	}
	now := int64(10 * time.Second)
	s, e := New(c, "fixed-bundle", 1, []Lease{{Source: "192.0.2.20", ID: "a", Until: now + int64(time.Minute)}, {Source: "192.0.2.21", ID: "b", Until: now + int64(time.Minute)}}, now)
	if e != nil {
		t.Fatal(e)
	}
	s.Pulse = now
	for id := range s.Members {
		m := s.Members[id]
		m.Instance = id + "-fixture"
		s.Members[id] = m
		s.Sample(c, id, true, now-int64(time.Second))
		s.Sample(c, id, true, now)
	}
	return c, s, now
}
func TestObservedHealthHysteresisAndFreshness(t *testing.T) {
	c, s, now := runtimeFixture(t)
	selectExit := func(at int64, want string) {
		t.Helper()
		d, e := s.Decision(c, "192.0.2.20", "foo.ai.example", "", at)
		if e != nil || d.Egress != want {
			t.Fatalf("got %+v %v, want %s", d, e, want)
		}
	}
	selectExit(now, "us-wg-01")
	s.Sample(c, "us-wg-01", false, now)
	selectExit(now, "us-wg-01")
	s.Sample(c, "us-wg-01", false, now+1)
	selectExit(now+1, "us-wg-02")
	s.Sample(c, "us-wg-01", true, now+int64(time.Second))
	s.Sample(c, "us-wg-01", true, now+int64(time.Second)+1)
	selectExit(now+int64(time.Second)+1, "us-wg-02")
	s.Sample(c, "us-wg-01", true, now+int64(3*time.Second))
	selectExit(now+int64(3*time.Second), "us-wg-01")
	selectExit(now+int64(20*time.Second), "")
}
func TestLeaseFencingAndSharedIPQuarantine(t *testing.T) {
	c, s, now := runtimeFixture(t)
	a := []Answer{{"198.51.100.20", 10}}
	if e := s.Bind(c, "192.0.2.20", "foo.ai.example", a, 1, "a", 1, now); e != nil {
		t.Fatal(e)
	}
	if e := s.Bind(c, "192.0.2.21", "domestic.example", a, 1, "b", 1, now); e != nil {
		t.Fatal("different source was conflated", e)
	}
	if e := s.Bind(c, "192.0.2.20", "domestic.example", a, 1, "a", 1, now); e == nil {
		t.Fatal("same-source incompatible shared IP accepted")
	}
	env, e := executor.LoadEnvironment("../../examples/executor-environment.yaml")
	if e != nil {
		t.Fatal(e)
	}
	sets := Elements(c, env, s, now)
	for name, v := range sets {
		if name == "revoked" {
			continue
		}
		if v["192.0.2.20 . 198.51.100.20"] != 0 {
			t.Fatal("conflicting old authorization retained")
		}
	}
	if sets["delegated"]["192.0.2.21 . 198.51.100.20"] == 0 {
		t.Fatal("other client lost its independent binding")
	}
	if e = s.Rotate("192.0.2.20", "new", now+int64(time.Minute), now); e != nil {
		t.Fatal(e)
	}
	if e = s.Bind(c, "192.0.2.20", "foo.ai.example", a, 1, "a", 1, now); e == nil {
		t.Fatal("old lease authorized")
	}
	if e = s.Bind(c, "192.0.2.20", "foo.ai.example", a, 0, "new", 2, now); e == nil {
		t.Fatal("old runtime epoch authorized")
	}
	s.Expire(now + int64(11*time.Second))
	if len(s.Bindings) != 0 {
		t.Fatal("expired binding survived")
	}
}
func TestCNAMEEvidenceUsesShortestTTLAndRejectsPoison(t *testing.T) {
	name := func(s string) dnsmessage.Name {
		n, e := dnsmessage.NewName(s)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: name("app.ai.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	response := q
	response.Response = true
	response.Answers = []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: name("app.ai.example."), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 3}, Body: &dnsmessage.CNAMEResource{CNAME: name("edge.cdn.example.")}},
		{Header: dnsmessage.ResourceHeader{Name: name("edge.cdn.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 99}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 20}}},
		{Header: dnsmessage.ResourceHeader{Name: name("unrelated.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 999}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 99}}},
	}
	wire, _ := response.Pack()
	reply, ips, _, e := Evidence(q, wire)
	if e != nil || len(ips) != 1 || ips[0].TTL != 3 || len(reply.Answers) != 2 {
		t.Fatalf("bad CNAME evidence: %+v %v", ips, e)
	}
	response.Answers = response.Answers[:1]
	wire, _ = response.Pack()
	if _, _, _, e = Evidence(q, wire); e == nil {
		t.Fatal("incomplete CNAME accepted")
	}
	response.ID++
	wire, _ = response.Pack()
	if _, _, _, e = Evidence(q, wire); e == nil {
		t.Fatal("wrong transaction accepted")
	}
}

func TestManualSelectionAndInstanceFencing(t *testing.T) {
	c, s, now := runtimeFixture(t)
	for i := range c.EgressGroups {
		if c.EgressGroups[i].ID == "us-ai" {
			c.EgressGroups[i].Selector = "manual"
			c.EgressGroups[i].Selected = "us-wg-01"
		}
	}
	if e := s.Bind(c, "192.0.2.20", "foo.ai.example", []Answer{{"198.51.100.20", 30}}, 1, "a", 1, now); e != nil {
		t.Fatal(e)
	}
	s.Observe(c, "us-wg-01", "new-core-instance", true, true, now)
	d, e := s.Decision(c, "192.0.2.20", "foo.ai.example", "", now)
	if e != nil || d.Outcome != "block" {
		t.Fatal("new instance inherited old healthy state", d, e)
	}
	env, e := executor.LoadEnvironment("../../examples/executor-environment.yaml")
	if e != nil {
		t.Fatal(e)
	}
	for name, set := range Elements(c, env, s, now) {
		if name != "allow_1" && name != "allow_2" && name != "selected_1" && name != "selected_2" {
			continue
		}
		if len(set) > 0 {
			t.Fatal("manual failure allowed the other healthy member")
		}
	}
}

func TestFullCapacityStillRevokesConflictingAuthorization(t *testing.T) {
	c, s, now := runtimeFixture(t)
	if e := s.Bind(c, "192.0.2.20", "full.ai.example", []Answer{{"198.51.100.20", 30}}, 1, "a", 1, now); e != nil {
		t.Fatal(e)
	}
	for i := 1; i < MaxBindings; i++ {
		s.Bindings = append(s.Bindings, Binding{Source: "192.0.2.21", Address: fmt.Sprint("203.0.113.", i), Domain: fmt.Sprint("capacity-", i, ".example"), LeaseID: "b", LeaseVersion: 1, Group: "legacy-default", Until: now + int64(30*time.Second)})
	}
	e := s.Bind(c, "192.0.2.20", "conflicting.example", []Answer{{"198.51.100.20", 30}}, 1, "a", 1, now)
	if !errors.Is(e, ErrConflict) || !s.Bindings[0].Conflict || len(s.Bindings) > MaxBindings {
		t.Fatal("capacity prevented conflict revocation", e)
	}
}

func TestCoreDisappearancePreservesHoldDown(t *testing.T) {
	c, s, now := runtimeFixture(t)
	c.Health.HoldDownSeconds = 20
	s.Observe(c, "us-wg-01", "", false, true, now)
	deadline := s.Members["us-wg-01"].RecoverAfter
	s.Observe(c, "us-wg-01", "replacement", true, true, now+int64(time.Second))
	s.Observe(c, "us-wg-01", "replacement", true, true, now+int64(2*time.Second))
	if s.Members["us-wg-01"].State == "healthy" || s.Members["us-wg-01"].RecoverAfter < deadline {
		t.Fatal("replacement core erased the outstanding hold-down")
	}
}
