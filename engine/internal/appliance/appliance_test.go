package appliance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homelab-policy-controller/internal/policy"
)

func fixture(t *testing.T) (*Controller, *policy.Config) {
	t.Helper()
	base := "../../../homelab-product/examples/pve/"
	cfg, e := Load(base + "controller.json")
	if e != nil {
		t.Fatal(e)
	}
	p, e := loadPolicy(base + "policy.json")
	if e != nil {
		t.Fatal(e)
	}
	return &Controller{cfg: cfg}, p
}
func TestSourceDomainAndPhysicalWAN(t *testing.T) {
	c, p := fixture(t)
	plan, e := c.build(p, []Learned{{Source: "192.168.1.250", Name: "login.lab.test", Address: "198.19.0.11", Until: time.Now().Add(time.Minute).Unix()}, {Source: "192.168.1.251", Name: "login.lab.test", Address: "198.19.0.11", Until: time.Now().Add(time.Minute).Unix()}})
	if e != nil {
		t.Fatal(e)
	}
	want := map[string]string{"192.168.1.250": "sdwan", "192.168.1.251": "b"}
	for _, f := range plan.Flows {
		if f.Destination == "198.19.0.11" && f.Choices[0] != want[f.Source] {
			t.Fatalf("source semantics lost: %+v", f)
		}
	}
}
func TestSharedAddressConflictAndExpiry(t *testing.T) {
	c, p := fixture(t)
	until := time.Now().Add(time.Minute).Unix()
	_, e := c.build(p, []Learned{{Source: "192.168.1.250", Name: "login.lab.test", Address: "198.19.0.11", Until: until}, {Source: "192.168.1.250", Name: "other.lab.test", Address: "198.19.0.11", Until: until}})
	if e == nil {
		t.Fatal("conflicting DNS evidence accepted")
	}
	plan, e := c.build(p, []Learned{{Source: "192.168.1.250", Name: "login.lab.test", Address: "198.19.0.11", Until: time.Now().Add(-time.Minute).Unix()}})
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range plan.Flows {
		if f.Destination == "198.19.0.11" {
			t.Fatal("expired evidence restored")
		}
	}
}
func TestRejectEscapeAndDirectFallback(t *testing.T) {
	c, p := fixture(t)
	plan, e := c.build(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []Flow{{Source: "192.168.1.250", Destination: "192.168.159.158", Port: 18083, Choices: []string{"sdwan"}}, {Source: "192.168.1.250", Destination: "198.19.0.11", Port: 18083, Choices: []string{"sdwan", "a"}}} {
		plan.Flows = []Flow{bad}
		plan.Digest = digest(plan)
		if validatePlan(c.cfg, plan) == nil {
			t.Fatalf("accepted unsafe flow %+v", bad)
		}
	}
}
func TestPartialApplyRestoresBothDevices(t *testing.T) {
	c, p := fixture(t)
	old, e := c.build(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	p.Metadata.Version = "next"
	next, e := c.build(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	c.state.Plan = old
	c.client = &http.Client{Timeout: time.Second}
	c.cfg.Agents = map[string]Endpoint{}
	file := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(file, []byte(strings.Repeat("x", 32)), 0600)
	digests := map[string]string{"edge": old.Digest, "egress": old.Digest}
	for _, role := range []string{"edge", "egress"} {
		role := role
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				var got Plan
				_ = json.NewDecoder(r.Body).Decode(&got)
				if role == "edge" && got.Digest == next.Digest {
					http.Error(w, "fixture rejection", 409)
					return
				}
				digests[role] = got.Digest
			}
			respond(w, Status{Role: role, Ready: true, Digest: digests[role]})
		}))
		defer srv.Close()
		c.cfg.Agents[role] = Endpoint{URL: srv.URL, TokenFile: file}
	}
	if c.publish(next) == nil {
		t.Fatal("partial publish reported success")
	}
	for role, d := range digests {
		if d != old.Digest {
			t.Fatalf("%s not rolled back", role)
		}
	}
}
func TestAuthenticationRequired(t *testing.T) {
	handler := authorized(strings.Repeat("x", 32), func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	r := httptest.NewRequest("POST", "/v1/apply", nil)
	w := httptest.NewRecorder()
	handler(w, r)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
}

func TestKernelReadbackIgnoresCountersButDetectsRuleChange(t *testing.T) {
	a := `{"nftables":[{"metainfo":{"version":"1.0.6"}},{"set":{"name":"flows_sdwan","handle":4,"elem":[{"elem":{"val":{"concat":["192.168.1.250","198.19.0.14",18083]},"timeout":60,"expires":55}}]}},{"rule":{"handle":7,"expr":[{"counter":{"packets":2,"bytes":100}},{"drop":null}]}}]}`
	b := strings.ReplaceAll(strings.ReplaceAll(a, `"packets":2`, `"packets":99`), `"expires":55`, `"expires":12`)
	sa, sets, e := kernelShape(a)
	if e != nil {
		t.Fatal(e)
	}
	sb, _, e := kernelShape(b)
	if e != nil || sa != sb {
		t.Fatal("transient counters invalidated readback")
	}
	if !sets["flows_sdwan"]["192.168.1.250/198.19.0.14/18083"] {
		t.Fatal("dynamic tuple not decoded")
	}
	altered := strings.ReplaceAll(a, `"drop":null`, `"accept":null`)
	sc, _, _ := kernelShape(altered)
	if sc == sa {
		t.Fatal("rule modification not detected")
	}
}
func TestDisabledAndManualMembersPreservePolicyMeaning(t *testing.T) {
	c, p := fixture(t)
	for i := range p.Egresses {
		if p.Egresses[i].ID == "wan-a" {
			p.Egresses[i].Enabled = false
		}
	}
	choices, e := c.choices(p, "192.168.1.252", "198.19.0.30", "")
	if e != nil || len(choices) != 1 || choices[0] != "b" {
		t.Fatalf("disabled WAN eligible: %v %v", choices, e)
	}
	for i := range p.Egresses {
		if p.Egresses[i].ID == "wan-a" {
			p.Egresses[i].Enabled = true
		}
	}
	p.EgressGroups[0].Selector = "manual"
	p.EgressGroups[0].Selected = "wan-b"
	choices, e = c.choices(p, "192.168.1.252", "198.19.0.30", "")
	if e != nil || len(choices) != 1 || choices[0] != "b" {
		t.Fatalf("manual selection lost: %v %v", choices, e)
	}
}
