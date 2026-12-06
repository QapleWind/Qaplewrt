package components

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

func fixture(t *testing.T, mutate func(*policy.Config)) (*Bundle, executor.Environment, error) {
	t.Helper()
	c, e := policy.Load("../../examples/components.yaml")
	if e != nil {
		t.Fatal(e)
	}
	if mutate != nil {
		mutate(c)
	}
	env, e := executor.LoadEnvironment("../../examples/executor-environment.yaml")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	env.Lease.ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano)
	source, e := policy.InspectDWSplit("../policy/testdata/dwsplit-1.4.4")
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "model")
	if e = executor.Init(dir, env, now); e != nil {
		t.Fatal(e)
	}
	state, e := executor.Status(dir)
	if e != nil {
		t.Fatal(e)
	}
	p, e := executor.BuildComponents(c, source, state, nil, now)
	if e != nil {
		return nil, env, e
	}
	b, e := Compile(c, p, env, source)
	return b, env, e
}
func TestComponentBundleHasSingleBusinessVersion(t *testing.T) {
	b, env, e := fixture(t, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = Validate(b, env); e != nil {
		t.Fatal(e)
	}
	if b.CanApply || b.ConfigDigest == "" || b.BusinessPlanDigest != b.Network.ControllerPlanDigest || len(b.Deployments) != 2 {
		t.Fatal("unbound artifacts")
	}
	for _, exit := range b.Config.Egresses {
		if exit.ID != "existing-default" && exit.Type != "software" {
			t.Fatal("software profile coerced into kernel tunnel")
		}
	}
	for _, mutate := range []func(*Bundle){func(b *Bundle) { b.Deployments[0].DNS += "unknown: true\n" }, func(b *Bundle) { b.Network.ControllerPlanDigest = "foreign" }, func(b *Bundle) { b.CanApply = true }, func(b *Bundle) { b.Config.Metadata.Version = "unbound" }} {
		bad := clone(*b)
		mutate(&bad)
		if Validate(&bad, env) == nil {
			t.Fatal("mutated bundle accepted")
		}
	}
	var core map[string]any
	if e = json.Unmarshal(b.Deployments[0].Core, &core); e != nil {
		t.Fatal(e)
	}
	if core["outbounds"].([]any)[0].(map[string]any)["type"] != "socks" {
		t.Fatal("protocol not preserved")
	}
}
func TestUnsupportedComponentSemanticsRejected(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*policy.Config)
	}{
		{"live", func(c *policy.Config) { c.Controller.Publishing.Enabled = true }},
		{"production", func(c *policy.Config) { c.Metadata.IllustrativeOnly = false }},
		{"credential", func(c *policy.Config) {
			c.Management.SoftwareNodes[0].SecretRefs = map[string]string{"password": "secret://lab/password"}
		}},
		{"domain_data_plane", func(c *policy.Config) { c.Applications[0].Domains.Suffix = []string{"ai.example"} }},
		{"source_dns", func(c *policy.Config) { c.Management.DNSPreview.ManagedRoutes[0].SourceScopeIDs = []string{"managed"} }},
		{"implicit_endpoint", func(c *policy.Config) { c.Management.DNSPreview.ServiceEndpoint.Address = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, e := fixture(t, tc.mutate); e == nil {
				t.Fatal("unsupported semantics accepted")
			}
		})
	}
}
func TestManualGroupRetainsMembersForExplicitSelection(t *testing.T) {
	b, _, e := fixture(t, func(c *policy.Config) {
		for i := range c.EgressGroups {
			if c.EgressGroups[i].ID == "us-ai" {
				c.EgressGroups[i].Selector = "manual"
				c.EgressGroups[i].Selected = "us-wg-02"
			}
		}
	})
	if e != nil {
		t.Fatal(e)
	}
	for _, g := range b.Config.EgressGroups {
		if g.ID == "us-ai" && (len(g.Members) != 2 || g.Selected != "us-wg-02") {
			t.Fatal("manual group truncated")
		}
	}
}
