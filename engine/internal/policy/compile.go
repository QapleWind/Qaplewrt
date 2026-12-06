package policy

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
)

type Resource struct {
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	Owner   string          `json:"owner"`
	Desired json.RawMessage `json:"desired"`
}
type CompiledRule struct {
	Policy               Policy   `json:"policy"`
	SourceIPv4           []string `json:"source_ipv4"`
	SourceIPv6           []string `json:"source_ipv6"`
	DestinationSemantics string   `json:"destination_semantics"`
}
type Plan struct {
	SchemaVersion string       `json:"schema_version"`
	Mode          string       `json:"mode"`
	CanApply      bool         `json:"can_apply"`
	ConfigVersion string       `json:"config_version"`
	ConfigDigest  string       `json:"config_digest"`
	Digest        string       `json:"digest"`
	State         string       `json:"state"`
	Blockers      []Diagnostic `json:"blockers"`
	Diagnostics   []Diagnostic `json:"diagnostics"`
	Resources     []Resource   `json:"resources"`
	Limitations   []string     `json:"limitations"`
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
func resource(kind, id, owner string, v any) Resource {
	b, _ := json.Marshal(v)
	return Resource{kind, id, owner, b}
}

func Compile(c *Config) (*Plan, Report) {
	r := Validate(c)
	if !r.Valid {
		return nil, r
	}
	p := &Plan{SchemaVersion: "hpc.plan/v1alpha1", Mode: "offline", CanApply: false, ConfigVersion: c.Metadata.Version, ConfigDigest: digest(c), State: "compiled_offline", Diagnostics: r.Diagnostics, Blockers: []Diagnostic{}, Resources: []Resource{}, Limitations: []string{
		"此计划是后端中间表示，不是 nft、ip rule、DNS 或设备可执行脚本。",
		"期望状态已编译；applied/verified 均未知。资源、拓扑、dwsplit 和 NSS 未经实机验证。",
		"DNS 名称不能无损投影为全局目标 IP 集合；共享 IP、排除项、缓存与首连接时序需后续适配验证。",
		"失败动作是策略意图；尚未生成或验证阻断路由、防火墙保障、回程、NAT、endpoint 和本地回滚。",
	}}
	block := func(code, path, msg string) { p.Blockers = append(p.Blockers, Diagnostic{"blocker", code, path, msg}) }
	block("offline_only", "controller", "offline/read_only/publishing disabled; this binary has no deploy or device execution capability")
	block("backend_unimplemented", "execution", "device backend, capability verification, drift checks and local rollback are not implemented")
	if c.Metadata.IllustrativeOnly {
		block("illustrative_only", "metadata", "example configuration is not deployment inventory")
	}
	lease := c.Execution.ResourceLease
	if !lease.Verified || lease.MarkMask == nil || *lease.MarkMask == 0 || len(lease.RouteTableIDs) == 0 || len(lease.IPRulePriorityRange) != 2 || lease.NFTHookPriority == nil || c.Execution.ResourceNamespace == "" {
		block("resource_lease_missing", "execution.resource_lease", "requires verified mask, route tables, rule range, hook priority and namespace; nothing is allocated automatically")
	}
	if !c.Execution.DWSplitContract.ExplicitPolicySkipVerified || c.Execution.DWSplitContract.ImplementationVersion == "" {
		block("dwsplit_contract_unverified", "execution.dwsplit_contract", "existing ownership, mark preservation and policy skip contract are unverified")
	}
	if !c.Execution.Rollout.RequireLocalRollback || !c.Execution.Rollout.RequirePostApplyVerification || c.Execution.Rollout.CanarySourceScope == "" {
		block("rollout_incomplete", "execution.rollout", "canary scope, local rollback and post-apply verification are required")
	}
	if c.DNS.FrontResolverNode == "" || len(c.DNS.FrontListenAddresses) == 0 {
		block("dns_path_unverified", "dns", "DNS ingress and source identity are not verified")
	}
	for _, n := range c.Nodes {
		p.Resources = append(p.Resources, resource("node", n.ID, "inventory", n))
		if n.CapabilityDigest == "" || n.ExpectedFirewallBackend != "nftables" || len(n.LANTransitInterfaces) == 0 || n.Backend != "nftables_native" {
			block("node_capability_unverified", "nodes."+n.ID, "native nftables capability digest, transit interfaces and backend are not confirmed")
		}
	}
	scopes := map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = s
		p.Resources = append(p.Resources, resource("source_scope", s.ID, "hpc", s))
	}
	for _, a := range c.Applications {
		p.Resources = append(p.Resources, resource("application_classifier", a.ID, "hpc", a))
		for _, f := range []string{"ipv4", "ipv6"} {
			cidrs := a.IPv4CIDRs
			if f == "ipv6" {
				cidrs = a.IPv6CIDRs
			}
			p.Resources = append(p.Resources, resource("target_set_intent", a.ID+"/"+f, "hpc-declaration/local-dns-elements", struct {
				Family     string   `json:"family"`
				Static     []string `json:"static_cidrs"`
				DynamicDNS bool     `json:"dynamic_dns"`
				TTL        string   `json:"ttl_strategy"`
			}{f, cidrs, len(a.Domains.Exact)+len(a.Domains.Suffix) > 0, c.DNS.TTLStrategy}))
		}
		if len(a.Domains.Exact)+len(a.Domains.Suffix) > 0 {
			p.Resources = append(p.Resources, resource("dns_binding_intent", a.ID, "local-dns-adapter", a.Domains))
			block("dns_projection_unverified", "applications."+a.ID, "nftset projection, shared IP conflicts, DNS cache and TTL lifecycle require target-version validation")
		}
		if len(a.ASNs) > 0 && len(c.DataSets) == 0 {
			block("data_unavailable", "applications."+a.ID, "ASN classification has no local dataset")
		}
	}
	for _, d := range c.DataSets {
		p.Resources = append(p.Resources, resource("classification_data", d.ID, "hpc", struct {
			Data   DataSet `json:"data"`
			Digest string  `json:"digest"`
		}{d, digest(d)}))
	}
	for _, u := range c.Underlays {
		p.Resources = append(p.Resources, resource("underlay_intent", u.ID, u.RouteOwner, u))
	}
	for _, e := range c.Egresses {
		p.Resources = append(p.Resources, resource("egress_intent", e.ID, e.Ownership, e))
		if e.Type == "wireguard" {
			if !e.Enabled || e.Interface == "" || e.EndpointSecretRef == "" || len(e.AddressFamilies) == 0 {
				block("egress_unresolved", "egresses."+e.ID, "member is disabled or lacks interface, endpoint reference or explicit protocol families")
			}
			if _, ok := lease.MarkValues[e.ID]; !ok {
				block("mark_unallocated", "egresses."+e.ID, "member has no explicit mark encoding")
			}
			for _, u := range c.Underlays {
				if u.ID == e.Underlay && u.Interface == "" {
					block("underlay_unresolved", "underlays."+u.ID, "physical interface is unknown")
				}
			}
		}
	}
	for _, g := range c.EgressGroups {
		p.Resources = append(p.Resources, resource("egress_group", g.ID, "hpc", g))
	}
	for _, rule := range c.Policies {
		if !rule.Enabled {
			continue
		}
		v4, v6, _ := expandScope(scopes, rule.Match.SourceScope, map[string]bool{})
		for _, f := range families(rule.Match.AddressFamilies) {
			if !scopeComplete(scopes, rule.Match.SourceScope, f) {
				block("source_unresolved", "policies."+rule.ID, "source scope or an included scope lacks "+f+" prefixes; VLAN ID does not imply subnet")
			}
		}
		if len(rule.Match.ASNs)+len(rule.Match.Regions)+len(rule.Match.Carriers) > 0 && len(c.DataSets) == 0 {
			block("data_unavailable", "policies."+rule.ID, "target metadata classification has no local dataset")
		}
		p.Resources = append(p.Resources, resource("policy_rule", rule.ID, "hpc", CompiledRule{rule, v4, v6, "source AND family AND (any_destination OR application OR cidr OR asn OR region OR carrier); excludes apply only to domain evidence"}))
	}
	p.Resources = append(p.Resources, resource("execution_contract", "controller", "hpc", c.Execution), resource("dns_contract", "controller", "local-dns-adapter", c.DNS), resource("health_contract", "controller", "future-local-executor", c.Health))
	if c.Management != nil {
		p.Resources = append(p.Resources, resource("management_intent", "offline-management", "hpc", c.Management))
		block("management_adapters_unverified", "management", "software and DNS output are offline fragments/intents; no device application")
	}
	slices.SortFunc(p.Resources, func(a, b Resource) int {
		if x := cmp.Compare(a.Kind, b.Kind); x != 0 {
			return x
		}
		return cmp.Compare(a.ID, b.ID)
	})
	slices.SortFunc(p.Blockers, func(a, b Diagnostic) int {
		if x := cmp.Compare(a.Path, b.Path); x != 0 {
			return x
		}
		return cmp.Compare(a.Code, b.Code)
	})
	p.Digest = digest(*p)

	return p, r
}

func LoadPlan(path string) (*Plan, error) {
	b, err := readLimited(path, 32<<20)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var p Plan
	if err = d.Decode(&p); err != nil {
		return nil, err
	}
	var more any
	if d.Decode(&more) != io.EOF {
		return nil, fmt.Errorf("expected exactly one JSON plan")
	}
	if p.SchemaVersion != "hpc.plan/v1alpha1" || p.Mode != "offline" || p.CanApply {
		return nil, fmt.Errorf("unsupported or non-offline plan")
	}
	seen := map[string]bool{}
	for _, r := range p.Resources {
		key := r.Kind + "/" + r.ID
		if seen[key] {
			return nil, fmt.Errorf("duplicate resource %s", key)
		}
		seen[key] = true
	}
	want := p.Digest
	p.Digest = ""
	if digest(p) != want {
		return nil, fmt.Errorf("plan digest mismatch")
	}
	p.Digest = want
	return &p, nil
}

type Change struct {
	Operation string    `json:"operation"`
	Kind      string    `json:"kind"`
	ID        string    `json:"id"`
	Before    *Resource `json:"before,omitempty"`
	After     *Resource `json:"after,omitempty"`
}
type PlanDiff struct {
	Mode       string   `json:"mode"`
	FromDigest string   `json:"from_digest"`
	ToDigest   string   `json:"to_digest"`
	Changes    []Change `json:"changes"`
}

func Diff(before, after *Plan) PlanDiff {
	d := PlanDiff{Mode: "offline_resource_diff", FromDigest: before.Digest, ToDigest: after.Digest, Changes: []Change{}}
	b, a := map[string]Resource{}, map[string]Resource{}
	keys := []string{}
	for _, r := range before.Resources {
		k := r.Kind + "/" + r.ID
		b[k] = r
		keys = append(keys, k)
	}
	for _, r := range after.Resources {
		k := r.Kind + "/" + r.ID
		a[k] = r
		keys = append(keys, k)
	}
	for _, key := range sortedUnique(keys) {
		old, had := b[key]
		next, has := a[key]
		if !had {
			d.Changes = append(d.Changes, Change{"add", next.Kind, next.ID, nil, &next})
		} else if !has {
			d.Changes = append(d.Changes, Change{"remove", old.Kind, old.ID, &old, nil})
		} else if !bytes.Equal(old.Desired, next.Desired) || old.Owner != next.Owner {
			d.Changes = append(d.Changes, Change{"update", next.Kind, next.ID, &old, &next})
		}
	}
	return d
}
