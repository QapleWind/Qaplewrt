// Package components compiles a bounded, credential-free component handoff
// for the existing NIC-free namespace laboratory. It cannot publish to devices.
package components

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime"
	"slices"

	"go.yaml.in/yaml/v3"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/flowruntime"
	"homelab-policy-controller/internal/policy"
	"homelab-policy-controller/internal/projection"
)

const Schema = "hpc.component-bundle/v1alpha1"
// RuntimeChecksums returns the pinned binaries for the isolated guest architecture.
func RuntimeChecksums() (core, adguard string, err error) {
	switch runtime.GOARCH {
	case "arm64":
		return "e0a13d14fff5aeb9ec96d587856b865ef3ad1078444c1e6ef73107c9fb3e5ad5",
			"64a9b6fc6269247f1973cddbf285aa6ce866d11bd29546b0f4135ba31d2283c8", nil
	case "amd64":
		return "b5a46fedace7c06e70192c07ed5470ea4f7f56112209e8349bcd00420a17b431",
			"7e247573e63ce771a5925d16ca4ca9344e6e888673244289dc302f0fdfdfbf4e", nil
	default:
		return "", "", fmt.Errorf("no pinned component binaries for %s", runtime.GOARCH)
	}
}

type Deployment struct {
	Egress string          `json:"egress"`
	Role   string          `json:"role"`
	Core   json.RawMessage `json:"core"`
	DNS    string          `json:"dns"`
}
type Bundle struct {
	RuntimeEnabled     bool                 `json:"runtime_enabled,omitempty"`
	Schema             string               `json:"schema"`
	Mode               string               `json:"mode"`
	CanApply           bool                 `json:"can_apply"`
	Digest             string               `json:"digest"`
	ConfigDigest       string               `json:"config_digest"`
	BusinessPlanDigest string               `json:"business_plan_digest"`
	Network            executor.Plan        `json:"network"`
	Source             policy.DWSplitSource `json:"source"`
	Config             policy.Config        `json:"config"`
	Deployments        []Deployment         `json:"deployments"`
	Limitations        []string             `json:"limitations"`
}

func Hash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
func clone[T any](v T) T { b, _ := json.Marshal(v); var x T; _ = json.Unmarshal(b, &x); return x }
func Compile(c *policy.Config, p *executor.Plan, e executor.Environment, source *policy.DWSplitSource) (*Bundle, error) {
	if c == nil || p == nil {
		return nil, fmt.Errorf("missing component input")
	}
	c = ptr(clone(*c))
	if !c.Metadata.IllustrativeOnly || c.Metadata.Lifecycle != "lab" {
		return nil, fmt.Errorf("component handoff requires an illustrative lab policy")
	}
	plan, r := policy.CompileWithDWSplit(c, source)
	if !r.Valid || plan == nil {
		return nil, fmt.Errorf("invalid component policy")
	}
	if err := executor.ValidateIsolationInput(p, e); err != nil {
		return nil, err
	}
	if p.ControllerPlanDigest != plan.Digest {
		return nil, fmt.Errorf("component and network business digests differ")
	}
	runtimeEnabled := c.DNS.Mode == "source_ttl_front"
	projectionConfig := clone(*c)
	if runtimeEnabled {
		if err := flowruntime.ValidateConfig(c); err != nil {
			return nil, err
		}
		// AGH owns filtering/cache; the front resolver owns original source and
		// business matching. Its profile routes are generated below, never
		// approximated as a uniform per-domain AGH rule.
		projectionConfig.Management.DNSPreview.Requirements = policy.DNSRequirements{}
	}
	a := projection.DNSPreview(&projectionConfig, projection.Artifact{Mode: "offline", ObservedState: "unknown"})
	if a.ProjectionStatus != "rendered" {
		return nil, fmt.Errorf("DNS planning is not exactly renderable: %s", a.ProjectionStatus)
	}
	// This first real path deliberately uses explicit local fixture endpoints.
	// No historic NAS/router address, hostname lookup, or secret is inferred.
	d := c.Management.DNSPreview
	if d.ServiceEndpoint.Address == nil || *d.ServiceEndpoint.Address != "127.0.0.1" || d.ServiceEndpoint.Port == nil || *d.ServiceEndpoint.Port != 1053 || d.ServiceEndpoint.Transport != "tcp" || len(d.DomesticUpstreams) != 1 || d.DomesticUpstreams[0].Address == nil || *d.DomesticUpstreams[0].Address != "127.0.0.1" || d.DomesticUpstreams[0].Transport != "tcp" || d.DomesticUpstreams[0].Port == nil || *d.DomesticUpstreams[0].Port != 15454 {
		return nil, fmt.Errorf("explicit loopback component DNS fixture mapping required")
	}
	if source == nil {
		return nil, fmt.Errorf("reviewed local source required")
	}
	b := &Bundle{Source: *source, Schema: Schema, Mode: "isolated_components", Config: *c, ConfigDigest: plan.ConfigDigest, BusinessPlanDigest: plan.Digest, Network: clone(*p), Deployments: []Deployment{}, Limitations: []string{"NIC-free VM only; static IPv4 source AND destination CIDR handoff, not dynamic DNS identity binding.", "Software endpoints retain their protocol type. Handoff interfaces in this fixture are veth, not WireGuard tunnels.", "This fixture supports TCP port 18080 handoff only; UDP and other peer ingress are blocked.", "No production publish, secrets, real WAN, NSS or full dual-stack verification."}}
	b.RuntimeEnabled = runtimeEnabled
	if runtimeEnabled {
		b.Limitations[0] = "Isolated source/TTL DNS front and observed core/bearer failover; fixed IPv4 fixture only. Unobserved addresses fail closed."
	}
	for i, binding := range e.Bindings {
		if i > 1 {
			return nil, fmt.Errorf("only the two fixed component fixture roles are supported")
		}
		var exit *policy.Egress
		for j := range c.Egresses {
			if c.Egresses[j].ID == binding.Egress {
				exit = &c.Egresses[j]
			}
		}
		if exit == nil || exit.Type != "software" {
			return nil, fmt.Errorf("each component handoff requires an explicit software egress")
		}
		var n *policy.SoftwareNode
		for j := range c.Management.SoftwareNodes {
			if c.Management.SoftwareNodes[j].ID == exit.SoftwareNode {
				n = &c.Management.SoftwareNodes[j]
			}
		}
		if n == nil || len(n.SecretRefs) > 0 || n.Method != "" || n.Flow != "" || n.TLSServerName != "" || n.WireGuard != nil || (n.Protocol != "direct" && n.Protocol != "socks") {
			return nil, fmt.Errorf("first component backend supports explicit credential-free direct/SOCKS profiles only")
		}
		outbound := map[string]any{"type": n.Protocol, "tag": "exit"}
		if n.Protocol == "socks" {
			ip, err := netip.ParseAddr(n.Server)
			if err != nil || !ip.Is4() || !slices.Contains([]string{"127.0.0.1", "198.51.100.20", "203.0.113.20"}, ip.String()) {
				return nil, fmt.Errorf("SOCKS fixture requires an explicit local/documentation IP")
			}
			outbound["server"] = n.Server
			outbound["server_port"] = n.Port
			outbound["version"] = "5"
		}
		dnsServer := map[string]any{"type": "tcp", "tag": "fixture-dns", "server": "127.0.0.1", "server_port": 15453}
		if n.Protocol != "direct" {
			dnsServer["detour"] = "exit"
		}
		// Protocol object structure is reused from the SDWAN compiler (MIT).
		core := map[string]any{
			"log":       map[string]any{"level": "warn"},
			"dns":       map[string]any{"servers": []any{dnsServer}, "final": "fixture-dns", "strategy": "ipv4_only", "disable_cache": true},
			"inbounds":  []any{map[string]any{"type": "redirect", "tag": "handoff", "listen": "0.0.0.0", "listen_port": 18081}, map[string]any{"type": "mixed", "tag": "probe", "listen": "127.0.0.1", "listen_port": 18082}, map[string]any{"type": "direct", "tag": "dns", "listen": "127.0.0.1", "listen_port": 1053}},
			"outbounds": []any{outbound},
			"route":     map[string]any{"rules": []any{map[string]any{"inbound": []string{"dns"}, "action": "hijack-dns"}}, "final": "exit", "auto_detect_interface": false},
		}
		cb, _ := json.MarshalIndent(core, "", "  ")
		fragment := a.AGHFragment.(map[string]any)
		dns := clone(fragment["dns"].(map[string]any))
		dns["bind_hosts"] = []string{"127.0.0.1"}
		dns["port"] = 15353
		dns["ratelimit"] = 0
		dns["bootstrap_dns"] = []string{}
		dns["upstream_timeout"] = "1s"
		filtering := clone(fragment["filtering"].(map[string]any))
		filtering["filtering_enabled"] = true
		filtering["protection_enabled"] = true
		filtering["rewrites_enabled"] = true
		filtering["blocking_mode"] = "nxdomain"
		agh := map[string]any{"schema_version": 34, "http": map[string]any{"address": "127.0.0.1:13053"}, "users": []any{}, "dns": dns, "user_rules": fragment["user_rules"], "filtering": filtering, "filters": []any{}, "whitelist_filters": []any{}, "querylog": map[string]any{"enabled": false}, "statistics": map[string]any{"enabled": false}, "dhcp": map[string]any{"enabled": false}, "clients": map[string]any{"runtime_sources": map[string]any{"arp": false, "rdns": false, "whois": false, "dhcp": false, "hosts": false}}}
		if runtimeEnabled {
			dns["pending_requests"] = map[string]any{"enabled": false}
			dns["upstream_dns"] = []string{"tcp://127.0.0.1:15454"}
			agh["clients"].(map[string]any)["persistent"] = []any{map[string]any{
				"name": "runtime-proxy", "ids": []string{"127.0.0.10"}, "upstreams": []string{"tcp://127.0.0.1:1053"},
				"use_global_settings": true, "use_global_blocked_services": true, "upstreams_cache_enabled": true, "upstreams_cache_size": 1048576, "ignore_querylog": true, "ignore_statistics": true,
			}}
		}
		y, err := yaml.Marshal(agh)
		if err != nil {
			return nil, err
		}
		b.Deployments = append(b.Deployments, Deployment{Egress: binding.Egress, Role: fmt.Sprintf("t%d", i+1), Core: cb, DNS: string(y)})
	}
	b.Digest = Hash(*b)
	return b, nil
}
func ptr[T any](v T) *T { return &v }
func Validate(b *Bundle, e executor.Environment) error {
	if b == nil {
		return fmt.Errorf("missing component bundle")
	}
	next, err := Compile(&b.Config, &b.Network, e, &b.Source)
	if err != nil {
		return err
	}
	if b.Digest != next.Digest || Hash(b) != Hash(next) {
		return fmt.Errorf("component bundle digest/content mismatch")
	}
	return nil
}
