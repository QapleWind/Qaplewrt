package management

import (
	"homelab-policy-controller/internal/policy"
	"homelab-policy-controller/internal/projection"
)

type Artifact = projection.Artifact

type PreviewResult struct {
	Mode       string        `json:"mode"`
	CanApply   bool          `json:"can_apply"`
	Validation policy.Report `json:"validation"`
	Plan       *policy.Plan  `json:"plan"`
	DNS        Artifact      `json:"dns"`
	SingBox    Artifact      `json:"sing_box"`
	Carrier    Artifact      `json:"carrier"`
}

func Preview(c *policy.Config) PreviewResult {
	c = ptr(clone(*c))
	p, r := policy.Compile(c)
	base := Artifact{Mode: "offline", ObservedState: "unknown", ProjectionStatus: "intent_only", Diagnostics: []policy.Diagnostic{}}
	if p != nil {
		base.ConfigDigest = p.ConfigDigest
		base.BusinessPlanDigest = p.Digest
	} else {
		base.ProjectionStatus = "invalid"
	}
	dns := DNSPreview(c, base)
	sb := base
	sb.SchemaVersion = "hpc.sing-box-intent/v1alpha1"
	sb.SemanticScope = "unlowered_policy_ast"
	sb.Diagnostics = append(sb.Diagnostics, policy.Diagnostic{Severity: "blocker", Code: "sdwan_adapter_unimplemented", Path: "sing_box", Message: "Intent only: no sing-box configuration/check, secret resolution, probe or runtime operation"})
	// Keep the ordered AST rather than lowering through the legacy single-kind
	// Rule model, which cannot represent source AND domain or exclusions.
	sb.Intent = map[string]any{"software_nodes": nodes(c), "egress_groups": c.EgressGroups, "ordered_policies": c.Policies, "matching": "source AND family AND (application OR cidr OR asn OR region OR carrier)", "endpoint_and_country_evidence": "unknown"}
	carrier := base
	carrier.SchemaVersion = "carrier.intent/v1alpha1"
	carrier.SemanticScope = "unlowered_network_intent"
	carrier.Diagnostics = append(carrier.Diagnostics, policy.Diagnostic{Severity: "blocker", Code: "carrier_runtime_unverified", Path: "carrier", Message: "No mark/table/hook allocation, TUN readiness, strict guard or active WAN is verified"})
	carrier.Intent = map[string]any{"underlays": c.Underlays, "egresses": c.Egresses, "policies": c.Policies, "resource_contract": c.Execution, "actual_routes": "unknown", "commands_generated": false}
	return PreviewResult{"offline", false, r, p, dns, sb, carrier}
}
func ptr[T any](v T) *T { return &v }
func nodes(c *policy.Config) []policy.SoftwareNode {
	if c.Management == nil {
		return nil
	}
	return c.Management.SoftwareNodes
}
