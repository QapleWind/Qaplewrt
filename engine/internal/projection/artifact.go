package projection

import "homelab-policy-controller/internal/policy"

type Artifact struct {
	SchemaVersion      string              `json:"schema_version"`
	Mode               string              `json:"mode"`
	CanApply           bool                `json:"can_apply"`
	ConfigDigest       string              `json:"config_digest"`
	BusinessPlanDigest string              `json:"business_plan_digest"`
	ProjectionStatus   string              `json:"projection_status"`
	ObservedState      string              `json:"observed_state"`
	SemanticScope      string              `json:"semantic_scope"`
	Diagnostics        []policy.Diagnostic `json:"diagnostics"`
	AGHFragment        any                 `json:"agh_fragment"`
	Intent             any                 `json:"intent,omitempty"`
}
