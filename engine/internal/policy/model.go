// Package policy implements a pure, offline policy interpreter and compiler.
// It deliberately contains no device transport or execution backend.
package policy

type Config struct {
	APIVersion   string        `yaml:"api_version" json:"api_version"`
	Kind         string        `yaml:"kind" json:"kind"`
	Metadata     Metadata      `yaml:"metadata" json:"metadata"`
	Controller   Controller    `yaml:"controller" json:"controller"`
	Nodes        []Node        `yaml:"nodes" json:"nodes"`
	SourceScopes []SourceScope `yaml:"source_scopes" json:"source_scopes"`
	DNS          DNS           `yaml:"dns" json:"dns"`
	Applications []Application `yaml:"applications" json:"applications"`
	DataSets     []DataSet     `yaml:"data_sets" json:"data_sets"`
	Underlays    []Underlay    `yaml:"underlays" json:"underlays"`
	Egresses     []Egress      `yaml:"egresses" json:"egresses"`
	EgressGroups []EgressGroup `yaml:"egress_groups" json:"egress_groups"`
	Policies     []Policy      `yaml:"policies" json:"policies"`
	Execution    Execution     `yaml:"execution" json:"execution"`
	Health       Health        `yaml:"health" json:"health"`
	Management   *Management   `yaml:"management,omitempty" json:"management,omitempty"`
}
type Metadata struct {
	Name             string `yaml:"name" json:"name"`
	Version          string `yaml:"version" json:"version"`
	Lifecycle        string `yaml:"lifecycle" json:"lifecycle"`
	IllustrativeOnly bool   `yaml:"illustrative_only" json:"illustrative_only"`
}
type Controller struct {
	Mode       string     `yaml:"mode" json:"mode"`
	ReadOnly   bool       `yaml:"read_only" json:"read_only"`
	Publishing Publishing `yaml:"publishing" json:"publishing"`
	State      struct {
		HistoryLimit int `yaml:"history_limit" json:"history_limit"`
	} `yaml:"state" json:"state"`
	DNSObservation struct {
		Enabled          bool `yaml:"enabled" json:"enabled"`
		QueueLimit       int  `yaml:"queue_limit" json:"queue_limit"`
		RawRetentionDays int  `yaml:"raw_retention_days" json:"raw_retention_days"`
	} `yaml:"dns_observation" json:"dns_observation"`
}
type Publishing struct {
	Enabled                    bool `yaml:"enabled" json:"enabled"`
	AutoApply                  bool `yaml:"auto_apply" json:"auto_apply"`
	ConfirmationTimeoutSeconds int  `yaml:"confirmation_timeout_seconds" json:"confirmation_timeout_seconds"`
}
type Node struct {
	ID                      string   `yaml:"id" json:"id"`
	Role                    string   `yaml:"role" json:"role"`
	Backend                 string   `yaml:"backend" json:"backend"`
	EnabledForApply         bool     `yaml:"enabled_for_apply" json:"enabled_for_apply"`
	ManagementAddress       string   `yaml:"management_address" json:"management_address"`
	CapabilityDigest        string   `yaml:"capability_digest" json:"capability_digest"`
	ExpectedFirewallBackend string   `yaml:"expected_firewall_backend" json:"expected_firewall_backend"`
	LANTransitInterfaces    []string `yaml:"lan_transit_interfaces" json:"lan_transit_interfaces"`
}
type SourceScope struct {
	ID        string   `yaml:"id" json:"id"`
	VLANIDs   []int    `yaml:"vlan_ids" json:"vlan_ids"`
	IPv4CIDRs []string `yaml:"ipv4_cidrs" json:"ipv4_cidrs"`
	IPv6CIDRs []string `yaml:"ipv6_cidrs" json:"ipv6_cidrs"`
	Includes  []string `yaml:"includes" json:"includes"`
}
type DNS struct {
	Mode                 string   `yaml:"mode" json:"mode"`
	FrontResolverNode    string   `yaml:"front_resolver_node" json:"front_resolver_node"`
	FrontListenAddresses []string `yaml:"front_listen_addresses" json:"front_listen_addresses"`
	AGHUpstreams         []string `yaml:"agh_upstreams" json:"agh_upstreams"`
	NFTSetOwner          string   `yaml:"nftset_owner" json:"nftset_owner"`
	EventAdapter         string   `yaml:"event_adapter" json:"event_adapter"`
	ClientIdentitySource string   `yaml:"client_identity_source" json:"client_identity_source"`
	TTLStrategy          string   `yaml:"ttl_strategy" json:"ttl_strategy"`
	FallbackMode         string   `yaml:"fallback_mode" json:"fallback_mode"`
}
type Domains struct {
	Exact   []string `yaml:"exact" json:"exact"`
	Suffix  []string `yaml:"suffix" json:"suffix"`
	Exclude []string `yaml:"exclude" json:"exclude"`
}
type Application struct {
	ID        string   `yaml:"id" json:"id"`
	Category  string   `yaml:"category" json:"category"`
	Domains   Domains  `yaml:"domains" json:"domains"`
	IPv4CIDRs []string `yaml:"ipv4_cidrs" json:"ipv4_cidrs"`
	IPv6CIDRs []string `yaml:"ipv6_cidrs" json:"ipv6_cidrs"`
	ASNs      []uint32 `yaml:"asns" json:"asns"`
	Source    string   `yaml:"source" json:"source"`
	Coverage  string   `yaml:"coverage" json:"coverage"`
}

// DataSet is embedded local data: loading a bundle never downloads rule feeds.
type DataSet struct {
	ID      string      `yaml:"id" json:"id"`
	Version string      `yaml:"version" json:"version"`
	Source  string      `yaml:"source" json:"source"`
	License string      `yaml:"license" json:"license"`
	Entries []DataEntry `yaml:"entries" json:"entries"`
}
type DataEntry struct {
	CIDR    string `yaml:"cidr" json:"cidr"`
	ASN     uint32 `yaml:"asn" json:"asn"`
	Region  string `yaml:"region" json:"region"`
	Carrier string `yaml:"carrier" json:"carrier"`
}
type Underlay struct {
	ID         string `yaml:"id" json:"id"`
	Interface  string `yaml:"interface" json:"interface"`
	RouteOwner string `yaml:"route_owner" json:"route_owner"`
}
type Egress struct {
	ID                string   `yaml:"id" json:"id"`
	Type              string   `yaml:"type" json:"type"`
	SoftwareNode      string   `yaml:"software_node,omitempty" json:"software_node,omitempty"`
	Adapter           string   `yaml:"adapter" json:"adapter"`
	Node              string   `yaml:"node" json:"node"`
	Ownership         string   `yaml:"ownership" json:"ownership"`
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	Interface         string   `yaml:"interface" json:"interface"`
	EndpointSecretRef string   `yaml:"endpoint_secret_ref" json:"endpoint_secret_ref"`
	Underlay          string   `yaml:"underlay" json:"underlay"`
	RegionLabel       string   `yaml:"region_label" json:"region_label"`
	AddressFamilies   []string `yaml:"address_families" json:"address_families"`
}
type EgressGroup struct {
	ID                  string   `yaml:"id" json:"id"`
	Selector            string   `yaml:"selector" json:"selector"`
	Selected            string   `yaml:"selected,omitempty" json:"selected,omitempty"`
	Members             []Member `yaml:"members" json:"members"`
	FailAction          string   `yaml:"fail_action" json:"fail_action"`
	AllowDirectFallback bool     `yaml:"allow_direct_fallback" json:"allow_direct_fallback"`
}
type Member struct {
	Egress   string `yaml:"egress" json:"egress"`
	Priority int    `yaml:"priority" json:"priority"`
}
type Policy struct {
	ID       string `yaml:"id" json:"id"`
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Priority int    `yaml:"priority" json:"priority"`
	Match    Match  `yaml:"match" json:"match"`
	Action   struct {
		EgressGroup string `yaml:"egress_group" json:"egress_group"`
	} `yaml:"action" json:"action"`
	Terminal bool `yaml:"terminal" json:"terminal"`
}
type Match struct {
	SourceScope     string   `yaml:"source_scope" json:"source_scope"`
	Applications    []string `yaml:"applications" json:"applications"`
	AddressFamilies []string `yaml:"address_families" json:"address_families"`
	AnyDestination  bool     `yaml:"any_destination" json:"any_destination"`
	IPv4CIDRs       []string `yaml:"ipv4_cidrs" json:"ipv4_cidrs"`
	IPv6CIDRs       []string `yaml:"ipv6_cidrs" json:"ipv6_cidrs"`
	ASNs            []uint32 `yaml:"asns" json:"asns"`
	Regions         []string `yaml:"regions" json:"regions"`
	Carriers        []string `yaml:"carriers" json:"carriers"`
}
type Execution struct {
	ResourceNamespace string `yaml:"resource_namespace" json:"resource_namespace"`
	ResourceLease     struct {
		Verified            bool              `yaml:"verified" json:"verified"`
		MarkMask            *uint32           `yaml:"mark_mask" json:"mark_mask"`
		MarkValues          map[string]uint32 `yaml:"mark_values" json:"mark_values"`
		RouteTableIDs       []int             `yaml:"route_table_ids" json:"route_table_ids"`
		IPRulePriorityRange []int             `yaml:"ip_rule_priority_range" json:"ip_rule_priority_range"`
		NFTHookPriority     *int              `yaml:"nft_hook_priority" json:"nft_hook_priority"`
	} `yaml:"resource_lease" json:"resource_lease"`
	DWSplitContract struct {
		ImplementationVersion      string `yaml:"implementation_version" json:"implementation_version"`
		ExplicitPolicySkipVerified bool   `yaml:"explicit_policy_skip_verified" json:"explicit_policy_skip_verified"`
	} `yaml:"dwsplit_contract" json:"dwsplit_contract"`
	Conntrack struct {
		PinExistingFlows   bool `yaml:"pin_existing_flows" json:"pin_existing_flows"`
		GlobalFlushAllowed bool `yaml:"global_flush_allowed" json:"global_flush_allowed"`
	} `yaml:"conntrack" json:"conntrack"`
	Rollout struct {
		CanarySourceScope            string `yaml:"canary_source_scope" json:"canary_source_scope"`
		RequireLocalRollback         bool   `yaml:"require_local_rollback" json:"require_local_rollback"`
		RequirePostApplyVerification bool   `yaml:"require_post_apply_verification" json:"require_post_apply_verification"`
	} `yaml:"rollout" json:"rollout"`
}
type Health struct {
	Executor        string  `yaml:"executor" json:"executor"`
	IntervalSeconds int     `yaml:"interval_seconds" json:"interval_seconds"`
	FailuresToDown  int     `yaml:"failures_to_down" json:"failures_to_down"`
	SuccessesToUp   int     `yaml:"successes_to_up" json:"successes_to_up"`
	HoldDownSeconds int     `yaml:"hold_down_seconds" json:"hold_down_seconds"`
	Probes          []Probe `yaml:"probes" json:"probes"`
}
type Probe struct {
	ID     string `yaml:"id" json:"id"`
	Egress string `yaml:"egress" json:"egress"`
	Target string `yaml:"target" json:"target"`
}

type Diagnostic struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Path     string `json:"path"`
	Message  string `json:"message"`
}
type Report struct {
	Valid       bool         `json:"valid"`
	Diagnostics []Diagnostic `json:"diagnostics"`
}

func (r *Report) add(severity, code, path, message string) {
	if severity == "error" {
		r.Valid = false
	}
	if len(r.Diagnostics) < 2000 {
		r.Diagnostics = append(r.Diagnostics, Diagnostic{severity, code, path, message})
	} else if len(r.Diagnostics) == 2000 {
		r.Diagnostics = append(r.Diagnostics, Diagnostic{"warning", "diagnostics_truncated", "$", "diagnostics limited to 2000 entries"})
	}
}
