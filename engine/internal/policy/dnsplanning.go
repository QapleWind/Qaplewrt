package policy

// DNSPlanning is an offline projection request, included in the same bundle
// digest as business rules. An unknown endpoint remains explicitly null.
type DNSPlanning struct {
	ProfileID            string          `yaml:"profile_id" json:"profile_id"`
	Scope                string          `yaml:"scope" json:"scope"`
	AddressFamily        string          `yaml:"address_family" json:"address_family"`
	DefaultAction        string          `yaml:"default_action" json:"default_action"`
	DomesticUpstreams    []DNSEndpoint   `yaml:"domestic_upstreams" json:"domestic_upstreams"`
	UpstreamMode         string          `yaml:"upstream_mode" json:"upstream_mode"`
	ServiceEndpoint      DNSEndpoint     `yaml:"service_endpoint" json:"service_endpoint"`
	ManagedRoutes        []DNSRoute      `yaml:"managed_routes" json:"managed_routes"`
	LocalNamespaces      []string        `yaml:"local_namespaces" json:"local_namespaces"`
	LocalRecords         []DNSRecord     `yaml:"local_records" json:"local_records"`
	UnknownLocalAction   string          `yaml:"unknown_local_action" json:"unknown_local_action"`
	PrivatePTRMode       string          `yaml:"private_ptr_mode" json:"private_ptr_mode"`
	Cache                DNSCache        `yaml:"cache" json:"cache"`
	FallbackUpstreams    []DNSEndpoint   `yaml:"fallback_upstreams" json:"fallback_upstreams"`
	StrictManagedFailure bool            `yaml:"strict_managed_failure" json:"strict_managed_failure"`
	Requirements         DNSRequirements `yaml:"requirements" json:"requirements"`
	TargetAGHVersion     string          `yaml:"target_agh_version" json:"target_agh_version"`
}
type DNSEndpoint struct {
	ID         string  `yaml:"id" json:"id"`
	Address    *string `yaml:"address" json:"address"`
	Port       *int    `yaml:"port" json:"port"`
	Transport  string  `yaml:"transport" json:"transport"`
	Provenance string  `yaml:"provenance" json:"provenance"`
}
type DNSRoute struct {
	ID               string             `yaml:"id" json:"id"`
	Domains          Domains            `yaml:"domains" json:"domains"`
	SourceScopeIDs   []string           `yaml:"source_scope_ids" json:"source_scope_ids"`
	QueryConditions  DNSQueryConditions `yaml:"query_conditions" json:"query_conditions"`
	ResolverRef      string             `yaml:"resolver_ref" json:"resolver_ref"`
	BusinessRuleRefs []string           `yaml:"business_rule_refs" json:"business_rule_refs"`
	BusinessPriority int                `yaml:"business_priority,omitempty" json:"business_priority,omitempty"`
}
type DNSQueryConditions struct {
	DestinationCIDRs []string `yaml:"destination_cidrs" json:"destination_cidrs"`
	ASNs             []uint32 `yaml:"asns" json:"asns"`
	Regions          []string `yaml:"regions" json:"regions"`
}
type DNSRecord struct {
	ID    string `yaml:"id" json:"id"`
	Name  string `yaml:"name" json:"name"`
	Type  string `yaml:"type" json:"type"`
	Value string `yaml:"value" json:"value"`
}
type DNSCache struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	SizeBytes  int    `yaml:"size_bytes" json:"size_bytes"`
	TTLPolicy  string `yaml:"ttl_policy" json:"ttl_policy"`
	ServeStale bool   `yaml:"serve_stale" json:"serve_stale"`
}
type DNSRequirements struct {
	OriginalClientIdentity  bool `yaml:"original_client_identity" json:"original_client_identity"`
	ResponseACK             bool `yaml:"response_ack" json:"response_ack"`
	RestartRestore          bool `yaml:"restart_restore" json:"restart_restore"`
	DHCPLeaseBinding        bool `yaml:"dhcp_lease_binding" json:"dhcp_lease_binding"`
	DynamicIPBindings       bool `yaml:"dynamic_ip_bindings" json:"dynamic_ip_bindings"`
	SharedIPDistinctActions bool `yaml:"shared_ip_distinct_actions" json:"shared_ip_distinct_actions"`
}
