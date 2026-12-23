// Package unified implements the merged SD-WAN and dwsplit control and execution engine.
package unified

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
	"homelab-policy-controller/internal/policy"
)

const (
	APIVersion = "sdwan/v1"
	Kind       = "UnifiedEgressPolicy"
)

var (
	idPattern    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,62}$`)
	ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
	nftIDPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,62}$`)
	macPattern   = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
	portPattern  = regexp.MustCompile(`^([0-9]{1,5})(-([0-9]{1,5}))?$`)
)

// Config defines the unified YAML configuration for multi-dimensional routing,
// carrier splitting, regional/country routing, cheap airport fallbacks, offload,
// boot protection, health probing, DNS routing, and smart DDNS failover.
type Config struct {
	APIVersion         string              `yaml:"api_version" json:"api_version"`
	Kind               string              `yaml:"kind" json:"kind"`
	Metadata           Metadata            `yaml:"metadata" json:"metadata"`
	Runtime            RuntimeConfig       `yaml:"runtime" json:"runtime"`
	BootGuard          BootGuardConfig     `yaml:"boot_guard" json:"boot_guard"`
	CarrierLists       CarrierLists        `yaml:"carrier_lists" json:"carrier_lists"`
	Geo                GeoConfig           `yaml:"geo" json:"geo"`
	SourceScopes       []SourceScope       `yaml:"source_scopes,omitempty" json:"source_scopes,omitempty"`
	Applications       []Application       `yaml:"applications,omitempty" json:"applications,omitempty"`
	DNSRouter          DNSRouterConfig     `yaml:"dns_router,omitempty" json:"dns_router,omitempty"`
	ProxySubscriptions []ProxySubscription `yaml:"proxy_subscriptions,omitempty" json:"proxy_subscriptions,omitempty"`
	ProxyNodes         []ProxyNode         `yaml:"proxy_nodes,omitempty" json:"proxy_nodes,omitempty"`
	Egresses           []Egress            `yaml:"egresses" json:"egresses"`
	EgressGroups       []EgressGroup       `yaml:"egress_groups" json:"egress_groups"`
	Policies           []Policy            `yaml:"policies" json:"policies"`
	DDNS               DDNSConfig          `yaml:"ddns" json:"ddns"`
}

type Metadata struct {
	Name    string `yaml:"name" json:"name"`
	Version string `yaml:"version" json:"version"`
}

type RuntimeConfig struct {
	NFTTable             string          `yaml:"nft_table" json:"nft_table"`
	HookPriority         int             `yaml:"hook_priority" json:"hook_priority"`
	RulePrefMainSuppress int             `yaml:"rule_pref_main_suppress" json:"rule_pref_main_suppress"`
	RulePrefBase         int             `yaml:"rule_pref_base" json:"rule_pref_base"`
	RouteTableBase       int             `yaml:"route_table_base" json:"route_table_base"`
	ProbeTable           int             `yaml:"probe_table" json:"probe_table"`
	ProbeRulePref        int             `yaml:"probe_rule_pref" json:"probe_rule_pref"`
	TProxyTable          int             `yaml:"tproxy_table" json:"tproxy_table"`
	TProxyRulePref       int             `yaml:"tproxy_rule_pref" json:"tproxy_rule_pref"`
	TProxyMark           uint32          `yaml:"tproxy_mark" json:"tproxy_mark"`
	SingBoxBinary        string          `yaml:"singbox_binary,omitempty" json:"singbox_binary,omitempty"`
	SingBoxConfigPath    string          `yaml:"singbox_config_path,omitempty" json:"singbox_config_path,omitempty"`
	SingBoxRoutingMark   uint32          `yaml:"singbox_routing_mark" json:"singbox_routing_mark"`
	MarkMask             uint32          `yaml:"mark_mask" json:"mark_mask"`
	InboundCTRestore     bool            `yaml:"inbound_ct_restore" json:"inbound_ct_restore"`
	ReconcileSeconds     int             `yaml:"reconcile_seconds" json:"reconcile_seconds"`
	OffloadFlowtable     FlowtableConfig `yaml:"offload_flowtable" json:"offload_flowtable"`
	StateDir             string          `yaml:"state_dir" json:"state_dir"`
	DataDir              string          `yaml:"data_dir" json:"data_dir"`
	StatusFile           string          `yaml:"status_file" json:"status_file"`
	SysupgradeConf       string          `yaml:"sysupgrade_conf" json:"sysupgrade_conf"`
	PersistPaths         []string        `yaml:"persist_paths" json:"persist_paths"`
}

type FlowtableConfig struct {
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	Name            string   `yaml:"name" json:"name"`
	HookPriority    int      `yaml:"hook_priority" json:"hook_priority"`
	HardwareOffload bool     `yaml:"hardware_offload" json:"hardware_offload"`
	Devices         []string `yaml:"devices" json:"devices"`
}

type BootGuardConfig struct {
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	TableName        string   `yaml:"table_name" json:"table_name"`
	HookPriority     int      `yaml:"hook_priority" json:"hook_priority"`
	LANInterfaces    []string `yaml:"lan_interfaces" json:"lan_interfaces"`
	SourceCIDRs      []string `yaml:"source_cidrs" json:"source_cidrs"`
	DestinationCIDRs []string `yaml:"destination_cidrs" json:"destination_cidrs"`
	AllowRouterLocal bool     `yaml:"allow_router_local" json:"allow_router_local"`
	MaxWaitSeconds   int      `yaml:"max_wait_seconds" json:"max_wait_seconds"`
}

type CarrierLists struct {
	AutoUpdate              bool                     `yaml:"auto_update" json:"auto_update"`
	CronExpr                string                   `yaml:"cron_expr" json:"cron_expr"`
	TimeoutSeconds          int                      `yaml:"timeout_seconds" json:"timeout_seconds"`
	MinEntriesRatio         float64                  `yaml:"min_entries_ratio" json:"min_entries_ratio"`
	RejectPrefixShorterThan int                      `yaml:"reject_prefix_shorter_than" json:"reject_prefix_shorter_than"`
	Sources                 map[string]CarrierSource `yaml:"sources" json:"sources"`
}

type CarrierSource struct {
	File     string   `yaml:"file" json:"file"`
	URLs     []string `yaml:"urls" json:"urls"`
	Required bool     `yaml:"required" json:"required"`
}

// GeoConfig defines country/continent/ASN CIDR datasets and embedded overrides.
type GeoConfig struct {
	DataDir         string            `yaml:"data_dir,omitempty" json:"data_dir,omitempty"`
	CountryURLTempl string            `yaml:"country_url_template,omitempty" json:"country_url_template,omitempty"`
	CountryFiles    map[string]string `yaml:"country_files,omitempty" json:"country_files,omitempty"`
	ASNFiles        map[uint32]string `yaml:"asn_files,omitempty" json:"asn_files,omitempty"`
	CustomEntries   []GeoEntry        `yaml:"custom_entries,omitempty" json:"custom_entries,omitempty"`
}

type GeoEntry struct {
	CIDR    string `yaml:"cidr" json:"cidr"`
	Country string `yaml:"country,omitempty" json:"country,omitempty"`
	Region  string `yaml:"region,omitempty" json:"region,omitempty"`
	ASN     uint32 `yaml:"asn,omitempty" json:"asn,omitempty"`
}

// SourceScope groups LAN subnets, incoming interfaces, and MAC addresses with include inheritance.
type SourceScope struct {
	ID          string   `yaml:"id" json:"id"`
	IIFNames    []string `yaml:"iifnames,omitempty" json:"iifnames,omitempty"`
	SourceCIDRs []string `yaml:"source_cidrs,omitempty" json:"source_cidrs,omitempty"`
	SourceMACs  []string `yaml:"source_macs,omitempty" json:"source_macs,omitempty"`
	Includes    []string `yaml:"includes,omitempty" json:"includes,omitempty"`
}

// DomainMatch describes exact, suffix, and exclusion domain rules.
type DomainMatch struct {
	Exact   []string `yaml:"exact,omitempty" json:"exact,omitempty"`
	Suffix  []string `yaml:"suffix,omitempty" json:"suffix,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
}

// Application defines reusable multi-dimensional application targets.
type Application struct {
	ID        string      `yaml:"id" json:"id"`
	Category  string      `yaml:"category,omitempty" json:"category,omitempty"`
	Domains   DomainMatch `yaml:"domains,omitempty" json:"domains,omitempty"`
	Protocols []string    `yaml:"protocols,omitempty" json:"protocols,omitempty"`
	DestPorts []string    `yaml:"dest_ports,omitempty" json:"dest_ports,omitempty"`
	DestCIDRs []string    `yaml:"dest_cidrs,omitempty" json:"dest_cidrs,omitempty"`
	ASNs      []uint32    `yaml:"asns,omitempty" json:"asns,omitempty"`
	Countries []string    `yaml:"countries,omitempty" json:"countries,omitempty"`
	Regions   []string    `yaml:"regions,omitempty" json:"regions,omitempty"`
}

// DNSRouterConfig controls the built-in multi-dimensional DNS router that populates
// nftables timeout sets before answering clients.
type DNSRouterConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	Listen            string   `yaml:"listen" json:"listen"`
	DomesticUpstreams []string `yaml:"domestic_upstreams" json:"domestic_upstreams"`
	RemoteUpstreams   []string `yaml:"remote_upstreams" json:"remote_upstreams"`
	MinTTLSeconds     int      `yaml:"min_ttl_seconds" json:"min_ttl_seconds"`
	MaxTTLSeconds     int      `yaml:"max_ttl_seconds" json:"max_ttl_seconds"`
	PerSourceBinding  bool     `yaml:"per_source_binding" json:"per_source_binding"`
	CNIPSplit         bool     `yaml:"cn_ip_split,omitempty" json:"cn_ip_split,omitempty"`
	CNIPSet           string   `yaml:"cn_ip_set,omitempty" json:"cn_ip_set,omitempty"`
}

// ProxySubscription imports cheap airport or proxy node lists from Clash YAML or base64 URIs.
type ProxySubscription struct {
	ID              string   `yaml:"id" json:"id"`
	URL             string   `yaml:"url,omitempty" json:"url,omitempty"`
	File            string   `yaml:"file,omitempty" json:"file,omitempty"`
	Tier            string   `yaml:"tier,omitempty" json:"tier,omitempty"` // airport_fallback | backup | primary
	ExcludeKeywords []string `yaml:"exclude_keywords,omitempty" json:"exclude_keywords,omitempty"`
	IncludeKeywords []string `yaml:"include_keywords,omitempty" json:"include_keywords,omitempty"`
}

// ProxyNode represents one proxy outbound (self-hosted or cheap airport node) compiled into sing-box.
type ProxyNode struct {
	ID         string            `yaml:"id" json:"id"`
	Name       string            `yaml:"name,omitempty" json:"name,omitempty"`
	Protocol   string            `yaml:"protocol" json:"protocol"` // direct | socks | http | shadowsocks | trojan | vless | vmess | wireguard
	Server     string            `yaml:"server,omitempty" json:"server,omitempty"`
	Port       int               `yaml:"port,omitempty" json:"port,omitempty"`
	Method     string            `yaml:"method,omitempty" json:"method,omitempty"`
	Flow       string            `yaml:"flow,omitempty" json:"flow,omitempty"`
	SNI        string            `yaml:"sni,omitempty" json:"sni,omitempty"`
	SkipVerify bool              `yaml:"skip_verify,omitempty" json:"skip_verify,omitempty"`
	SecretRefs map[string]string `yaml:"secret_refs,omitempty" json:"secret_refs,omitempty"`
	RawSecrets map[string]string `yaml:"raw_secrets,omitempty" json:"raw_secrets,omitempty"`
	Country    string            `yaml:"country,omitempty" json:"country,omitempty"`
	Region     string            `yaml:"region,omitempty" json:"region,omitempty"`
	Tier       string            `yaml:"tier,omitempty" json:"tier,omitempty"` // primary | backup | airport_fallback
}

type Egress struct {
	ID              string      `yaml:"id" json:"id"`
	Type            string      `yaml:"type" json:"type"` // physical_wan | vlan_wan | emergency_wan | wireguard | tun | proxy_tproxy | airport_group
	Tier            string      `yaml:"tier,omitempty" json:"tier,omitempty"` // primary | backup | airport_fallback | emergency
	Interface       string      `yaml:"interface,omitempty" json:"interface,omitempty"`
	Device          string      `yaml:"device,omitempty" json:"device,omitempty"`
	Mark            uint32      `yaml:"mark,omitempty" json:"mark,omitempty"`
	Table           int         `yaml:"table,omitempty" json:"table,omitempty"`
	RulePriority    int         `yaml:"rule_priority,omitempty" json:"rule_priority,omitempty"`
	TProxyPort      int         `yaml:"tproxy_port,omitempty" json:"tproxy_port,omitempty"`
	ProbeSOCKSPort  int         `yaml:"probe_socks_port,omitempty" json:"probe_socks_port,omitempty"`
	Country         string      `yaml:"country,omitempty" json:"country,omitempty"`
	Region          string      `yaml:"region,omitempty" json:"region,omitempty"`
	ProxyNode       string      `yaml:"proxy_node,omitempty" json:"proxy_node,omitempty"`
	SubscriptionIDs []string    `yaml:"subscription_ids,omitempty" json:"subscription_ids,omitempty"`
	Offload         bool        `yaml:"offload" json:"offload"`
	EmergencyOnly   bool        `yaml:"emergency_only,omitempty" json:"emergency_only,omitempty"`
	DDNSLine        string      `yaml:"ddns_line,omitempty" json:"ddns_line,omitempty"`
	Probe           ProbeConfig `yaml:"probe" json:"probe"`
}

type ProbeConfig struct {
	Method          string   `yaml:"method" json:"method"`
	Targets         []string `yaml:"targets" json:"targets"`
	Port            int      `yaml:"port,omitempty" json:"port,omitempty"`
	HTTPPath        string   `yaml:"http_path,omitempty" json:"http_path,omitempty"`
	IntervalSeconds int      `yaml:"interval_seconds" json:"interval_seconds"`
	TimeoutSeconds  int      `yaml:"timeout_seconds" json:"timeout_seconds"`
	FailuresToDown  int      `yaml:"failures_to_down" json:"failures_to_down"`
	SuccessesToUp   int      `yaml:"successes_to_up" json:"successes_to_up"`
	HoldDownSeconds int      `yaml:"hold_down_seconds" json:"hold_down_seconds"`
}

type EgressGroup struct {
	ID                   string   `yaml:"id" json:"id"`
	Members              []string `yaml:"members" json:"members"`
	AllowAirportFallback *bool    `yaml:"allow_airport_fallback,omitempty" json:"allow_airport_fallback,omitempty"`
	FailAction           string   `yaml:"fail_action" json:"fail_action"`
	Mark                 uint32   `yaml:"mark,omitempty" json:"mark,omitempty"`
	Table                int      `yaml:"table,omitempty" json:"table,omitempty"`
	RulePriority         int      `yaml:"rule_priority,omitempty" json:"rule_priority,omitempty"`
}

type Policy struct {
	ID       string       `yaml:"id" json:"id"`
	Enabled  bool         `yaml:"enabled" json:"enabled"`
	Priority int          `yaml:"priority" json:"priority"`
	Match    PolicyMatch  `yaml:"match" json:"match"`
	Action   PolicyAction `yaml:"action" json:"action"`
}

type PolicyMatch struct {
	SourceScopes   []string      `yaml:"source_scopes,omitempty" json:"source_scopes,omitempty"`
	IIFNames       []string      `yaml:"iifnames,omitempty" json:"iifnames,omitempty"`
	SourceCIDRs    []string      `yaml:"source_cidrs,omitempty" json:"source_cidrs,omitempty"`
	SourceMACs     []string      `yaml:"source_macs,omitempty" json:"source_macs,omitempty"`
	Protocols      []string      `yaml:"protocols,omitempty" json:"protocols,omitempty"`
	SourcePorts    []string      `yaml:"source_ports,omitempty" json:"source_ports,omitempty"`
	DestPorts      []string      `yaml:"dest_ports,omitempty" json:"dest_ports,omitempty"`
	Applications   []string      `yaml:"applications,omitempty" json:"applications,omitempty"`
	Domains        DomainMatch   `yaml:"domains,omitempty" json:"domains,omitempty"`
	DestCIDRs      []string      `yaml:"dest_cidrs,omitempty" json:"dest_cidrs,omitempty"`
	CarrierSets    []string      `yaml:"carrier_sets,omitempty" json:"carrier_sets,omitempty"`
	Countries      []string      `yaml:"countries,omitempty" json:"countries,omitempty"`
	Regions        []string      `yaml:"regions,omitempty" json:"regions,omitempty"`
	ASNs           []uint32      `yaml:"asns,omitempty" json:"asns,omitempty"`
	Exclude        PolicyExclude `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	AnyDestination bool          `yaml:"any_destination,omitempty" json:"any_destination,omitempty"`
}

type PolicyExclude struct {
	SourceCIDRs []string `yaml:"source_cidrs,omitempty" json:"source_cidrs,omitempty"`
	DestCIDRs   []string `yaml:"dest_cidrs,omitempty" json:"dest_cidrs,omitempty"`
	DestPorts   []string `yaml:"dest_ports,omitempty" json:"dest_ports,omitempty"`
	Countries   []string `yaml:"countries,omitempty" json:"countries,omitempty"`
	Regions     []string `yaml:"regions,omitempty" json:"regions,omitempty"`
}

type PolicyAction struct {
	EgressGroup string `yaml:"egress_group,omitempty" json:"egress_group,omitempty"`
	Block       bool   `yaml:"block,omitempty" json:"block,omitempty"`
	Offload     *bool  `yaml:"offload,omitempty" json:"offload,omitempty"`
	DNSUpstream string `yaml:"dns_upstream,omitempty" json:"dns_upstream,omitempty"`
}

type DDNSConfig struct {
	Enabled             bool         `yaml:"enabled" json:"enabled"`
	Provider            string       `yaml:"provider" json:"provider"`
	Domain              string       `yaml:"domain" json:"domain"`
	TTL                 int          `yaml:"ttl" json:"ttl"`
	SyncIntervalSeconds int          `yaml:"sync_interval_seconds" json:"sync_interval_seconds"`
	Endpoint            string       `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	AccessKeyIDRef      string       `yaml:"access_key_id_ref" json:"access_key_id_ref"`
	AccessKeySecretRef  string       `yaml:"access_key_secret_ref" json:"access_key_secret_ref"`
	Records             []DDNSRecord `yaml:"records" json:"records"`
}

type DDNSRecord struct {
	RR               string   `yaml:"rr" json:"rr"`
	Line             string   `yaml:"line" json:"line"`
	Egress           string   `yaml:"egress" json:"egress"`
	FallbackEgresses []string `yaml:"fallback_egresses,omitempty" json:"fallback_egresses,omitempty"`
}

// DefaultRuntime returns sensible defaults for a unified QapleWrt/Linux deployment.
func DefaultRuntime() RuntimeConfig {
	return RuntimeConfig{
		NFTTable:             "sdwan_unified",
		HookPriority:         -150,
		RulePrefMainSuppress: 98,
		RulePrefBase:         100,
		RouteTableBase:       100,
		ProbeTable:           95,
		ProbeRulePref:        95,
		TProxyTable:          96,
		TProxyRulePref:       96,
		TProxyMark:           0x00020000,
		SingBoxRoutingMark:   0x000000ff,
		MarkMask:             0x0000ffff,
		InboundCTRestore:     true,
		ReconcileSeconds:     30,
		OffloadFlowtable: FlowtableConfig{
			Name:            "ft_sdwan",
			HookPriority:    0,
			HardwareOffload: false,
		},
		StateDir:       "/var/lib/sdwan-unified",
		DataDir:        "/etc/sdwan-unified/lists",
		StatusFile:     "/var/run/sdwan-unified.status.json",
		SysupgradeConf: "/etc/sysupgrade.conf",
		PersistPaths:   []string{"/etc/sdwan-unified/"},
	}
}

// Load reads, strictly parses, normalizes defaults/allocations, and validates a YAML policy file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseYAML(b)
}

// ParseYAML decodes a strict single-document YAML UnifiedEgressPolicy and applies defaults.
func ParseYAML(b []byte) (*Config, error) {
	if len(b) > 4<<20 {
		return nil, fmt.Errorf("config exceeds 4MiB limit")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse unified YAML: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("expected single YAML document")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// MarshalYAML encodes a validated Config as YAML.
func (c *Config) MarshalYAML() ([]byte, error) {
	return yaml.Marshal(c)
}

// ApplyDefaults populates omitted optional runtime, probe, list, DNS, geo, and routing allocations.
func (c *Config) ApplyDefaults() {
	def := DefaultRuntime()
	if c.Runtime.NFTTable == "" {
		c.Runtime.NFTTable = def.NFTTable
	}
	if c.Runtime.HookPriority == 0 {
		c.Runtime.HookPriority = def.HookPriority
	}
	if c.Runtime.RulePrefMainSuppress == 0 {
		c.Runtime.RulePrefMainSuppress = def.RulePrefMainSuppress
	}
	if c.Runtime.RulePrefBase == 0 {
		c.Runtime.RulePrefBase = def.RulePrefBase
	}
	if c.Runtime.RouteTableBase == 0 {
		c.Runtime.RouteTableBase = def.RouteTableBase
	}
	if c.Runtime.ProbeTable == 0 {
		c.Runtime.ProbeTable = def.ProbeTable
	}
	if c.Runtime.ProbeRulePref == 0 {
		c.Runtime.ProbeRulePref = def.ProbeRulePref
	}
	if c.Runtime.TProxyTable == 0 {
		c.Runtime.TProxyTable = def.TProxyTable
	}
	if c.Runtime.TProxyRulePref == 0 {
		c.Runtime.TProxyRulePref = def.TProxyRulePref
	}
	if c.Runtime.TProxyMark == 0 {
		c.Runtime.TProxyMark = def.TProxyMark
	}
	if c.Runtime.SingBoxRoutingMark == 0 {
		c.Runtime.SingBoxRoutingMark = def.SingBoxRoutingMark
	}
	if c.Runtime.MarkMask == 0 {
		c.Runtime.MarkMask = def.MarkMask
	}
	if c.Runtime.ReconcileSeconds == 0 {
		c.Runtime.ReconcileSeconds = def.ReconcileSeconds
	}
	if c.Runtime.OffloadFlowtable.Name == "" {
		c.Runtime.OffloadFlowtable.Name = def.OffloadFlowtable.Name
	}
	if c.Runtime.StateDir == "" {
		c.Runtime.StateDir = def.StateDir
	}
	if c.Runtime.DataDir == "" {
		c.Runtime.DataDir = def.DataDir
	}
	if c.Runtime.StatusFile == "" {
		c.Runtime.StatusFile = def.StatusFile
	}
	if c.Runtime.SysupgradeConf == "" {
		c.Runtime.SysupgradeConf = def.SysupgradeConf
	}
	if len(c.Runtime.PersistPaths) == 0 {
		c.Runtime.PersistPaths = slices.Clone(def.PersistPaths)
	}

	if c.BootGuard.TableName == "" {
		c.BootGuard.TableName = "sdwan_boot_guard"
	}
	if c.BootGuard.HookPriority == 0 {
		c.BootGuard.HookPriority = -310
	}
	if len(c.BootGuard.DestinationCIDRs) == 0 {
		c.BootGuard.DestinationCIDRs = []string{"0.0.0.0/0"}
	}

	if c.CarrierLists.TimeoutSeconds == 0 {
		c.CarrierLists.TimeoutSeconds = 30
	}
	if c.CarrierLists.MinEntriesRatio == 0 {
		c.CarrierLists.MinEntriesRatio = 0.5
	}
	if c.CarrierLists.RejectPrefixShorterThan == 0 {
		c.CarrierLists.RejectPrefixShorterThan = 8
	}
	if c.CarrierLists.CronExpr == "" {
		c.CarrierLists.CronExpr = "23 4 * * 3"
	}
	if c.Geo.DataDir == "" {
		c.Geo.DataDir = c.Runtime.DataDir
	}

	if c.DNSRouter.Listen == "" {
		c.DNSRouter.Listen = "127.0.0.1:15553"
	}
	if len(c.DNSRouter.DomesticUpstreams) == 0 {
		c.DNSRouter.DomesticUpstreams = []string{"223.5.5.5:53"}
	}
	if len(c.DNSRouter.RemoteUpstreams) == 0 {
		c.DNSRouter.RemoteUpstreams = []string{"1.1.1.1:53"}
	}
	if c.DNSRouter.MinTTLSeconds == 0 {
		c.DNSRouter.MinTTLSeconds = 10
	}
	if c.DNSRouter.MaxTTLSeconds == 0 {
		c.DNSRouter.MaxTTLSeconds = 300
	}
	if c.DNSRouter.CNIPSplit && strings.TrimSpace(c.DNSRouter.CNIPSet) == "" {
		c.DNSRouter.CNIPSet = "cn4"
	}

	for i := range c.ProxySubscriptions {
		if c.ProxySubscriptions[i].Tier == "" {
			c.ProxySubscriptions[i].Tier = "airport_fallback"
		}
	}
	for i := range c.ProxyNodes {
		if c.ProxyNodes[i].Tier == "" {
			c.ProxyNodes[i].Tier = "primary"
		}
		if c.ProxyNodes[i].Country != "" {
			c.ProxyNodes[i].Country = NormalizeCountryCode(c.ProxyNodes[i].Country)
		}
		if c.ProxyNodes[i].Region != "" {
			c.ProxyNodes[i].Region = NormalizeRegionCode(c.ProxyNodes[i].Region)
		} else if c.ProxyNodes[i].Country != "" {
			c.ProxyNodes[i].Region = RegionForCountry(c.ProxyNodes[i].Country)
		}
	}

	nextTProxyPort := 18100
	nextProbePort := 22100
	for i := range c.Egresses {
		eg := &c.Egresses[i]
		if eg.Country != "" {
			eg.Country = NormalizeCountryCode(eg.Country)
		}
		if eg.Region != "" {
			eg.Region = NormalizeRegionCode(eg.Region)
		} else if eg.Country != "" {
			eg.Region = RegionForCountry(eg.Country)
		}
		if eg.Tier == "" {
			switch {
			case eg.EmergencyOnly || eg.Type == "emergency_wan":
				eg.Tier = "emergency"
			case eg.Type == "airport_group":
				eg.Tier = "airport_fallback"
			default:
				eg.Tier = "primary"
			}
		}
		if eg.Type == "proxy_tproxy" || eg.Type == "airport_group" {
			eg.Offload = false
			if eg.TProxyPort == 0 {
				eg.TProxyPort = nextTProxyPort
				nextTProxyPort++
			}
			if eg.ProbeSOCKSPort == 0 {
				eg.ProbeSOCKSPort = nextProbePort
				nextProbePort++
			}
		}
		p := &eg.Probe
		if p.Method == "" {
			switch eg.Type {
			case "tun":
				p.Method = "link"
			case "proxy_tproxy", "airport_group":
				p.Method = "tcp"
				if len(p.Targets) == 0 {
					p.Targets = []string{"127.0.0.1"}
				}
				if p.Port == 0 {
					p.Port = eg.ProbeSOCKSPort
				}
			default:
				p.Method = "icmp"
			}
		}
		if p.IntervalSeconds == 0 {
			p.IntervalSeconds = 5
		}
		if p.TimeoutSeconds == 0 {
			p.TimeoutSeconds = 2
		}
		if p.FailuresToDown == 0 {
			p.FailuresToDown = 3
		}
		if p.SuccessesToUp == 0 {
			p.SuccessesToUp = 2
		}
		if p.Method == "icmp" && len(p.Targets) == 0 {
			p.Targets = []string{"223.5.5.5", "119.29.29.29"}
		}
	}

	for i := range c.EgressGroups {
		if c.EgressGroups[i].AllowAirportFallback == nil {
			allow := true
			c.EgressGroups[i].AllowAirportFallback = &allow
		}
	}

	if c.DDNS.Provider == "" {
		c.DDNS.Provider = "alidns"
	}
	if c.DDNS.TTL == 0 {
		c.DDNS.TTL = 600
	}
	if c.DDNS.SyncIntervalSeconds == 0 {
		c.DDNS.SyncIntervalSeconds = 30
	}
	if c.DDNS.Endpoint == "" && c.DDNS.Provider == "alidns" {
		c.DDNS.Endpoint = "https://alidns.aliyuncs.com/"
	}

	c.allocateRoutingIDs()
}

func (c *Config) allocateRoutingIDs() {
	usedTables := map[int]bool{0: true, 253: true, 254: true, 255: true, c.Runtime.ProbeTable: true, c.Runtime.TProxyTable: true}
	usedPrefs := map[int]bool{c.Runtime.RulePrefMainSuppress: true, c.Runtime.ProbeRulePref: true, c.Runtime.TProxyRulePref: true}
	usedMarks := map[uint32]bool{0: true}

	for _, g := range c.EgressGroups {
		if g.Table > 0 {
			usedTables[g.Table] = true
		}
		if g.RulePriority > 0 {
			usedPrefs[g.RulePriority] = true
		}
		if g.Mark > 0 {
			usedMarks[g.Mark] = true
		}
	}
	for _, e := range c.Egresses {
		if e.Table > 0 {
			usedTables[e.Table] = true
		}
		if e.RulePriority > 0 {
			usedPrefs[e.RulePriority] = true
		}
		if e.Mark > 0 {
			usedMarks[e.Mark] = true
		}
	}

	nextFree := func(start int, used map[int]bool) int {
		for n := start; ; n++ {
			if !used[n] {
				used[n] = true
				return n
			}
		}
	}
	nextMark := func(start uint32) uint32 {
		for m := start; ; m++ {
			if !usedMarks[m] && (m & ^c.Runtime.MarkMask) == 0 {
				usedMarks[m] = true
				return m
			}
		}
	}

	nextGroupTable := c.Runtime.RouteTableBase
	nextGroupPref := c.Runtime.RulePrefBase
	for i := range c.EgressGroups {
		g := &c.EgressGroups[i]
		if g.Table == 0 {
			g.Table = nextFree(nextGroupTable, usedTables)
			nextGroupTable = g.Table + 1
		}
		if g.RulePriority == 0 {
			g.RulePriority = nextFree(nextGroupPref, usedPrefs)
			nextGroupPref = g.RulePriority + 1
		}
		if g.Mark == 0 {
			g.Mark = nextMark(uint32(g.Table))
		}
	}

	nextEgressTable := max(c.Runtime.RouteTableBase+100, nextGroupTable)
	nextEgressPref := max(c.Runtime.RulePrefBase+100, nextGroupPref)
	for i := range c.Egresses {
		e := &c.Egresses[i]
		if e.Table == 0 {
			e.Table = nextFree(nextEgressTable, usedTables)
			nextEgressTable = e.Table + 1
		}
		if e.RulePriority == 0 {
			e.RulePriority = nextFree(nextEgressPref, usedPrefs)
			nextEgressPref = e.RulePriority + 1
		}
		if e.Mark == 0 {
			e.Mark = nextMark(uint32(e.Table))
		}
	}
}

// Validate checks schema consistency, multi-dimensional matcher syntax, routing/mark
// uniqueness, proxy/airport bindings, and injection safety.
func (c *Config) Validate() error {
	if c.APIVersion != APIVersion || c.Kind != Kind {
		return fmt.Errorf("expected %s %s", APIVersion, Kind)
	}
	if !idPattern.MatchString(c.Metadata.Name) || strings.TrimSpace(c.Metadata.Version) == "" {
		return fmt.Errorf("metadata.name and metadata.version required")
	}
	if !nftIDPattern.MatchString(c.Runtime.NFTTable) {
		return fmt.Errorf("invalid runtime.nft_table %q", c.Runtime.NFTTable)
	}
	if c.Runtime.MarkMask == 0 {
		return fmt.Errorf("runtime.mark_mask must be nonzero")
	}
	if c.Runtime.RulePrefMainSuppress < 1 || c.Runtime.RulePrefMainSuppress >= c.Runtime.RulePrefBase {
		return fmt.Errorf("rule_pref_main_suppress must precede rule_pref_base")
	}
	if c.Runtime.ProbeTable <= 0 || (c.Runtime.ProbeTable >= 253 && c.Runtime.ProbeTable <= 255) {
		return fmt.Errorf("invalid probe_table %d", c.Runtime.ProbeTable)
	}
	if c.Runtime.OffloadFlowtable.Enabled {
		if !nftIDPattern.MatchString(c.Runtime.OffloadFlowtable.Name) {
			return fmt.Errorf("invalid flowtable name %q", c.Runtime.OffloadFlowtable.Name)
		}
		for _, dev := range c.Runtime.OffloadFlowtable.Devices {
			if !ifacePattern.MatchString(dev) {
				return fmt.Errorf("invalid flowtable device %q", dev)
			}
		}
	}
	if err := c.validateBootGuard(); err != nil {
		return err
	}
	if err := c.validateCarrierLists(); err != nil {
		return err
	}
	if err := c.validateGeo(); err != nil {
		return err
	}
	if err := c.validateScopesAndApps(); err != nil {
		return err
	}
	if err := c.validateEgressesAndGroups(); err != nil {
		return err
	}
	if err := c.validatePolicies(); err != nil {
		return err
	}
	if err := c.validateDNSRouter(); err != nil {
		return err
	}
	return c.validateDDNS()
}

func (c *Config) validateBootGuard() error {
	bg := c.BootGuard
	if !nftIDPattern.MatchString(bg.TableName) {
		return fmt.Errorf("invalid boot_guard.table_name %q", bg.TableName)
	}
	if bg.MaxWaitSeconds < 0 {
		return fmt.Errorf("boot_guard.max_wait_seconds must be >= 0")
	}
	if !bg.Enabled {
		return nil
	}
	if !bg.AllowRouterLocal {
		return fmt.Errorf("boot_guard.allow_router_local must stay true to avoid locking out router management")
	}
	if len(bg.LANInterfaces) == 0 || len(bg.SourceCIDRs) == 0 || len(bg.DestinationCIDRs) == 0 {
		return fmt.Errorf("enabled boot_guard requires lan_interfaces, source_cidrs and destination_cidrs")
	}
	for _, dev := range bg.LANInterfaces {
		if !ifacePattern.MatchString(dev) {
			return fmt.Errorf("invalid boot_guard interface %q", dev)
		}
	}
	for _, cidr := range append(slices.Clone(bg.SourceCIDRs), bg.DestinationCIDRs...) {
		if err := validateIPv4CIDR(cidr); err != nil {
			return fmt.Errorf("boot_guard CIDR %q: %w", cidr, err)
		}
	}
	return nil
}

func (c *Config) validateCarrierLists() error {
	cl := c.CarrierLists
	if cl.TimeoutSeconds < 1 || cl.TimeoutSeconds > 300 {
		return fmt.Errorf("carrier_lists.timeout_seconds must be 1..300")
	}
	if cl.MinEntriesRatio <= 0 || cl.MinEntriesRatio > 1 {
		return fmt.Errorf("carrier_lists.min_entries_ratio must be (0, 1]")
	}
	if cl.RejectPrefixShorterThan < 1 || cl.RejectPrefixShorterThan > 32 {
		return fmt.Errorf("carrier_lists.reject_prefix_shorter_than must be 1..32")
	}
	seenFiles := map[string]bool{}
	for name, src := range cl.Sources {
		if !nftIDPattern.MatchString(name) {
			return fmt.Errorf("invalid carrier set name %q", name)
		}
		if src.File == "" || strings.Contains(src.File, "/") || strings.Contains(src.File, "..") || seenFiles[src.File] {
			return fmt.Errorf("invalid or duplicate carrier list file %q", src.File)
		}
		seenFiles[src.File] = true
	}
	return nil
}

func (c *Config) validateGeo() error {
	for i, e := range c.Geo.CustomEntries {
		if err := validateIPv4CIDR(e.CIDR); err != nil {
			return fmt.Errorf("geo.custom_entries[%d]: %w", i, err)
		}
		if e.Country == "" && e.Region == "" && e.ASN == 0 {
			return fmt.Errorf("geo.custom_entries[%d]: country, region or asn required", i)
		}
		if e.Country != "" && NormalizeCountryCode(e.Country) == "" {
			return fmt.Errorf("geo.custom_entries[%d]: invalid country %q", i, e.Country)
		}
		if e.Region != "" && NormalizeRegionCode(e.Region) == "" {
			return fmt.Errorf("geo.custom_entries[%d]: unsupported region %q", i, e.Region)
		}
	}
	return nil
}

func (c *Config) validateScopesAndApps() error {
	scopes := map[string]SourceScope{}
	for _, s := range c.SourceScopes {
		if !idPattern.MatchString(s.ID) || (scopes[s.ID].ID != "") {
			return fmt.Errorf("invalid or duplicate source_scope %q", s.ID)
		}
		for _, dev := range s.IIFNames {
			if !ifacePattern.MatchString(dev) {
				return fmt.Errorf("source_scope %s: invalid iifname %q", s.ID, dev)
			}
		}
		for _, cidr := range s.SourceCIDRs {
			if err := validateIPv4CIDR(cidr); err != nil {
				return fmt.Errorf("source_scope %s: %w", s.ID, err)
			}
		}
		for _, mac := range s.SourceMACs {
			if !macPattern.MatchString(mac) {
				return fmt.Errorf("source_scope %s: invalid MAC %q", s.ID, mac)
			}
		}
		scopes[s.ID] = s
	}
	for _, s := range c.SourceScopes {
		if _, err := ExpandSourceScope(scopes, s.ID, map[string]bool{}); err != nil {
			return fmt.Errorf("source_scope %s: %w", s.ID, err)
		}
	}

	apps := map[string]bool{}
	for _, a := range c.Applications {
		if !idPattern.MatchString(a.ID) || apps[a.ID] {
			return fmt.Errorf("invalid or duplicate application %q", a.ID)
		}
		apps[a.ID] = true
		if err := validateDomainMatch("application "+a.ID, a.Domains); err != nil {
			return err
		}
		if err := validateProtocolsAndPorts("application "+a.ID, a.Protocols, nil, a.DestPorts); err != nil {
			return err
		}
		for _, cidr := range a.DestCIDRs {
			if err := validateIPv4CIDR(cidr); err != nil {
				return fmt.Errorf("application %s: %w", a.ID, err)
			}
		}
		for _, cc := range a.Countries {
			if NormalizeCountryCode(cc) == "" {
				return fmt.Errorf("application %s: invalid country %q", a.ID, cc)
			}
		}
		for _, reg := range a.Regions {
			if NormalizeRegionCode(reg) == "" {
				return fmt.Errorf("application %s: unsupported region %q", a.ID, reg)
			}
		}
	}
	return nil
}

func (c *Config) validateEgressesAndGroups() error {
	if len(c.Egresses) == 0 {
		return fmt.Errorf("at least one egress is required")
	}
	validTypes := []string{"physical_wan", "vlan_wan", "emergency_wan", "wireguard", "tun", "proxy_tproxy", "airport_group"}
	validTiers := []string{"primary", "backup", "airport_fallback", "emergency"}
	validProbeMethods := []string{"icmp", "tcp", "http", "link"}
	usedTables := map[int]bool{c.Runtime.ProbeTable: true, c.Runtime.TProxyTable: true, 0: true, 253: true, 254: true, 255: true}
	usedPrefs := map[int]bool{c.Runtime.RulePrefMainSuppress: true, c.Runtime.ProbeRulePref: true, c.Runtime.TProxyRulePref: true}
	usedMarks := map[uint32]bool{0: true}
	egresses := map[string]Egress{}

	subs := map[string]bool{}
	for _, s := range c.ProxySubscriptions {
		if !idPattern.MatchString(s.ID) || subs[s.ID] {
			return fmt.Errorf("invalid or duplicate proxy_subscription %q", s.ID)
		}
		if s.URL == "" && s.File == "" {
			return fmt.Errorf("proxy_subscription %s requires url or file", s.ID)
		}
		subs[s.ID] = true
	}
	pnodes := map[string]bool{}
	for _, n := range c.ProxyNodes {
		if !idPattern.MatchString(n.ID) || pnodes[n.ID] {
			return fmt.Errorf("invalid or duplicate proxy_node %q", n.ID)
		}
		pnodes[n.ID] = true
	}

	checkAlloc := func(kind, id string, table, pref int, mark uint32) error {
		if table <= 0 || (table >= 253 && table <= 255) || usedTables[table] {
			return fmt.Errorf("%s %s: invalid or colliding route table %d", kind, id, table)
		}
		if pref < 1 || pref >= 32766 || usedPrefs[pref] {
			return fmt.Errorf("%s %s: invalid or colliding rule priority %d", kind, id, pref)
		}
		if mark == 0 || (mark & ^c.Runtime.MarkMask) != 0 || usedMarks[mark] {
			return fmt.Errorf("%s %s: invalid or colliding mark 0x%x", kind, id, mark)
		}
		usedTables[table] = true
		usedPrefs[pref] = true
		usedMarks[mark] = true
		return nil
	}

	for _, e := range c.Egresses {
		if !idPattern.MatchString(e.ID) {
			return fmt.Errorf("invalid egress id %q", e.ID)
		}
		if _, dup := egresses[e.ID]; dup {
			return fmt.Errorf("duplicate egress id %q", e.ID)
		}
		if !slices.Contains(validTypes, e.Type) {
			return fmt.Errorf("egress %s: unsupported type %q", e.ID, e.Type)
		}
		if !slices.Contains(validTiers, e.Tier) {
			return fmt.Errorf("egress %s: unsupported tier %q", e.ID, e.Tier)
		}
		isProxyTProxy := e.Type == "proxy_tproxy" || e.Type == "airport_group"
		if !isProxyTProxy && !ifacePattern.MatchString(e.Interface) {
			return fmt.Errorf("egress %s: invalid interface %q", e.ID, e.Interface)
		}
		if e.Device != "" && !ifacePattern.MatchString(e.Device) {
			return fmt.Errorf("egress %s: invalid device %q", e.ID, e.Device)
		}
		if isProxyTProxy && (e.TProxyPort < 1 || e.TProxyPort > 65535) {
			return fmt.Errorf("egress %s: invalid tproxy_port %d", e.ID, e.TProxyPort)
		}
		if e.Type == "proxy_tproxy" && e.ProxyNode != "" && !pnodes[e.ProxyNode] {
			return fmt.Errorf("egress %s: unknown proxy_node %q", e.ID, e.ProxyNode)
		}
		for _, sid := range e.SubscriptionIDs {
			if !subs[sid] {
				return fmt.Errorf("egress %s: unknown subscription_id %q", e.ID, sid)
			}
		}
		if !slices.Contains(validProbeMethods, e.Probe.Method) {
			return fmt.Errorf("egress %s: unsupported probe method %q", e.ID, e.Probe.Method)
		}
		if e.Probe.IntervalSeconds < 1 || e.Probe.TimeoutSeconds < 1 || e.Probe.FailuresToDown < 1 || e.Probe.SuccessesToUp < 1 || e.Probe.HoldDownSeconds < 0 {
			return fmt.Errorf("egress %s: invalid probe thresholds", e.ID)
		}
		if e.Probe.Method != "link" && len(e.Probe.Targets) == 0 {
			return fmt.Errorf("egress %s: probe method %s requires targets", e.ID, e.Probe.Method)
		}
		if (e.Probe.Method == "tcp" || e.Probe.Method == "http") && (e.Probe.Port < 1 || e.Probe.Port > 65535) {
			return fmt.Errorf("egress %s: probe port must be 1..65535", e.ID)
		}
		if e.Probe.Method == "icmp" {
			for _, t := range e.Probe.Targets {
				ip, err := netip.ParseAddr(t)
				if err != nil || !ip.Is4() || ip.Zone() != "" {
					return fmt.Errorf("egress %s: icmp target %q must be IPv4 address", e.ID, t)
				}
			}
		}
		if err := checkAlloc("egress", e.ID, e.Table, e.RulePriority, e.Mark); err != nil {
			return err
		}
		egresses[e.ID] = e
	}

	groups := map[string]bool{}
	for _, g := range c.EgressGroups {
		if !idPattern.MatchString(g.ID) || groups[g.ID] {
			return fmt.Errorf("invalid or duplicate egress_group %q", g.ID)
		}
		groups[g.ID] = true
		if len(g.Members) == 0 {
			return fmt.Errorf("egress_group %s: requires at least one member", g.ID)
		}
		if g.FailAction == "" {
			g.FailAction = "unreachable"
		}
		if g.FailAction != "unreachable" && g.FailAction != "blackhole" {
			return fmt.Errorf("egress_group %s: unsupported fail_action %q", g.ID, g.FailAction)
		}
		seenMember := map[string]bool{}
		for _, m := range g.Members {
			if _, ok := egresses[m]; !ok || seenMember[m] {
				return fmt.Errorf("egress_group %s: invalid or duplicate member %q", g.ID, m)
			}
			seenMember[m] = true
		}
		if err := checkAlloc("egress_group", g.ID, g.Table, g.RulePriority, g.Mark); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validatePolicies() error {
	if len(c.Policies) == 0 {
		return fmt.Errorf("at least one policy is required")
	}
	groups := map[string]bool{}
	for _, g := range c.EgressGroups {
		groups[g.ID] = true
	}
	scopes := map[string]bool{}
	for _, s := range c.SourceScopes {
		scopes[s.ID] = true
	}
	apps := map[string]bool{}
	for _, a := range c.Applications {
		apps[a.ID] = true
	}
	seenIDs := map[string]bool{}
	for _, p := range c.Policies {
		if !idPattern.MatchString(p.ID) || seenIDs[p.ID] {
			return fmt.Errorf("invalid or duplicate policy %q", p.ID)
		}
		seenIDs[p.ID] = true
		if p.Priority < 1 || p.Priority > 65535 {
			return fmt.Errorf("policy %s: priority must be 1..65535", p.ID)
		}
		for _, sid := range p.Match.SourceScopes {
			if !scopes[sid] {
				return fmt.Errorf("policy %s: unknown source_scope %q", p.ID, sid)
			}
		}
		for _, aid := range p.Match.Applications {
			if !apps[aid] {
				return fmt.Errorf("policy %s: unknown application %q", p.ID, aid)
			}
		}
		for _, dev := range p.Match.IIFNames {
			if !ifacePattern.MatchString(dev) {
				return fmt.Errorf("policy %s: invalid iifname %q", p.ID, dev)
			}
		}
		for _, mac := range p.Match.SourceMACs {
			if !macPattern.MatchString(mac) {
				return fmt.Errorf("policy %s: invalid MAC %q", p.ID, mac)
			}
		}
		for _, cidr := range append(append(slices.Clone(p.Match.SourceCIDRs), p.Match.DestCIDRs...), append(slices.Clone(p.Match.Exclude.SourceCIDRs), p.Match.Exclude.DestCIDRs...)...) {
			if err := validateIPv4CIDR(cidr); err != nil {
				return fmt.Errorf("policy %s: invalid CIDR %q: %w", p.ID, cidr, err)
			}
		}
		if err := validateProtocolsAndPorts("policy "+p.ID, p.Match.Protocols, p.Match.SourcePorts, p.Match.DestPorts); err != nil {
			return err
		}
		if err := validateProtocolsAndPorts("policy "+p.ID+" exclude", nil, nil, p.Match.Exclude.DestPorts); err != nil {
			return err
		}
		if err := validateDomainMatch("policy "+p.ID, p.Match.Domains); err != nil {
			return err
		}
		for _, setName := range p.Match.CarrierSets {
			if _, ok := c.CarrierLists.Sources[setName]; !ok {
				return fmt.Errorf("policy %s: unknown carrier_set %q", p.ID, setName)
			}
		}
		for _, cc := range append(slices.Clone(p.Match.Countries), p.Match.Exclude.Countries...) {
			if NormalizeCountryCode(cc) == "" {
				return fmt.Errorf("policy %s: invalid country %q", p.ID, cc)
			}
		}
		for _, reg := range append(slices.Clone(p.Match.Regions), p.Match.Exclude.Regions...) {
			if NormalizeRegionCode(reg) == "" {
				return fmt.Errorf("policy %s: unsupported region %q", p.ID, reg)
			}
		}
		hasDestMatcher := len(p.Match.DestCIDRs) > 0 || len(p.Match.CarrierSets) > 0 ||
			len(p.Match.Applications) > 0 || len(p.Match.Countries) > 0 || len(p.Match.Regions) > 0 || len(p.Match.ASNs) > 0 ||
			len(p.Match.Domains.Exact) > 0 || len(p.Match.Domains.Suffix) > 0
		if p.Match.AnyDestination && hasDestMatcher {
			return fmt.Errorf("policy %s: any_destination cannot be combined with specific destination matchers", p.ID)
		}
		hasAnyCriteria := p.Match.AnyDestination || hasDestMatcher ||
			len(p.Match.SourceScopes) > 0 || len(p.Match.SourceCIDRs) > 0 || len(p.Match.SourceMACs) > 0 ||
			len(p.Match.IIFNames) > 0 || len(p.Match.Protocols) > 0 || len(p.Match.SourcePorts) > 0 || len(p.Match.DestPorts) > 0
		if !hasAnyCriteria {
			return fmt.Errorf("policy %s: policy match cannot be completely empty", p.ID)
		}
		if p.Action.Block && p.Action.EgressGroup != "" {
			return fmt.Errorf("policy %s: block action cannot specify egress_group", p.ID)
		}
		if !p.Action.Block && !groups[p.Action.EgressGroup] {
			return fmt.Errorf("policy %s: unknown egress_group %q", p.ID, p.Action.EgressGroup)
		}
		switch strings.ToLower(strings.TrimSpace(p.Action.DNSUpstream)) {
		case "", "auto", "remote", "domestic":
		default:
			return fmt.Errorf("policy %s: invalid dns_upstream %q", p.ID, p.Action.DNSUpstream)
		}
	}
	return nil
}

func (c *Config) validateDNSRouter() error {
	if !c.DNSRouter.Enabled {
		return nil
	}
	if c.DNSRouter.MinTTLSeconds < 1 || c.DNSRouter.MaxTTLSeconds < c.DNSRouter.MinTTLSeconds {
		return fmt.Errorf("dns_router TTL bounds invalid")
	}
	if len(c.DNSRouter.DomesticUpstreams) == 0 || len(c.DNSRouter.RemoteUpstreams) == 0 {
		return fmt.Errorf("dns_router requires domestic_upstreams and remote_upstreams")
	}
	return nil
}

func (c *Config) validateDDNS() error {
	if !c.DDNS.Enabled {
		return nil
	}
	if c.DDNS.Provider != "alidns" {
		return fmt.Errorf("ddns.provider %q unsupported (supported: alidns)", c.DDNS.Provider)
	}
	if strings.TrimSpace(c.DDNS.Domain) == "" || len(c.DDNS.Records) == 0 {
		return fmt.Errorf("ddns requires domain and at least one record")
	}
	if c.DDNS.TTL < 1 || c.DDNS.TTL > 86400 {
		return fmt.Errorf("ddns.ttl must be 1..86400")
	}
	if c.DDNS.SyncIntervalSeconds < 5 {
		return fmt.Errorf("ddns.sync_interval_seconds must be >= 5")
	}
	if !validSecretRef(c.DDNS.AccessKeyIDRef) || !validSecretRef(c.DDNS.AccessKeySecretRef) {
		return fmt.Errorf("ddns credentials must use env:// or file:// references")
	}
	egresses := map[string]bool{}
	for _, e := range c.Egresses {
		egresses[e.ID] = true
	}
	seenRRLine := map[string]bool{}
	for _, r := range c.DDNS.Records {
		if strings.TrimSpace(r.RR) == "" || strings.TrimSpace(r.Line) == "" {
			return fmt.Errorf("ddns record requires rr and line")
		}
		key := r.RR + "|" + r.Line
		if seenRRLine[key] {
			return fmt.Errorf("duplicate ddns rr+line %q", key)
		}
		seenRRLine[key] = true
		if !egresses[r.Egress] {
			return fmt.Errorf("ddns record %s: unknown egress %q", key, r.Egress)
		}
		for _, fb := range r.FallbackEgresses {
			if !egresses[fb] {
				return fmt.Errorf("ddns record %s: unknown fallback_egress %q", key, fb)
			}
		}
	}
	return nil
}

func validateDomainMatch(ctx string, dm DomainMatch) error {
	for _, list := range [][]string{dm.Exact, dm.Suffix, dm.Exclude} {
		for _, d := range list {
			if _, err := policy.NormalizeDomain(d); err != nil {
				return fmt.Errorf("%s: invalid domain %q: %w", ctx, d, err)
			}
		}
	}
	return nil
}

func validateProtocolsAndPorts(ctx string, protos, sports, dports []string) error {
	for _, p := range protos {
		switch strings.ToLower(p) {
		case "tcp", "udp", "icmp":
		default:
			return fmt.Errorf("%s: unsupported protocol %q", ctx, p)
		}
	}
	hasTCPOrUDP := false
	for _, p := range protos {
		if strings.EqualFold(p, "tcp") || strings.EqualFold(p, "udp") {
			hasTCPOrUDP = true
		}
	}
	if (len(sports) > 0 || len(dports) > 0) && len(protos) > 0 && !hasTCPOrUDP {
		return fmt.Errorf("%s: ports require tcp or udp protocol", ctx)
	}
	for _, expr := range append(slices.Clone(sports), dports...) {
		if _, _, err := parsePortRange(expr); err != nil {
			return fmt.Errorf("%s: %w", ctx, err)
		}
	}
	return nil
}

func parsePortRange(expr string) (int, int, error) {
	m := portPattern.FindStringSubmatch(strings.TrimSpace(expr))
	if m == nil {
		return 0, 0, fmt.Errorf("invalid port expression %q", expr)
	}
	lo, _ := strconv.Atoi(m[1])
	hi := lo
	if m[3] != "" {
		hi, _ = strconv.Atoi(m[3])
	}
	if lo < 1 || lo > 65535 || hi < lo || hi > 65535 {
		return 0, 0, fmt.Errorf("port range %q out of 1..65535", expr)
	}
	return lo, hi, nil
}

func ExpandSourceScope(scopes map[string]SourceScope, id string, visiting map[string]bool) (SourceScope, error) {
	if visiting[id] {
		return SourceScope{}, fmt.Errorf("includes cycle at %s", id)
	}
	s, ok := scopes[id]
	if !ok {
		return SourceScope{}, fmt.Errorf("unknown source_scope %q", id)
	}
	visiting[id] = true
	defer delete(visiting, id)

	out := SourceScope{
		ID:          id,
		IIFNames:    slices.Clone(s.IIFNames),
		SourceCIDRs: slices.Clone(s.SourceCIDRs),
		SourceMACs:  slices.Clone(s.SourceMACs),
	}
	for _, childID := range s.Includes {
		child, err := ExpandSourceScope(scopes, childID, visiting)
		if err != nil {
			return SourceScope{}, err
		}
		out.IIFNames = append(out.IIFNames, child.IIFNames...)
		out.SourceCIDRs = append(out.SourceCIDRs, child.SourceCIDRs...)
		out.SourceMACs = append(out.SourceMACs, child.SourceMACs...)
	}
	out.IIFNames = compactStrings(out.IIFNames)
	out.SourceCIDRs = compactStrings(out.SourceCIDRs)
	out.SourceMACs = compactStrings(out.SourceMACs)
	return out, nil
}

func compactStrings(v []string) []string {
	if len(v) == 0 {
		return nil
	}
	slices.Sort(v)
	return slices.Compact(v)
}

func validSecretRef(ref string) bool {
	return strings.HasPrefix(ref, "env://") || (strings.HasPrefix(ref, "file://") && !strings.Contains(ref, ".."))
}

func validateIPv4CIDR(raw string) error {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return fmt.Errorf("expected IPv4 CIDR")
	}
	return nil
}

// FindEgress looks up an egress by ID.
func (c *Config) FindEgress(id string) (Egress, bool) {
	for _, e := range c.Egresses {
		if e.ID == id {
			return e, true
		}
	}
	return Egress{}, false
}

// FindGroup looks up an egress group by ID.
func (c *Config) FindGroup(id string) (EgressGroup, bool) {
	for _, g := range c.EgressGroups {
		if g.ID == id {
			return g, true
		}
	}
	return EgressGroup{}, false
}
