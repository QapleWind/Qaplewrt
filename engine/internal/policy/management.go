package policy

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Management is an optional, fully round-trippable extension to PolicyBundle.
// References are never resolved by the compiler or local management service.
type Management struct {
	SoftwareNodes []SoftwareNode  `yaml:"software_nodes" json:"software_nodes"`
	DefaultGroup  string          `yaml:"default_group" json:"default_group"`
	Legacy        *LegacyPlanning `yaml:"legacy,omitempty" json:"legacy,omitempty"`
	DNSPreview    *DNSPlanning    `yaml:"dns_preview,omitempty" json:"dns_preview,omitempty"`
}
type SoftwareNode struct {
	ID            string             `yaml:"id" json:"id"`
	Name          string             `yaml:"name" json:"name"`
	Protocol      string             `yaml:"protocol" json:"protocol"`
	Server        string             `yaml:"server" json:"server"`
	Port          int                `yaml:"port" json:"port"`
	Method        string             `yaml:"method" json:"method"`
	Flow          string             `yaml:"flow" json:"flow"`
	TLSServerName string             `yaml:"tls_server_name" json:"tls_server_name"`
	SecretRefs    map[string]string  `yaml:"secret_refs" json:"secret_refs"`
	WireGuard     *WireGuardPlanning `yaml:"wireguard,omitempty" json:"wireguard,omitempty"`
}
type WireGuardPlanning struct {
	Addresses  []string `yaml:"addresses" json:"addresses"`
	AllowedIPs []string `yaml:"allowed_ips" json:"allowed_ips"`
	DNS        []string `yaml:"dns" json:"dns"`
	MTU        int      `yaml:"mtu" json:"mtu"`
	ListenPort int      `yaml:"listen_port" json:"listen_port"`
	Keepalive  int      `yaml:"keepalive" json:"keepalive"`
}
type LegacyPlanning struct {
	Version   int               `yaml:"version" json:"version"`
	Network   LegacyNetwork     `yaml:"network" json:"network"`
	DNS       LegacyDNS         `yaml:"dns" json:"dns"`
	Groups    []LegacyGroup     `yaml:"groups" json:"groups"`
	RuleNames map[string]string `yaml:"rule_names" json:"rule_names"`
}
type LegacyNetwork struct {
	Mode             string `yaml:"mode" json:"mode"`
	ServiceInterface string `yaml:"service_interface" json:"service_interface"`
	UplinkInterface  string `yaml:"uplink_interface" json:"uplink_interface"`
	ServiceCIDR      string `yaml:"service_cidr" json:"service_cidr"`
	DHCP             bool   `yaml:"dhcp" json:"dhcp"`
}
type LegacyDNS struct {
	Bootstrap string `yaml:"bootstrap" json:"bootstrap"`
	Direct    string `yaml:"direct" json:"direct"`
	Remote    string `yaml:"remote" json:"remote"`
}
type LegacyGroup struct {
	ID                string   `yaml:"id" json:"id"`
	Name              string   `yaml:"name" json:"name"`
	Mode              string   `yaml:"mode" json:"mode"`
	Members           []string `yaml:"members" json:"members"`
	Selected          string   `yaml:"selected" json:"selected"`
	IntervalSeconds   int      `yaml:"interval_seconds" json:"interval_seconds"`
	TimeoutSeconds    int      `yaml:"timeout_seconds" json:"timeout_seconds"`
	FailureThreshold  int      `yaml:"failure_threshold" json:"failure_threshold"`
	RecoveryThreshold int      `yaml:"recovery_threshold" json:"recovery_threshold"`
	CooldownSeconds   int      `yaml:"cooldown_seconds" json:"cooldown_seconds"`
	Targets           []string `yaml:"targets" json:"targets"`
}

var secretReference = regexp.MustCompile(`^secret://[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$`)

func IsSecretRef(s string) bool { return secretReference.MatchString(s) && !strings.Contains(s, "..") }
func validateManagement(c *Config) []Diagnostic {
	out := []Diagnostic{}
	add := func(code, path, msg string) { out = append(out, Diagnostic{"error", code, path, msg}) }
	if c.Management == nil {
		return out
	}
	seen := map[string]bool{}
	for _, n := range c.Management.SoftwareNodes {
		path := "management.software_nodes." + n.ID
		if !identifier.MatchString(n.ID) || seen[n.ID] {
			add("software_node_id", path, "software node ID invalid or duplicated")
		}
		seen[n.ID] = true
		if !slices.Contains([]string{"direct", "socks", "shadowsocks", "trojan", "vless", "wireguard"}, n.Protocol) {
			add("software_protocol", path, "unsupported protocol")
		}
		if n.Protocol != "direct" {
			_, e := netip.ParseAddr(n.Server)
			if e != nil {
				if _, e = NormalizeDomain(n.Server); e != nil {
					add("software_server", path, "server must be an IP or hostname without credentials")
				}
			}
			if n.Port < 1 || n.Port > 65535 {
				add("software_port", path, "server port must be 1..65535")
			}
		} else if n.Server != "" || n.Port != 0 || len(n.SecretRefs) > 0 || n.WireGuard != nil {
			add("direct_fields", path, "direct is an explicit software outbound and cannot contain endpoint/credential fields")
		}
		for key, ref := range n.SecretRefs {
			if !slices.Contains([]string{"password", "username", "uuid", "private_key", "public_key", "pre_shared_key", "reality_public_key", "reality_short_id"}, key) || !IsSecretRef(ref) {
				add("secret_reference", path, "only named secret:// references are accepted; never paste credential material")
			}
		}
		required := map[string][]string{"shadowsocks": {"password"}, "trojan": {"password"}, "vless": {"uuid"}, "wireguard": {"private_key", "public_key"}}
		for _, key := range required[n.Protocol] {
			if !IsSecretRef(n.SecretRefs[key]) {
				add("secret_reference_missing", path, "required credential reference is missing")
			}
		}
		if n.Protocol == "shadowsocks" && !slices.Contains([]string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}, n.Method) {
			add("software_method", path, "unsupported Shadowsocks method")
		}
		if n.Flow != "" && (n.Protocol != "vless" || n.Flow != "xtls-rprx-vision") {
			add("software_flow", path, "unsupported transport/flow")
		}
		if n.TLSServerName != "" {
			if _, e := NormalizeDomain(n.TLSServerName); e != nil {
				add("software_tls", path, "invalid TLS server name")
			}
		}
		if n.Protocol == "wireguard" {
			if n.WireGuard == nil || len(n.WireGuard.Addresses) == 0 || len(n.WireGuard.AllowedIPs) == 0 {
				add("wireguard_planning", path, "WireGuard address and allowed IP planning required")
			} else {
				for _, values := range [][]string{n.WireGuard.Addresses, n.WireGuard.AllowedIPs} {
					hasIPv4 := false
					for _, v := range values {
						p, e := netip.ParsePrefix(v)
						if e != nil || p.Addr().Is4In6() {
							add("wireguard_prefix", path, "invalid WireGuard prefix")
						}
						hasIPv4 = hasIPv4 || (e == nil && p.Addr().Is4())
					}
					if !hasIPv4 {
						add("wireguard_ipv4_required", path, "WireGuard planning requires IPv4 addresses and AllowedIPs")
					}
				}
				for _, v := range n.WireGuard.DNS {
					ip, e := netip.ParseAddr(v)
					if e != nil || ip.Is4In6() || ip.Zone() != "" {
						add("wireguard_dns", path, "WireGuard display-only DNS requires literal IP addresses")
					}
				}
				if n.WireGuard.MTU < 1280 || n.WireGuard.MTU > 1400 || n.WireGuard.ListenPort < 0 || n.WireGuard.ListenPort > 65535 || n.WireGuard.Keepalive < 0 || n.WireGuard.Keepalive > 65535 {
					add("wireguard_options", path, "invalid WireGuard MTU/port/keepalive")
				}
			}
		} else if n.WireGuard != nil {
			add("wireguard_planning", path, "WireGuard options require wireguard protocol")
		}
	}
	if len(c.Management.SoftwareNodes) > 64 {
		add("software_capacity", "management", "maximum 64 software nodes")
	}
	if c.Management.DefaultGroup != "" && !slices.ContainsFunc(c.EgressGroups, func(g EgressGroup) bool { return g.ID == c.Management.DefaultGroup }) {
		add("default_group", "management.default_group", "unknown default group")
	}
	return append(out, ValidateDNSPlanning(c)...)
}
