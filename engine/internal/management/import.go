package management

import (
	"fmt"
	"homelab-policy-controller/internal/policy"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// This is deliberately a reference-only migration review. No implicit ingress
// scope, deployment node or underlay can be inferred from legacy network fields.
type legacyConfig struct {
	Version       int                  `yaml:"version" json:"version"`
	Network       policy.LegacyNetwork `yaml:"network" json:"network"`
	DNS           policy.LegacyDNS     `yaml:"dns" json:"dns"`
	Outbounds     []legacyOutbound     `yaml:"outbounds" json:"outbounds"`
	Groups        []policy.LegacyGroup `yaml:"groups" json:"groups"`
	Rules         []legacyRule         `yaml:"rules" json:"rules"`
	DefaultTarget string               `yaml:"default_target" json:"default_target"`
}
type legacyOutbound struct {
	ID               string `yaml:"id" json:"id"`
	Name             string `yaml:"name" json:"name"`
	Type             string `yaml:"type" json:"type"`
	Server           string `yaml:"server" json:"server"`
	Port             int    `yaml:"port" json:"port"`
	Password         string `yaml:"password" json:"password"`
	Method           string `yaml:"method" json:"method"`
	Username         string `yaml:"username" json:"username"`
	UUID             string `yaml:"uuid" json:"uuid"`
	Flow             string `yaml:"flow" json:"flow"`
	TLSServerName    string `yaml:"tls_server_name" json:"tls_server_name"`
	RealityPublicKey string `yaml:"reality_public_key" json:"reality_public_key"`
	RealityShortID   string `yaml:"reality_short_id" json:"reality_short_id"`
	WireGuard        string `yaml:"wireguard" json:"wireguard"`
}
type legacyRule struct {
	Name   string   `yaml:"name" json:"name"`
	Kind   string   `yaml:"kind" json:"kind"`
	Values []string `yaml:"values" json:"values"`
	Target string   `yaml:"target" json:"target"`
}
type ImportResult struct {
	Mode         string               `json:"mode"`
	CanApply     bool                 `json:"can_apply"`
	Saved        bool                 `json:"saved"`
	Lossless     bool                 `json:"lossless"`
	Disposition  string               `json:"disposition"`
	SourceDigest string               `json:"source_digest,omitempty"`
	Retained     any                  `json:"retained,omitempty"`
	SoftwareNode *policy.SoftwareNode `json:"software_node,omitempty"`
	Diagnostics  []policy.Diagnostic  `json:"diagnostics"`
}

func importError(code string) ImportResult {
	return ImportResult{Mode: "offline", Disposition: "rejected", Diagnostics: []policy.Diagnostic{{Severity: "error", Code: code, Path: "import", Message: "Input rejected without storing or echoing credential material"}}}
}
func ImportSDWAN(b []byte) ImportResult {
	var in legacyConfig
	if policy.DecodeStrict(b, &in) != nil {
		return importError("sdwan_structure_unknown_or_invalid")
	}
	if in.Version != 1 {
		return importError("sdwan_version_unsupported")
	}
	for i, n := range in.Outbounds {
		for _, s := range []string{n.Password, n.Username, n.UUID, n.RealityPublicKey, n.RealityShortID} {
			if s != "" && !policy.IsSecretRef(s) {
				return importError("sdwan_inline_secret_rejected")
			}
		}
		// WG text is handled only by the explicit reference-mode parser below.
		if n.WireGuard != "" {
			parsed := ImportWireGuard([]byte(n.WireGuard))
			if parsed.Disposition == "rejected" {
				return importError("sdwan_wg_reference_import_required")
			}
			// Retain known planning fields, never raw comments or unparsed text.
			v := parsed.SoftwareNode
			w := v.WireGuard
			in.Outbounds[i].WireGuard = fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=%s\nDNS=%s\nMTU=%d\nListenPort=%d\n[Peer]\nPublicKey=%s\nAllowedIPs=%s\nEndpoint=%s\nPersistentKeepalive=%d\n", v.SecretRefs["private_key"], strings.Join(w.Addresses, ","), strings.Join(w.DNS, ","), w.MTU, w.ListenPort, v.SecretRefs["public_key"], strings.Join(w.AllowedIPs, ","), net.JoinHostPort(v.Server, strconv.Itoa(v.Port)), w.Keepalive)
			if ref := v.SecretRefs["pre_shared_key"]; ref != "" {
				in.Outbounds[i].WireGuard += "PresharedKey=" + ref + "\n"
			}
		}
	}
	return ImportResult{Mode: "offline", Disposition: "retained_only", SourceDigest: checksum(in), Retained: in, Diagnostics: []policy.Diagnostic{
		{Severity: "blocker", Code: "sdwan_import_context_required", Path: "import", Message: "Explicit managed ingress scope, deployment node and physical underlay mapping required; no implicit conversion or save"},
		{Severity: "blocker", Code: "sdwan_lossless_projection_unimplemented", Path: "import", Message: "Known fields, rule order, direct/block defaults and complete manual members retained for review; no executable/PolicyBundle projection"},
		{Severity: "blocker", Code: "sdwan_secret_unresolved", Path: "import", Message: "References not resolved; no core check, health probe, credential read or runtime import"},
	}}
}

func ImportWireGuard(b []byte) ImportResult {
	if len(b) > policy.MaxInputBytes {
		return importError("sdwan_wg_input_size")
	}
	sections := map[string]bool{}
	seen := map[string]bool{}
	values := map[string]string{}
	section := ""
	allowed := map[string]bool{"Interface.PrivateKey": true, "Interface.Address": true, "Interface.DNS": true, "Interface.MTU": true, "Interface.ListenPort": true, "Peer.PublicKey": true, "Peer.PresharedKey": true, "Peer.AllowedIPs": true, "Peer.PersistentKeepalive": true, "Peer.Endpoint": true}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if line != "[Interface]" && line != "[Peer]" {
				return importError("sdwan_wg_import_unsupported_field")
			}
			section = strings.Trim(line, "[]")
			if sections[section] {
				return importError("sdwan_wg_single_peer_required")
			}
			sections[section] = true
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = section + "." + strings.TrimSpace(key)
		if !ok || !allowed[key] {
			return importError("sdwan_wg_import_unsupported_field")
		}
		if seen[key] {
			return importError("sdwan_wg_duplicate_field")
		}
		seen[key] = true
		values[key] = strings.TrimSpace(value)
	}
	if !sections["Interface"] || !sections["Peer"] {
		return importError("sdwan_wg_single_peer_required")
	}
	refs := map[string]string{}
	for _, pair := range [][2]string{{"Interface.PrivateKey", "private_key"}, {"Peer.PublicKey", "public_key"}, {"Peer.PresharedKey", "pre_shared_key"}} {
		v := values[pair[0]]
		if v == "" && pair[1] == "pre_shared_key" {
			continue
		}
		if !policy.IsSecretRef(v) {
			return importError("sdwan_inline_secret_rejected")
		}
		refs[pair[1]] = v
	}
	host, port, e := net.SplitHostPort(values["Peer.Endpoint"])
	if e != nil {
		return importError("sdwan_wg_endpoint_invalid")
	}
	p, e := strconv.Atoi(port)
	if e != nil || p < 1 || p > 65535 {
		return importError("sdwan_wg_endpoint_invalid")
	}
	if _, e := netip.ParseAddr(host); e != nil {
		if _, e = policy.NormalizeDomain(host); e != nil {
			return importError("sdwan_wg_endpoint_invalid")
		}
	}
	list := func(s string) []string {
		out := []string{}
		for _, v := range strings.Split(s, ",") {
			v = strings.TrimSpace(v)
			if v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	w := policy.WireGuardPlanning{Addresses: list(values["Interface.Address"]), AllowedIPs: list(values["Peer.AllowedIPs"]), DNS: list(values["Interface.DNS"]), MTU: 1380}
	for i, items := range [][]string{w.Addresses, w.AllowedIPs} {
		has4 := false
		for j, v := range items {
			pre, e := netip.ParsePrefix(v)
			if e != nil || pre.Addr().Is4In6() {
				return importError("sdwan_wg_prefix_invalid")
			}
			has4 = has4 || pre.Addr().Is4()
			if i == 1 {
				items[j] = pre.Masked().String()
			}
		}
		if !has4 {
			return importError("sdwan_wg_ipv4_required")
		}
	}
	for _, v := range w.DNS {
		if ip, e := netip.ParseAddr(v); e != nil || ip.Is4In6() || ip.Zone() != "" {
			return importError("sdwan_wg_dns_invalid")
		}
	}
	for _, item := range []struct {
		key      string
		value    *int
		min, max int
	}{{"Interface.MTU", &w.MTU, 1280, 1400}, {"Interface.ListenPort", &w.ListenPort, 0, 65535}, {"Peer.PersistentKeepalive", &w.Keepalive, 0, 65535}} {
		if v := values[item.key]; v != "" {
			n, e := strconv.Atoi(v)
			if e != nil || n < item.min || n > item.max {
				return importError("sdwan_wg_options_invalid")
			}
			*item.value = n
		}
	}
	n := policy.SoftwareNode{ID: "wg-import", Name: "Reference-only imported WG planning", Protocol: "wireguard", Server: host, Port: p, SecretRefs: refs, WireGuard: &w}
	return ImportResult{Mode: "offline", Disposition: "software_profile_only", SoftwareNode: &n, SourceDigest: checksum(n), Diagnostics: []policy.Diagnostic{{Severity: "blocker", Code: "sdwan_wireguard_endpoint_not_kernel_interface", Path: "import", Message: "User-space endpoint planning; no kernel interface invented; DNS is display-only"}, {Severity: "blocker", Code: "sdwan_secret_unresolved", Path: "import", Message: "Reference-only profile; no credential read or reachability claim"}}}
}
