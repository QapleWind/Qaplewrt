// Package appliance is the bounded Linux deployment adapter for the existing
// HPC policy model. It does not introduce a second business rule language.
package appliance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"homelab-policy-controller/internal/policy"
)

type Guard struct {
	Source string `json:"source"`
	CIDR   string `json:"cidr"`
	Port   uint16 `json:"port"`
}
type Route struct {
	ID      string `json:"id"`
	Table   int    `json:"table"`
	Device  string `json:"device"`
	Gateway string `json:"gateway,omitempty"`
	Probe   string `json:"probe,omitempty"`
	TUN     bool   `json:"tun,omitempty"`
}
type Endpoint struct {
	URL       string `json:"url"`
	TokenFile string `json:"token_file"`
}

// PilotScope is an explicit, single-client deployment boundary. It never
// authorizes a LAN-wide default and keeps the old isolated fixture unchanged.
type PilotScope struct {
	ClientCIDR     string   `json:"client_cidr"`
	ControlCIDRs   []string `json:"control_cidrs"`
	ManagedDomains []string `json:"managed_domains"`
	DNSPassthrough bool     `json:"dns_passthrough"`
}
type Config struct {
	Schema        string              `json:"schema"`
	Lab           bool                `json:"isolated_lab"`
	Role          string              `json:"role"`
	Listen        string              `json:"listen"`
	DNSListen     string              `json:"dns_listen,omitempty"`
	Upstream      string              `json:"upstream,omitempty"`
	PolicyFile    string              `json:"policy_file,omitempty"`
	StateDir      string              `json:"state_dir"`
	TokenFile     string              `json:"token_file"`
	Interface     string              `json:"interface,omitempty"`
	Clients       []string            `json:"clients"`
	TargetCIDR    string              `json:"target_cidr"`
	Ports         []uint16            `json:"ports"`
	StaticTargets []string            `json:"static_targets,omitempty"`
	Guards        []Guard             `json:"guards"`
	Routes        []Route             `json:"routes,omitempty"`
	Bindings      map[string]string   `json:"bindings,omitempty"`
	Agents        map[string]Endpoint `json:"agents,omitempty"`
	Pilot         *PilotScope         `json:"single_client_pilot,omitempty"`
}
type Flow struct {
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Port        uint16   `json:"port"`
	Choices     []string `json:"choices"`
	Until       int64    `json:"until,omitempty"`
}
type Plan struct {
	Version  string `json:"version"`
	Flows    []Flow `json:"flows"`
	Defaults []Flow `json:"defaults"`
	Digest   string `json:"digest"`
}
type Learned struct {
	Source  string `json:"source"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Until   int64  `json:"until"`
}

var ifaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}
func readJSON(path string, v any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if len(b) > 2<<20 {
		return fmt.Errorf("configuration too large")
	}
	return decode(b, v)
}
func Load(path string) (Config, error) {
	var c Config
	e := readJSON(path, &c)
	if e != nil {
		return c, e
	}
	return c, c.validate()
}
func (c Config) validate() error {
	if c.Schema != "hpc.appliance/v1" || (!c.Lab && c.Pilot == nil) {
		return fmt.Errorf("explicit isolated lab or single-client pilot scope required")
	}
	if !slices.Contains([]string{"controller", "edge", "egress"}, c.Role) {
		return fmt.Errorf("unknown role")
	}
	if c.StateDir == "" || c.TokenFile == "" || len(c.Clients) == 0 || len(c.Clients) > 32 || len(c.Ports) == 0 {
		return fmt.Errorf("incomplete deployment")
	}
	clientNet := netip.MustParsePrefix("192.168.1.0/24")
	if c.Pilot == nil {
		if c.TargetCIDR != "198.19.0.0/24" {
			return fmt.Errorf("target boundary outside lab")
		}
	} else {
		var err error
		clientNet, err = netip.ParsePrefix(c.Pilot.ClientCIDR)
		if err != nil || !clientNet.Addr().Is4() || !clientNet.Addr().IsPrivate() || clientNet.Bits() < 24 || len(c.Clients) != 1 {
			return fmt.Errorf("pilot requires exactly one client in an explicit private subnet")
		}
		target, err := netip.ParsePrefix(c.TargetCIDR)
		if err != nil || !target.Addr().Is4() || target != target.Masked() || target.Bits() < 24 || !target.Addr().IsGlobalUnicast() || target.Addr().IsPrivate() || target.Addr().IsLoopback() || target.Overlaps(clientNet) {
			return fmt.Errorf("pilot requires an explicit unicast target range of at most 256 addresses")
		}
		if c.Lab && !netip.MustParsePrefix("198.18.0.0/15").Contains(target.Addr()) {
			return fmt.Errorf("isolated pilot targets must be benchmark addresses")
		}
		if len(c.Pilot.ControlCIDRs) == 0 || len(c.Pilot.ControlCIDRs) > 8 {
			return fmt.Errorf("pilot control networks required")
		}
		for _, raw := range c.Pilot.ControlCIDRs {
			p, err := netip.ParsePrefix(raw)
			if err != nil || !p.Addr().Is4() || p.Bits() < 24 || (!p.Addr().IsPrivate() && !netip.MustParsePrefix("198.18.0.0/15").Contains(p.Addr())) || target.Overlaps(p) {
				return fmt.Errorf("invalid pilot control network")
			}
		}
		if len(c.Pilot.ManagedDomains) == 0 || len(c.Pilot.ManagedDomains) > 64 {
			return fmt.Errorf("bounded pilot domains required")
		}
		for _, s := range c.Pilot.ManagedDomains {
			n, err := policy.NormalizeDomain(s)
			if err != nil || n != s {
				return fmt.Errorf("invalid pilot domain")
			}
		}
		for _, address := range []string{c.Listen, c.DNSListen, c.Upstream} {
			if address == "" {
				continue
			}
			host, port, err := net.SplitHostPort(address)
			if err != nil || port == "" || !c.controlAddress(host) {
				return fmt.Errorf("listener/upstream outside pilot control networks")
			}
		}
	}
	for _, s := range c.Clients {
		a, e := netip.ParseAddr(s)
		if e != nil || !clientNet.Contains(a) || a == clientNet.Addr() || (c.Pilot == nil && (s == "192.168.1.1" || s == "192.168.1.20")) {
			return fmt.Errorf("invalid client")
		}
	}
	for _, p := range c.Ports {
		if p == 0 {
			return fmt.Errorf("invalid port")
		}
	}
	for _, g := range c.Guards {
		if !slices.Contains(c.Clients, g.Source) || g.CIDR != c.TargetCIDR || !slices.Contains(c.Ports, g.Port) {
			return fmt.Errorf("invalid guard")
		}
	}
	for _, t := range c.StaticTargets {
		if !c.target(t) {
			return fmt.Errorf("invalid static target")
		}
	}
	if c.Role == "controller" {
		if c.PolicyFile == "" || len(c.Agents) != 2 {
			return fmt.Errorf("controller requires policy and two agent endpoints")
		}
		for _, role := range []string{"edge", "egress"} {
			a, ok := c.Agents[role]
			u, err := url.Parse(a.URL)
			addr := netip.Addr{}
			if err == nil {
				addr, err = netip.ParseAddr(u.Hostname())
			}
			if !ok || a.TokenFile == "" || err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Port() == "" || !c.controlAddress(addr.String()) {
				return fmt.Errorf("invalid lab agent endpoint")
			}
		}
	} else {
		if !ifaceName.MatchString(c.Interface) || len(c.Routes) == 0 {
			return fmt.Errorf("device interface/routes required")
		}
		ids := map[string]bool{}
		tables := map[int]bool{}
		for _, r := range c.Routes {
			if !slices.Contains([]string{"a", "b", "sdwan", "blocked"}, r.ID) || ids[r.ID] || tables[r.Table] || r.Table < 12101 || r.Table > 12104 || !ifaceName.MatchString(r.Device) {
				return fmt.Errorf("invalid owned route")
			}
			ids[r.ID] = true
			tables[r.Table] = true
			for _, a := range []string{r.Gateway, r.Probe} {
				if a != "" {
					ip, e := netip.ParseAddr(a)
					if e != nil || !ip.Is4() {
						return fmt.Errorf("invalid route address")
					}
				}
			}
		}
	}
	return nil
}
func (c Config) controlAddress(raw string) bool {
	a, e := netip.ParseAddr(raw)
	if e != nil || !a.Is4() || a.IsUnspecified() {
		return false
	}
	if a.IsLoopback() {
		return true
	}
	if c.Pilot == nil {
		return netip.MustParsePrefix("192.168.1.0/24").Contains(a)
	}
	for _, raw := range c.Pilot.ControlCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}
func (c Config) target(s string) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && netip.MustParsePrefix(c.TargetCIDR).Contains(a)
}
func digest(p Plan) string {
	p.Digest = ""
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func validatePlan(c Config, p Plan) error {
	if len(p.Flows) > 256 || len(p.Defaults) > 64 || p.Version == "" || p.Digest != digest(p) {
		return fmt.Errorf("invalid plan/digest")
	}
	seen := map[string]bool{}
	for _, set := range [][]Flow{p.Flows, p.Defaults} {
		for _, f := range set {
			if !slices.Contains(c.Clients, f.Source) || !slices.Contains(c.Ports, f.Port) || len(f.Choices) == 0 || len(f.Choices) > 3 {
				return fmt.Errorf("flow outside authorized scope")
			}
			if f.Destination != "" && !c.target(f.Destination) {
				return fmt.Errorf("destination outside scope")
			}
			if f.Until < 0 || f.Until > time.Now().Add(time.Hour).Unix() {
				return fmt.Errorf("invalid flow lifetime")
			}
			if slices.Contains(f.Choices, "sdwan") && len(f.Choices) != 1 {
				return fmt.Errorf("SD-WAN direct fallback forbidden")
			}
			for _, x := range f.Choices {
				if !slices.Contains([]string{"a", "b", "sdwan", "blocked"}, x) {
					return fmt.Errorf("unknown egress")
				}
			}
			k := fmt.Sprint(f.Source, "/", f.Destination, "/", f.Port)
			if seen[k] {
				return fmt.Errorf("duplicate flow")
			}
			seen[k] = true
		}
	}
	return nil
}
func atomicJSON(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return atomicFile(path, b)
}
func atomicFile(path string, b []byte) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".pending-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func token(path string) (string, error) {
	b, e := os.ReadFile(path)
	t := strings.TrimSpace(string(b))
	if e == nil && len(t) < 32 {
		e = fmt.Errorf("token must be at least 32 characters")
	}
	return t, e
}
func loadPolicy(path string) (*policy.Config, error) {
	c, e := policy.Load(path)
	if e != nil {
		return nil, e
	}
	r := policy.Validate(c)
	if !r.Valid {
		return nil, fmt.Errorf("invalid policy: %+v", r.Diagnostics)
	}
	if c.Metadata.Lifecycle != "lab" || !c.Metadata.IllustrativeOnly {
		return nil, fmt.Errorf("runtime adapter accepts illustrative lab policy only")
	}
	return c, nil
}
