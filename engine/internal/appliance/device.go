package appliance

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type DeviceState struct {
	Plan     Plan  `json:"plan"`
	Previous *Plan `json:"previous,omitempty"`
}
type Device struct {
	mu     sync.Mutex
	cfg    Config
	state  DeviceState
	health map[string]bool
	active string
	shape  string
	err    string
}
type Status struct {
	Role    string          `json:"role"`
	Digest  string          `json:"digest"`
	Version string          `json:"version"`
	Ready   bool            `json:"ready"`
	Health  map[string]bool `json:"health"`
	Error   string          `json:"error,omitempty"`
}

func command(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if e != nil {
		return string(b), fmt.Errorf("%s: %w: %s", name, e, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}
func nft(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	b, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("nft: %w: %s", e, b)
	}
	return nil
}
func tablePrefix(name string) string {
	if _, e := command("nft", "list", "table", "inet", name); e == nil {
		return "delete table inet " + name + "\n"
	}
	return ""
}
func mark(t int) string { return fmt.Sprintf("0x%x", uint32(t)<<16) }
func (d *Device) route(id string) Route {
	for _, r := range d.cfg.Routes {
		if r.ID == id {
			return r
		}
	}
	return Route{ID: "blocked", Table: 12104, Device: d.cfg.Interface}
}
func (d *Device) guard() error {
	var b strings.Builder
	b.WriteString(tablePrefix("hpc_product_guard"))
	b.WriteString("table inet hpc_product_guard {\n chain forward { type filter hook prerouting priority -149; policy accept;\n")
	for _, g := range d.cfg.Guards {
		fmt.Fprintf(&b, "iifname %q ip saddr %s ip daddr %s tcp dport %d meta mark & 0xffff0000 != %s counter drop\n", d.cfg.Interface, g.Source, g.CIDR, g.Port, mark(12103))
	}
	b.WriteString("}\n}\n")
	return nft(b.String())
}
func (d *Device) routes() error {
	for _, r := range d.cfg.Routes {
		t := fmt.Sprint(r.Table)
		if _, e := command("ip", "-4", "route", "replace", "unreachable", "default", "metric", "32760", "table", t); e != nil {
			return e
		}
		rules, e := command("ip", "-4", "rule", "show")
		if e != nil {
			return e
		}
		expected := fmt.Sprintf("%d:", r.Table)
		if !strings.Contains(rules, expected) {
			if _, e = command("ip", "-4", "rule", "add", "pref", t, "fwmark", mark(r.Table)+"/0xffff0000", "table", t); e != nil {
				return e
			}
		} else {
			found := false
			for _, line := range strings.Split(rules, "\n") {
				if strings.HasPrefix(line, expected) && strings.Contains(line, mark(r.Table)+"/0xffff0000") && strings.Contains(line, "lookup "+t) {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("routing resource conflict at %s", expected)
			}
		}
		if r.ID == "blocked" {
			continue
		}
		if r.TUN {
			if _, e = command("ip", "link", "show", "dev", r.Device); e != nil {
				continue
			}
		}
		args := []string{"-4", "route", "replace", "default"}
		if r.Gateway != "" {
			args = append(args, "via", r.Gateway)
		}
		args = append(args, "dev", r.Device)
		if r.Gateway != "" {
			args = append(args, "onlink")
		}
		args = append(args, "metric", "10", "table", t)
		if _, e = command("ip", args...); e != nil {
			return e
		}
		if r.Probe != "" {
			pref := fmt.Sprint(80 + r.Table - 12101)
			present := false
			for _, line := range strings.Split(rules, "\n") {
				if !strings.HasPrefix(line, pref+":") {
					continue
				}
				if !strings.Contains(line, "to "+r.Probe) || !strings.Contains(line, "lookup "+t) {
					return fmt.Errorf("probe rule conflict at %s", pref)
				}
				present = strings.Contains(line, "iif lo")
				if !present { // Migrate this adapter's earlier destination-only probe rule.
					if _, e = command("ip", "-4", "rule", "del", "pref", pref, "to", r.Probe+"/32", "table", t); e != nil {
						return e
					}
				}
			}
			if !present {
				if _, e = command("ip", "-4", "rule", "add", "pref", pref, "iif", "lo", "to", r.Probe+"/32", "table", t); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func (d *Device) observe() map[string]bool {
	h := map[string]bool{"blocked": true}
	for _, r := range d.cfg.Routes {
		if r.ID == "blocked" {
			continue
		}
		if r.TUN {
			_, e := command("ip", "link", "show", "dev", r.Device)
			h[r.ID] = e == nil
		} else if r.Probe != "" {
			_, e := command("ping", "-c", "1", "-W", "1", "-I", r.Device, r.Probe)
			h[r.ID] = e == nil
		} else {
			h[r.ID] = true
		}
	}
	return h
}
func (d *Device) choose(f Flow) string {
	if slices.Contains(f.Choices, "sdwan") {
		return "sdwan"
	}
	for _, id := range f.Choices {
		if d.health[id] {
			return id
		}
	}
	return "blocked"
}
func (d *Device) program(p Plan) string {
	var b strings.Builder
	b.WriteString(tablePrefix("hpc_product"))
	fmt.Fprintf(&b, "table inet hpc_product {\n comment \"hpc:%s\"\n", p.Digest)
	groups := map[string][]string{}
	for _, f := range p.Flows {
		if d.cfg.Role == "egress" && !slices.Contains(f.Choices, "sdwan") {
			continue
		}
		ttl := ""
		if f.Until > 0 {
			left := f.Until - time.Now().Unix()
			if left <= 0 {
				continue
			}
			ttl = fmt.Sprintf(" timeout %ds", left)
		}
		id := d.choose(f)
		groups[id] = append(groups[id], fmt.Sprintf("%s . %s . %d%s", f.Source, f.Destination, f.Port, ttl))
	}
	ids := []string{"a", "b", "sdwan", "blocked"}
	for _, id := range ids {
		fmt.Fprintf(&b, "set flows_%s { type ipv4_addr . ipv4_addr . inet_service; flags timeout;", id)
		if len(groups[id]) > 0 {
			fmt.Fprintf(&b, " elements = { %s };", strings.Join(groups[id], ", "))
		}
		b.WriteString(" }\n")
	}
	b.WriteString("chain classify { type filter hook prerouting priority -155; policy accept;\n")
	// Marks are assigned only to packets entering this device's declared LAN.
	for _, id := range ids {
		fmt.Fprintf(&b, "iifname %q ip saddr . ip daddr . tcp dport @flows_%s meta mark set (meta mark & 0x0000ffff) | %s counter return\n", d.cfg.Interface, id, mark(d.route(id).Table))
	}
	for _, g := range d.cfg.Guards {
		fmt.Fprintf(&b, "iifname %q ip saddr %s ip daddr %s tcp dport %d counter drop\n", d.cfg.Interface, g.Source, g.CIDR, g.Port)
	}
	if d.cfg.Role == "edge" {
		for _, f := range p.Defaults {
			fmt.Fprintf(&b, "iifname %q ip saddr %s ip daddr %s tcp dport %d meta mark set (meta mark & 0x0000ffff) | %s counter return\n", d.cfg.Interface, f.Source, d.cfg.TargetCIDR, f.Port, mark(d.route(d.choose(f)).Table))
		}
	}
	b.WriteString("}\n}\n")
	return b.String()
}
func (d *Device) verify(p Plan) error {
	if e := d.readback(p, false); e != nil {
		return e
	}
	for _, r := range d.cfg.Routes {
		out, e := command("ip", "-4", "route", "show", "table", fmt.Sprint(r.Table))
		if e != nil || !strings.Contains(out, "unreachable default") {
			return fmt.Errorf("missing fail-closed route %d", r.Table)
		}
		if r.ID != "blocked" && (!r.TUN || d.health[r.ID]) {
			found := false
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "default ") && strings.Contains(line, "dev "+r.Device+" ") && strings.Contains(line, "metric 10") && (r.Gateway == "" || strings.Contains(line, "via "+r.Gateway+" ")) {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("live route differs in table %d", r.Table)
			}
		}
	}
	return nil
}
func (d *Device) reconcile() error {
	if e := d.routes(); e != nil {
		return e
	}
	d.health = d.observe()
	b, _ := json.Marshal(d.health)
	key := d.state.Plan.Digest + string(b)
	if key != d.active || d.verify(d.state.Plan) != nil {
		if e := nft(d.program(d.state.Plan)); e != nil {
			return e
		}
		if e := d.readback(d.state.Plan, true); e != nil {
			return e
		}
		d.active = key
	}
	return nil
}
func (d *Device) apply(p Plan) error {
	if e := validatePlan(d.cfg, p); e != nil {
		return e
	}
	old := d.state
	d.state.Plan = p
	d.active = ""
	if e := d.reconcile(); e != nil {
		d.state = old
		_ = d.reconcile()
		return e
	}
	if old.Plan.Digest != "" && old.Plan.Digest != p.Digest {
		d.state.Previous = &old.Plan
	}
	if e := atomicJSON(filepath.Join(d.cfg.StateDir, "device.json"), d.state); e != nil {
		d.state = old
		d.active = ""
		_ = d.reconcile()
		return e
	}
	d.err = ""
	return nil
}
func authorized(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		next(w, r)
	}
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func RunDevice(c Config) error {
	lock, e := lockState(c.StateDir)
	if e != nil {
		return e
	}
	defer lock.Close()

	secret, e := token(c.TokenFile)
	if e != nil {
		return e
	}
	d := &Device{cfg: c, health: map[string]bool{}}
	if e = d.guard(); e != nil {
		return e
	}
	e = readJSON(filepath.Join(c.StateDir, "device.json"), &d.state)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if d.state.Plan.Digest == "" {
		d.state.Plan = Plan{Version: "protected-start", Flows: []Flow{}, Defaults: []Flow{}}
		d.state.Plan.Digest = digest(d.state.Plan)
	}
	if e = validatePlan(c, d.state.Plan); e != nil {
		return e
	}
	if e = d.reconcile(); e != nil {
		return e
	}
	go func() {
		for range time.Tick(2 * time.Second) {
			d.mu.Lock()
			if e := d.reconcile(); e != nil {
				d.err = e.Error()
				log.Printf("device_reconcile_failed: %v", e)
			} else {
				d.err = ""
			}
			d.mu.Unlock()
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", authorized(secret, func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		// DNS acknowledgement must not reuse the periodic probe cache: the TUN
		// may disappear between two reconciliations. Recheck before reporting.
		d.health = d.observe()
		respond(w, Status{Role: c.Role, Digest: d.state.Plan.Digest, Version: d.state.Plan.Version, Ready: d.verify(d.state.Plan) == nil && d.err == "", Health: d.health, Error: d.err})
	}))
	mux.HandleFunc("POST /v1/apply", authorized(secret, func(w http.ResponseWriter, r *http.Request) {
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		var p Plan
		if e == nil {
			e = decode(b, &p)
		}
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if e = d.apply(p); e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		log.Printf("device_applied version=%s digest=%s", p.Version, p.Digest)
		respond(w, Status{Role: c.Role, Digest: p.Digest, Version: p.Version, Ready: true, Health: d.health})
	}))
	return (&http.Server{Addr: c.Listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second}).ListenAndServe()
}
