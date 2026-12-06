package appliance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"homelab-policy-controller/internal/policy"
)

type ControllerState struct {
	Policy   *policy.Config `json:"policy"`
	Previous *policy.Config `json:"previous,omitempty"`
	FileHash string         `json:"file_hash"`
	Learned  []Learned      `json:"learned"`
	Plan     Plan           `json:"plan"`
}
type Controller struct {
	mu     sync.Mutex
	cfg    Config
	state  ControllerState
	client *http.Client
	err    string
}

func fileHash(path string) string {
	b, e := os.ReadFile(path)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (c *Controller) call(role, method, path string, in, out any) error {
	ep := c.cfg.Agents[role]
	secret, e := token(ep.TokenFile)
	if e != nil {
		return e
	}
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return e
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequest(method, ep.URL+path, body)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.client.Do(req)
	if e != nil {
		return fmt.Errorf("%s: %w", role, e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if e != nil {
		return e
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s rejected status=%d: %s", role, resp.StatusCode, b)
	}
	return json.Unmarshal(b, out)
}
func (c *Controller) install(p Plan) error {
	for _, role := range []string{"egress", "edge"} {
		var s Status
		if e := c.call(role, "GET", "/v1/status", nil, &s); e != nil {
			return e
		}
		if s.Role != role {
			return fmt.Errorf("wrong agent role at %s", role)
		}
		if s.Digest != p.Digest || !s.Ready {
			if e := c.call(role, "POST", "/v1/apply", p, &s); e != nil {
				return e
			}
		}
		if s.Role != role || s.Digest != p.Digest || !s.Ready {
			return fmt.Errorf("%s did not acknowledge requested plan", role)
		}
	}
	return nil
}
func (c *Controller) publish(p Plan) error {
	if e := c.install(p); e != nil {
		// A partial deployment is restored to the last compatible pair. Permanent
		// guards remain installed even when a device cannot be reached for recovery.
		if c.state.Plan.Digest != "" && c.state.Plan.Digest != p.Digest {
			if re := c.install(c.state.Plan); re != nil {
				log.Printf("recovery_pending: %v", re)
			}
		}
		return e
	}
	return nil
}
func (c *Controller) choices(p *policy.Config, source, dst, name string) ([]string, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	h := &policy.HealthSnapshot{SchemaVersion: 1, EvaluatedAt: now, MaxAgeSeconds: 10}
	// Compile the allowed priority list. Actual availability and switching are
	// evaluated locally by each device, not invented from this eligibility view.
	for _, e := range p.Egresses {
		h.Members = append(h.Members, policy.MemberHealth{Egress: e.ID, State: "healthy", ObservedAt: now})
	}
	d, e := policy.Explain(p, policy.Query{SourceIP: source, DestinationIP: dst, Domain: name, AddressFamily: "ipv4"}, h)
	if e != nil {
		return nil, e
	}
	if d.Outcome == "block" {
		return []string{"blocked"}, nil
	}
	if d.EgressGroup == "" {
		return nil, fmt.Errorf("policy has no explicit default for client %s", source)
	}
	selector := ""
	for _, g := range p.EgressGroups {
		if g.ID == d.EgressGroup {
			selector = g.Selector
		}
	}
	result := []string{}
	for _, candidate := range d.Candidates {
		if !candidate.Eligible || (selector != "priority_failover" && candidate.Egress != d.Egress) {
			continue
		}
		v := c.cfg.Bindings[candidate.Egress]
		if v == "" {
			return nil, fmt.Errorf("unbound egress %s", candidate.Egress)
		}
		result = append(result, v)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("empty allowed egress list")
	}
	if slices.Contains(result, "sdwan") && len(result) > 1 {
		return nil, fmt.Errorf("software path must not fall back to a direct WAN")
	}
	return result, nil
}
func (c *Controller) build(p *policy.Config, learned []Learned) (Plan, error) {
	out := Plan{Version: p.Metadata.Version, Flows: []Flow{}, Defaults: []Flow{}}
	if r := policy.Validate(p); !r.Valid {
		return out, fmt.Errorf("invalid policy: %+v", r.Diagnostics)
	}
	add := func(f Flow) error {
		for i, old := range out.Flows {
			if old.Source == f.Source && old.Destination == f.Destination && old.Port == f.Port {
				if !slices.Equal(old.Choices, f.Choices) {
					return fmt.Errorf("shared IP has conflicting actions for %s/%s", f.Source, f.Destination)
				}
				if old.Until == 0 || f.Until == 0 {
					out.Flows[i].Until = 0
				} else {
					out.Flows[i].Until = max(old.Until, f.Until)
				}
				return nil
			}
		}
		out.Flows = append(out.Flows, f)
		return nil
	}
	for _, src := range c.cfg.Clients {
		choices, e := c.choices(p, src, netip.MustParsePrefix(c.cfg.TargetCIDR).Addr().String(), "")
		if e != nil {
			return out, e
		}
		for _, port := range c.cfg.Ports {
			out.Defaults = append(out.Defaults, Flow{Source: src, Port: port, Choices: choices})
		}
		for _, dst := range c.cfg.StaticTargets {
			choices, e = c.choices(p, src, dst, "")
			if e != nil {
				return out, e
			}
			for _, port := range c.cfg.Ports {
				if e = add(Flow{Source: src, Destination: dst, Port: port, Choices: choices}); e != nil {
					return out, e
				}
			}
		}
	}
	for _, l := range learned {
		if l.Until <= time.Now().Unix() {
			continue
		}
		choices, e := c.choices(p, l.Source, l.Address, l.Name)
		if e != nil {
			return out, e
		}
		for _, port := range c.cfg.Ports {
			if e = add(Flow{Source: l.Source, Destination: l.Address, Port: port, Choices: choices, Until: l.Until}); e != nil {
				return out, e
			}
		}
	}
	slices.SortFunc(out.Flows, func(a, b Flow) int {
		return bytes.Compare([]byte(fmt.Sprint(a.Source, a.Destination, a.Port)), []byte(fmt.Sprint(b.Source, b.Destination, b.Port)))
	})
	out.Digest = digest(out)
	return out, validatePlan(c.cfg, out)
}
func (c *Controller) save() error {
	return atomicJSON(filepath.Join(c.cfg.StateDir, "controller.json"), c.state)
}
func (c *Controller) replacePolicy(p *policy.Config, hash string) error {
	next, e := c.build(p, nil)
	if e != nil {
		return e
	}
	if e = c.publish(next); e != nil {
		return e
	}
	old := c.state
	c.state = ControllerState{Policy: p, Previous: old.Policy, FileHash: hash, Plan: next, Learned: []Learned{}}
	if e = c.save(); e != nil {
		c.state = old
		_ = c.install(old.Plan)
		return e
	}
	log.Printf("policy_confirmed version=%s digest=%s", next.Version, next.Digest)
	c.err = ""
	return nil
}
func (c *Controller) watch() {
	for range time.Tick(2 * time.Second) {
		c.mu.Lock()
		hash := fileHash(c.cfg.PolicyFile)
		var e error
		if hash != "" && hash != c.state.FileHash {
			var p *policy.Config
			p, e = loadPolicy(c.cfg.PolicyFile)
			if e == nil {
				e = c.replacePolicy(p, hash)
			}
		} else {
			e = c.install(c.state.Plan)
		}
		if e != nil {
			if c.err != e.Error() {
				log.Printf("reconcile_failed: %v", e)
			}
			c.err = e.Error()
		} else {
			c.err = ""
		}
		c.mu.Unlock()
	}
}
func RunController(cfg Config) error {
	lock, e := lockState(cfg.StateDir)
	if e != nil {
		return e
	}
	defer lock.Close()

	secret, e := token(cfg.TokenFile)
	if e != nil {
		return e
	}
	c := &Controller{cfg: cfg, client: &http.Client{Timeout: 15 * time.Second}}
	e = readJSON(filepath.Join(cfg.StateDir, "controller.json"), &c.state)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if c.state.Policy == nil {
		p, e := loadPolicy(cfg.PolicyFile)
		if e != nil {
			return e
		}
		if e = c.replacePolicy(p, fileHash(cfg.PolicyFile)); e != nil {
			return e
		}
	} else {
		// Expired bindings are never revived across a process or VM restart.
		p, e := c.build(c.state.Policy, c.state.Learned)
		if e != nil {
			return e
		}
		if e = c.publish(p); e != nil {
			return e
		}
		c.state.Plan = p
		if e = c.save(); e != nil {
			return e
		}
	}
	if e = c.startDNS(); e != nil {
		return e
	}
	go c.watch()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", authorized(secret, func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		devices := map[string]Status{}
		ready := true
		for _, role := range []string{"edge", "egress"} {
			var s Status
			if e := c.call(role, "GET", "/v1/status", nil, &s); e != nil {
				s.Error = e.Error()
			}
			devices[role] = s
			ready = ready && s.Ready && s.Digest == c.state.Plan.Digest
		}
		respond(w, map[string]any{"version": c.state.Plan.Version, "digest": c.state.Plan.Digest, "ready": ready, "devices": devices, "learned": c.state.Learned, "error": c.err})
	}))
	mux.HandleFunc("POST /v1/rollback", authorized(secret, func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.state.Previous == nil {
			http.Error(w, "no previous confirmed policy", 409)
			return
		}
		if e := c.replacePolicy(c.state.Previous, fileHash(cfg.PolicyFile)); e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		respond(w, map[string]any{"version": c.state.Plan.Version, "digest": c.state.Plan.Digest})
	}))
	return (&http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second}).ListenAndServe()
}
