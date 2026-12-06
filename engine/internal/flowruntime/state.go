// Package flowruntime owns bounded DNS evidence and observed egress health.
// It has no device access; the isolated Linux adapter installs its decisions.
package flowruntime

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"homelab-policy-controller/internal/policy"
)

const MaxBindings = 256
const MaxTTL = 300

var ErrConflict = errors.New("shared address has incompatible source-specific actions; quarantined")

type Lease struct {
	Blocked bool   `json:"blocked,omitempty" yaml:"-"`
	Source  string `json:"source" yaml:"source"`
	ID      string `json:"id" yaml:"id"`
	Version uint64 `json:"version" yaml:"-"`
	Until   int64  `json:"until_boot_ns" yaml:"-"`
}
type Member struct {
	LastError    string `json:"last_error,omitempty"`
	Instance     string `json:"instance"`
	State        string `json:"state"`
	Successes    int    `json:"successes"`
	Failures     int    `json:"failures"`
	Observed     int64  `json:"observed_boot_ns"`
	RecoverAfter int64  `json:"recover_after_boot_ns"`
}
type Binding struct {
	Source       string `json:"source"`
	Address      string `json:"address"`
	Domain       string `json:"domain"`
	LeaseID      string `json:"lease_id"`
	LeaseVersion uint64 `json:"lease_version"`
	Group        string `json:"group"`
	Policy       string `json:"policy"`
	Until        int64  `json:"until_boot_ns"`
	Conflict     bool   `json:"conflict"`
}
type State struct {
	Pulse    int64             `json:"supervision_boot_ns"`
	Epoch    uint64            `json:"epoch"`
	Bundle   string            `json:"bundle"`
	Clients  map[string]Lease  `json:"clients"`
	Members  map[string]Member `json:"members"`
	Bindings []Binding         `json:"bindings"`
}

func Freshness(c *policy.Config) time.Duration {
	return time.Duration(3*c.Health.IntervalSeconds+2) * time.Second
}
func New(c *policy.Config, bundle string, epoch uint64, clients []Lease, now int64) (*State, error) {
	if err := ValidateConfig(c); err != nil {
		return nil, err
	}
	s := &State{Epoch: epoch, Bundle: bundle, Clients: map[string]Lease{}, Members: map[string]Member{}, Bindings: []Binding{}}
	for _, e := range c.Egresses {
		if e.Type == "software" {
			s.Members[e.ID] = Member{State: "unknown"}
		}
	}
	if len(clients) == 0 || len(clients) > 32 {
		return nil, fmt.Errorf("explicit client lease registry required")
	}
	for _, l := range clients {
		a, e := netip.ParseAddr(l.Source)
		if e != nil || !netip.MustParsePrefix("192.0.2.0/24").Contains(a) || a.Is4In6() || l.Source == "192.0.2.0" || l.Source == "192.0.2.1" || l.Source == "192.0.2.255" || l.ID == "" || len(l.ID) > 63 || l.Until <= now || l.Until-now > int64(10*time.Minute) {
			return nil, fmt.Errorf("invalid illustrative client lease")
		}
		if _, ok := s.Clients[l.Source]; ok {
			return nil, fmt.Errorf("duplicate lease source")
		}
		if l.Version == 0 {
			l.Version = 1
		}
		s.Clients[l.Source] = l
	}
	return s, nil
}
func (s *State) Expire(now int64) {
	s.Bindings = slices.DeleteFunc(s.Bindings, func(b Binding) bool {
		l, ok := s.Clients[b.Source]
		return !ok || (b.LeaseID != l.ID || b.LeaseVersion != l.Version) || l.Until <= now || (b.Until <= now)
	})
}
func (s *State) Sample(c *policy.Config, id string, ok bool, now int64) {
	m := s.Members[id]
	if m.Observed > now || now-m.Observed > int64(Freshness(c)) {
		m.State = "unknown"
		m.Successes = 0
		m.Failures = 0
	}
	m.Observed = now
	if ok {
		m.Failures = 0
		m.Successes++
		if m.State != "healthy" {
			m.State = "recovering"
		}
		if m.Successes >= c.Health.SuccessesToUp && now >= m.RecoverAfter {
			m.State = "healthy"
		}
	} else {
		m.Successes = 0
		m.Failures++
		if m.State != "healthy" || m.Failures >= c.Health.FailuresToDown {
			m.State = "down"
			m.RecoverAfter = now + int64(time.Duration(c.Health.HoldDownSeconds)*time.Second)
		}
	}
	s.Members[id] = m
}
func (s *State) Snapshot(c *policy.Config, now int64, wall time.Time) *policy.HealthSnapshot {
	h := &policy.HealthSnapshot{SchemaVersion: 1, EvaluatedAt: wall.UTC().Format(time.RFC3339Nano), MaxAgeSeconds: int(Freshness(c) / time.Second), Members: []policy.MemberHealth{}}
	for id, m := range s.Members {
		state := m.State
		if (m.Instance == "" && m.State != "down") || m.Observed <= 0 || m.Observed > now || now-m.Observed > int64(Freshness(c)) {
			state = "unknown"
		}
		h.Members = append(h.Members, policy.MemberHealth{Egress: id, State: state, ObservedAt: wall.UTC().Format(time.RFC3339Nano), Reason: "observed core HTTP over isolated veth bearer; monotonic freshness enforced"})
	}
	slices.SortFunc(h.Members, func(a, b policy.MemberHealth) int {
		if a.Egress < b.Egress {
			return -1
		}
		if a.Egress > b.Egress {
			return 1
		}
		return 0
	})
	return h
}
func (s *State) Decision(c *policy.Config, source, domain, address string, now int64) (policy.Decision, error) {
	l, ok := s.Clients[source]
	if !ok || l.Blocked || l.Until <= now {
		return policy.Decision{}, fmt.Errorf("unregistered or expired source lease")
	}
	return policy.Explain(c, policy.Query{SourceIP: source, Domain: domain, DestinationIP: address, AddressFamily: "ipv4"}, s.Snapshot(c, now, time.Now()))
}
func Delegated(d policy.Decision) bool {
	return d.Outcome == "preserve_existing_behavior" || d.Outcome == "delegate_dwsplit"
}
func (s *State) Bind(c *policy.Config, source, domain string, answers []Answer, epoch uint64, lease string, version uint64, now int64) error {
	if epoch != s.Epoch || (s.Clients[source].ID != lease || s.Clients[source].Version != version) || s.Clients[source].Until <= now || s.Clients[source].Blocked {
		return fmt.Errorf("stale DNS epoch or client lease")
	}
	s.Expire(now)
	next := slices.Clone(s.Bindings)
	next = slices.DeleteFunc(next, func(b Binding) bool {
		return b.Source == source && b.Domain == domain && !b.Conflict
	})
	conflict := false
	for _, a := range answers {
		d, e := s.Decision(c, source, domain, a.Address, now)
		if e != nil {
			return e
		}
		if d.Outcome != "select_egress" && !Delegated(d) {
			return fmt.Errorf("DNS address classification is not available")
		}
		until := now + int64(time.Duration(a.TTL)*time.Second)
		if until > s.Clients[source].Until {
			until = s.Clients[source].Until
		}
		b := Binding{Source: source, Address: a.Address, Domain: domain, LeaseID: lease, LeaseVersion: version, Group: d.EgressGroup, Policy: d.Policy, Until: until}
		for _, old := range next {
			if old.Source == source && old.Address == a.Address && (old.Group != b.Group || old.Conflict) {
				b.Conflict = true
				conflict = true
				if old.Until > b.Until {
					b.Until = old.Until
				}
			}
		}
		if b.Conflict {
			for i := range next {
				if next[i].Source == source && next[i].Address == a.Address {
					next[i].Conflict = true
					if next[i].Until < b.Until {
						next[i].Until = b.Until
					}
				}
			}
		}
		merged := false
		for i := range next {
			old := next[i]
			if old.Source == b.Source && old.Address == b.Address && old.Domain == b.Domain && old.Group == b.Group && old.LeaseVersion == b.LeaseVersion {
				next[i].Until = max(old.Until, b.Until)
				next[i].Conflict = old.Conflict || b.Conflict
				merged = true
				break
			}
		}
		if !merged {
			next = append(next, b)
		}
	}
	if len(next) > MaxBindings {
		if conflict {
			// Revocation cannot depend on capacity for a new answer record.
			revoked := map[string]int64{}
			for _, b := range next {
				if b.Conflict {
					key := b.Source + " . " + b.Address
					revoked[key] = max(revoked[key], b.Until)
				}
			}
			for i, b := range s.Bindings {
				if end := revoked[b.Source+" . "+b.Address]; end > 0 {
					s.Bindings[i].Conflict = true
					s.Bindings[i].Until = max(end, b.Until)
				}
			}
			return ErrConflict
		}
		return fmt.Errorf("DNS binding capacity exhausted")
	}
	s.Bindings = next
	if conflict {
		return ErrConflict
	}
	return nil
}
func (s *State) Rotate(source, id string, until, now int64) error {
	if _, ok := s.Clients[source]; !ok || id == "" || len(id) > 63 || until <= now || until-now > int64(10*time.Minute) {
		return fmt.Errorf("invalid lease rotation")
	}
	s.Clients[source] = Lease{Source: source, ID: id, Until: until, Version: s.Clients[source].Version + 1, Blocked: true}
	s.Bindings = slices.DeleteFunc(s.Bindings, func(b Binding) bool { return b.Source == source })
	return nil
}
func ValidateConfig(c *policy.Config) error {
	if c.Controller.DNSObservation.Enabled || c.Controller.DNSObservation.QueueLimit != 8 || c.Controller.DNSObservation.RawRetentionDays != 0 {
		return fmt.Errorf("controller observation stays disabled; isolated front requires bounded queue and no raw retention")
	}
	if c.Management == nil || c.Management.DNSPreview == nil {
		return fmt.Errorf("runtime requires explicit DNS planning")
	}
	if c.DNS.Mode != "source_ttl_front" || c.Health.Executor != "isolated_core_probe" || c.Health.IntervalSeconds < 1 || c.Health.IntervalSeconds > 5 || c.Health.FailuresToDown < 1 || c.Health.FailuresToDown > 5 || c.Health.SuccessesToUp < 1 || c.Health.SuccessesToUp > 5 || c.Health.HoldDownSeconds < 1 || c.Health.HoldDownSeconds > 30 {
		return fmt.Errorf("explicit bounded runtime DNS and health contract required")
	}
	if !slices.Equal(c.DNS.FrontListenAddresses, []string{"192.0.2.1"}) || c.DNS.EventAdapter != "isolated_response_ack" || len(c.Management.DNSPreview.ManagedRoutes) != 0 {
		return fmt.Errorf("fixed isolated DNS front and a single business rule source required")
	}
	if len(c.Health.Probes) != 2 {
		return fmt.Errorf("two explicit fixture bearer probes required")
	}
	for _, p := range c.Health.Probes {
		if p.Target != "http://10.112.1.2:18080/component-health" {
			return fmt.Errorf("only the explicit isolated WAN HTTP probe target is supported")
		}
	}
	for _, a := range c.Applications {
		if len(a.IPv4CIDRs)+len(a.IPv6CIDRs)+len(a.ASNs) > 0 {
			return fmt.Errorf("runtime DNS mode requires domain applications without mixed static classifiers")
		}
	}
	for _, p := range c.Policies {
		if len(p.Match.IPv4CIDRs)+len(p.Match.IPv6CIDRs)+len(p.Match.ASNs)+len(p.Match.Regions)+len(p.Match.Carriers) > 0 {
			return fmt.Errorf("runtime DNS mode does not mix static classification")
		}
	}
	return nil
}

func (s *State) Observe(c *policy.Config, id, instance string, ok, linkUp bool, now int64) {
	m := s.Members[id]
	if m.Instance != instance {
		hold := m.RecoverAfter
		if m.Instance != "" {
			hold = max(hold, now+int64(time.Duration(c.Health.HoldDownSeconds)*time.Second))
		}
		m = Member{Instance: instance, State: "unknown", RecoverAfter: hold}
		s.Members[id] = m
	}
	if instance == "" || !linkUp {
		m = s.Members[id]
		m.State = "down"
		m.Successes = 0
		m.Failures++
		m.Observed = now
		m.RecoverAfter = now + int64(time.Duration(c.Health.HoldDownSeconds)*time.Second)
		s.Members[id] = m
		return
	}
	s.Sample(c, id, ok, now)
}
