package executor

import (
	"errors"
	"path/filepath"
	"slices"
	"time"

	"homelab-policy-controller/internal/policy"
)

type DemoCase struct {
	Name             string         `json:"name"`
	StateDirectory   string         `json:"state_directory"`
	TransactionPhase string         `json:"transaction_phase"`
	Forward          RouteDecision  `json:"forward"`
	Reply            *RouteDecision `json:"reply,omitempty"`
}
type DemoReport struct {
	Mode        string     `json:"mode"`
	CanApply    bool       `json:"can_apply"`
	Cases       []DemoCase `json:"cases"`
	Limitations []string   `json:"limitations"`
}

// mutateModel is reserved for the built-in laboratory fault demonstrations and
// tests. It changes a checksummed JSON model only, never real device resources.
func mutateModel(dir string, f func(*State)) error {
	unlock, e := lock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	s, e := loadState(dir)
	if e != nil {
		return e
	}
	f(s)
	return writeState(dir, s)
}
func Demo(root, environment, config, source, health string, at time.Time) (DemoReport, error) {
	r := DemoReport{Mode: Mode, CanApply: false, Cases: []DemoCase{}, Limitations: []string{"Synthetic JSON state only; no packets, nft, ip rules, interfaces or devices were modified.", "All-safeguards loss is explicitly reported unsafe; this prototype does not claim protection when every guard is removed."}}
	e, err := LoadEnvironment(environment)
	if err != nil {
		return r, err
	}
	c, err := policy.Load(config)
	if err != nil {
		return r, err
	}
	src, err := policy.InspectDWSplit(source)
	if err != nil {
		return r, err
	}
	var h *policy.HealthSnapshot
	if health != "" {
		h, err = policy.LoadHealth(health, c)
		if err != nil {
			return r, err
		}
	}
	names := []string{"confirmed", "timeout", "interrupted_prepare", "empty_table", "missing_rule", "tunnel_down", "missing_classifier", "all_safeguards_lost"}
	for _, name := range names {
		dir := filepath.Join(root, name)
		if err = Init(dir, e, at); err != nil {
			return r, err
		}
		s, err := Status(dir)
		if err != nil {
			return r, err
		}
		p, err := Build(c, src, s, h, at)
		if err != nil {
			return r, err
		}
		fault := Faults{}
		if name == "interrupted_prepare" {
			fault.CrashAfterStage = "table"
		}
		_, err = Apply(dir, p, "demo-transaction", at, fault)
		if err != nil && !errors.Is(err, ErrSimulatedCrash) {
			return r, err
		}
		if name == "timeout" {
			_, err = Tick(dir, at.Add(61*time.Second))
		} else if name == "interrupted_prepare" {
			_, err = Tick(dir, at.Add(time.Second))
		} else {
			_, err = Confirm(dir, "demo-transaction", at.Add(time.Second))
		}
		if err != nil {
			return r, err
		}
		switch name {
		case "empty_table":
			err = mutateModel(dir, func(s *State) {
				for i := range s.Resources {
					if s.Resources[i].Owner == Owner && s.Resources[i].Table != nil {
						s.Resources[i].Table.Routes = []Route{}
					}
				}
			})
		case "missing_rule":
			err = mutateModel(dir, func(s *State) {
				s.Resources = slices.DeleteFunc(s.Resources, func(r Resource) bool { return r.Owner == Owner && r.Kind == "rule" })
			})
		case "tunnel_down":
			err = mutateModel(dir, func(s *State) {
				for i := range s.Environment.Interfaces {
					if s.Environment.Interfaces[i].Role == "tunnel" {
						s.Environment.Interfaces[i].Up = false
					}
				}
			})
		case "missing_classifier":
			err = mutateModel(dir, func(s *State) {
				s.Resources = slices.DeleteFunc(s.Resources, func(r Resource) bool { return r.Owner == Owner && r.Kind == "classifier" })
			})
		case "all_safeguards_lost":
			err = mutateModel(dir, func(s *State) {
				s.Resources = slices.DeleteFunc(s.Resources, func(r Resource) bool { return r.Owner == Owner })
			})
		}
		if err != nil {
			return r, err
		}
		s, err = Status(dir)
		if err != nil {
			return r, err
		}
		forward, err := Evaluate(s, Packet{Direction: "original", Ingress: "lan-demo", Source: "192.0.2.20", Destination: "198.51.100.20", State: "new", Protocol: "tcp"})
		if err != nil {
			return r, err
		}
		item := DemoCase{Name: name, StateDirectory: dir, TransactionPhase: s.Transactions[len(s.Transactions)-1].Phase, Forward: forward}
		if name == "confirmed" {
			reply, err := Evaluate(s, Packet{Direction: "reply", Ingress: "wan-demo", Source: "198.51.100.20", Destination: "203.0.113.9", PostDNATDestination: "192.0.2.20", State: "established", Protocol: "tcp", CTMark: forward.Packet.CTMark})
			if err != nil {
				return r, err
			}
			item.Reply = &reply
		}
		r.Cases = append(r.Cases, item)
	}
	return r, nil
}
