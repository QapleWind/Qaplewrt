// Package executor is a local laboratory executor. All resources are JSON data;
// there is deliberately no nft, netlink, shell, SSH or device backend.
package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"homelab-policy-controller/internal/policy"
)

const StateSchema = "hpc.lab-state/v1alpha1"
const PlanSchema = "hpc.lab-plan/v1alpha1"
const Mode = "simulation"
const Owner = "hpc-lab"

type Environment struct {
	SchemaVersion          string       `yaml:"schema_version" json:"schema_version"`
	Mode                   string       `yaml:"mode" json:"mode"`
	NodeID                 string       `yaml:"node_id" json:"node_id"`
	BootID                 string       `yaml:"boot_id" json:"boot_id"`
	Lease                  Lease        `yaml:"lease" json:"lease"`
	DWSplitSourceDigest    string       `yaml:"dwsplit_source_digest" json:"dwsplit_source_digest"`
	Interfaces             []Interface  `yaml:"interfaces" json:"interfaces"`
	InternalRoutes         []Route      `yaml:"internal_routes" json:"internal_routes"`
	ProtectedDestinations  []string     `yaml:"protected_destinations" json:"protected_destinations"`
	MainDefaultInterface   string       `yaml:"main_default_interface" json:"main_default_interface"`
	Bindings               []Binding    `yaml:"bindings" json:"bindings"`
	DWSplitSets            []CarrierSet `yaml:"dwsplit_sets" json:"dwsplit_sets"`
	ReservedTables         []int        `yaml:"reserved_tables" json:"reserved_tables"`
	ReservedRulePriorities []int        `yaml:"reserved_rule_priorities" json:"reserved_rule_priorities"`
}
type Lease struct {
	ID                string   `yaml:"id" json:"id"`
	FencingToken      uint32   `yaml:"fencing_token" json:"fencing_token"`
	ExpiresAt         string   `yaml:"expires_at" json:"expires_at"`
	Namespace         string   `yaml:"namespace" json:"namespace"`
	MarkMask          uint32   `yaml:"mark_mask" json:"mark_mask"`
	TableIDs          []int    `yaml:"table_ids" json:"table_ids"`
	RulePriorityRange []int    `yaml:"rule_priority_range" json:"rule_priority_range"`
	HookPriority      int      `yaml:"hook_priority" json:"hook_priority"`
	Ingresses         []string `yaml:"ingresses" json:"ingresses"`
	SourceCIDRs       []string `yaml:"source_cidrs" json:"source_cidrs"`
}
type Interface struct {
	Name string `yaml:"name" json:"name"`
	Up   bool   `yaml:"up" json:"up"`
	Role string `yaml:"role" json:"role"`
}
type Binding struct {
	Egress       string `yaml:"egress" json:"egress"`
	Mark         uint32 `yaml:"mark" json:"mark"`
	TableID      int    `yaml:"table_id" json:"table_id"`
	RulePriority int    `yaml:"rule_priority" json:"rule_priority"`
	Interface    string `yaml:"interface" json:"interface"`
}
type CarrierSet struct {
	Mark  uint32   `yaml:"mark" json:"mark"`
	CIDRs []string `yaml:"cidrs" json:"cidrs"`
}
type Route struct {
	Prefix    string `yaml:"prefix" json:"prefix"`
	Type      string `yaml:"type" json:"type"`
	Interface string `yaml:"interface" json:"interface"`
	Metric    int    `yaml:"metric" json:"metric"`
}
type Table struct {
	ID     int     `json:"id"`
	Routes []Route `json:"routes"`
}
type Rule struct {
	Priority  int      `json:"priority"`
	TableID   int      `json:"table_id"`
	Mark      uint32   `json:"mark"`
	Mask      uint32   `json:"mask"`
	Ingresses []string `json:"ingresses"`
	Sources   []string `json:"sources"`
}
type Match struct {
	PolicyID          string   `json:"policy_id"`
	Priority          int      `json:"priority"`
	Sources           []string `json:"sources"`
	Destinations      []string `json:"destinations"`
	Action            string   `json:"action"`
	Mark              uint32   `json:"mark"`
	AllowedInterfaces []string `json:"allowed_interfaces"`
}
type Classifier struct {
	Mask      uint32   `json:"mask"`
	Ingresses []string `json:"ingresses"`
	Matches   []Match  `json:"matches"`
}

// Guards contain the complete ordered match list, including delegated overrides.
// They are evaluated independently of packet marks and the classifier's presence.
type Guard struct {
	Ingresses     []string `json:"ingresses"`
	Matches       []Match  `json:"matches"`
	ProtectReturn bool     `json:"protect_return"`
}
type Resource struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Owner      string          `json:"owner"`
	Table      *Table          `json:"table,omitempty"`
	Rule       *Rule           `json:"rule,omitempty"`
	Classifier *Classifier     `json:"classifier,omitempty"`
	Guard      *Guard          `json:"guard,omitempty"`
	Foreign    json.RawMessage `json:"foreign,omitempty"`
}
type Operation struct {
	Stage    string   `json:"stage"`
	Resource Resource `json:"resource"`
}
type Plan struct {
	RuntimeSources             []string               `json:"runtime_sources,omitempty"`
	SchemaVersion              string                 `json:"schema_version"`
	Mode                       string                 `json:"mode"`
	CanApply                   bool                   `json:"can_apply"`
	Digest                     string                 `json:"digest"`
	ControllerPlanDigest       string                 `json:"controller_plan_digest"`
	ControllerBlockers         []policy.Diagnostic    `json:"controller_blockers"`
	HealthSnapshot             *policy.HealthSnapshot `json:"health_snapshot"`
	NodeID                     string                 `json:"node_id"`
	BootID                     string                 `json:"boot_id"`
	EnvironmentDigest          string                 `json:"environment_digest"`
	ExpectedGeneration         uint32                 `json:"expected_generation"`
	ExpectedStateDigest        string                 `json:"expected_state_digest"`
	LeaseID                    string                 `json:"lease_id"`
	FencingToken               uint32                 `json:"fencing_token"`
	CreatedAt                  string                 `json:"created_at"`
	ExpiresAt                  string                 `json:"expires_at"`
	ConfirmationTimeoutSeconds int                    `json:"confirmation_timeout_seconds"`
	Operations                 []Operation            `json:"operations"`
	Limitations                []string               `json:"limitations"`
}
type Event struct {
	At     string `json:"at"`
	Phase  string `json:"phase"`
	Detail string `json:"detail"`
}
type Transaction struct {
	ID                string     `json:"id"`
	PlanDigest        string     `json:"plan_digest"`
	Phase             string     `json:"phase"`
	Deadline          string     `json:"deadline"`
	Generation        uint32     `json:"generation"`
	EnvironmentDigest string     `json:"environment_digest"`
	ForeignDigest     string     `json:"foreign_digest"`
	LeaseID           string     `json:"lease_id"`
	FencingToken      uint32     `json:"fencing_token"`
	BootID            string     `json:"boot_id"`
	PreviousOwned     []Resource `json:"previous_owned"`
	Desired           []Resource `json:"desired"`
	Events            []Event    `json:"events"`
}
type State struct {
	SchemaVersion       string        `json:"schema_version"`
	Mode                string        `json:"mode"`
	CanApply            bool          `json:"can_apply"`
	Checksum            string        `json:"checksum"`
	Environment         Environment   `json:"environment"`
	Generation          uint32        `json:"generation"`
	LastClock           string        `json:"last_clock"`
	LastConfirmedDigest string        `json:"last_confirmed_digest"`
	LastKnownGood       []Resource    `json:"last_known_good"`
	Resources           []Resource    `json:"resources"`
	Protections         []Resource    `json:"protections"`
	Transactions        []Transaction `json:"transactions"`
	RecoveryRequired    bool          `json:"recovery_required"`
}

func hash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
func clone[T any](v T) T {
	b, _ := json.Marshal(v)
	var c T
	if err := json.Unmarshal(b, &c); err != nil {
		panic(err)
	}
	return c
}
func stamp(t time.Time) string            { return t.UTC().Format(time.RFC3339Nano) }
func instant(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }
func active(t Transaction) bool {
	return t.Phase == "preparing" || t.Phase == "applied_pending_confirm"
}
func (s *State) baselineDigest() string {
	return hash(struct {
		Environment Environment
		Generation  uint32
		Resources   []Resource
		Protections []Resource
	}{s.Environment, s.Generation, s.Resources, s.Protections})
}
func (s *State) current() *Transaction {
	for i := len(s.Transactions) - 1; i >= 0; i-- {
		if active(s.Transactions[i]) {
			return &s.Transactions[i]
		}
	}
	return nil
}
func event(t *Transaction, at time.Time, phase, detail string) {
	t.Phase = phase
	t.Events = append(t.Events, Event{stamp(at), phase, detail})
}
func invalid(format string, args ...any) error { return fmt.Errorf(format, args...) }
