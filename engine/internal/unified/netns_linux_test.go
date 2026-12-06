//go:build linux

package unified

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnifiedKernelNetns exercises real Linux nftables, flowtable, boot_guard,
// ip rule suppress_prefixlength 0, and inbound ct mark pinning inside a disposable
// network namespace when HPC_KERNEL_TEST=1 is set.
func TestUnifiedKernelNetns(t *testing.T) {
	if os.Getenv("HPC_KERNEL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("real kernel netns test requires root and HPC_KERNEL_TEST=1")
	}

	var nonce [4]byte
	_, _ = rand.Read(nonce[:])
	ns := "sdwan-ut-" + hex.EncodeToString(nonce[:])
	runHost := func(args ...string) {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	runHost("netns", "add", ns)
	defer func() { _ = exec.Command("ip", "netns", "delete", ns).Run() }()

	runNS := func(args ...string) string {
		t.Helper()
		full := append([]string{"netns", "exec", ns}, args...)
		out, err := exec.Command("ip", full...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", full, err, out)
		}
		return string(out)
	}

	runNS("ip", "link", "set", "lo", "up")
	for _, v := range []struct {
		name string
		cidr string
	}{
		{"br-lan", "192.168.1.1/24"},
		{"wan-ct", "198.51.100.1/24"},
		{"wan-cu", "203.0.113.1/24"},
		{"utun", "172.16.0.1/30"},
	} {
		runNS("ip", "link", "add", v.name, "type", "dummy")
		runNS("ip", "addr", "add", v.cidr, "dev", v.name)
		runNS("ip", "link", "set", v.name, "up")
	}

	dir := t.TempDir()
	for _, f := range []string{"chinanet.list", "unicom.list", "china.list"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("198.51.100.0/24\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := Load("../../examples/unified-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.DataDir = dir
	cfg.Runtime.StatusFile = filepath.Join(dir, "status.json")
	cfg.Runtime.OffloadFlowtable.HardwareOffload = false
	cfg.Runtime.OffloadFlowtable.Devices = []string{"br-lan"}
	cfg.Egresses = []Egress{
		{ID: "wan_ct", Type: "physical_wan", Interface: "wan-ct", Device: "wan-ct", Mark: 101, Table: 101, RulePriority: 101, Offload: true, Probe: ProbeConfig{Method: "link", IntervalSeconds: 5, TimeoutSeconds: 1, FailuresToDown: 2, SuccessesToUp: 1}},
		{ID: "wan_cu", Type: "physical_wan", Interface: "wan-cu", Device: "wan-cu", Mark: 102, Table: 102, RulePriority: 102, Offload: true, Probe: ProbeConfig{Method: "link", IntervalSeconds: 5, TimeoutSeconds: 1, FailuresToDown: 2, SuccessesToUp: 1}},
		{ID: "proxy_tun", Type: "tun", Interface: "utun", Device: "utun", Mark: 100, Table: 100, RulePriority: 100, Offload: false, Probe: ProbeConfig{Method: "link", IntervalSeconds: 5, TimeoutSeconds: 1, FailuresToDown: 2, SuccessesToUp: 1}},
	}
	cfg.EgressGroups = []EgressGroup{
		{ID: "ct_chain", Members: []string{"wan_ct", "wan_cu"}, FailAction: "unreachable", Mark: 121, Table: 121, RulePriority: 121},
		{ID: "cu_chain", Members: []string{"wan_cu", "wan_ct"}, FailAction: "unreachable", Mark: 122, Table: 122, RulePriority: 122},
		{ID: "foreign_chain", Members: []string{"proxy_tun", "wan_ct"}, FailAction: "unreachable", Mark: 125, Table: 125, RulePriority: 125},
	}
	cfg.Policies = []Policy{
		{ID: "carrier_ct", Enabled: true, Priority: 200, Match: PolicyMatch{CarrierSets: []string{"ct4"}}, Action: PolicyAction{EgressGroup: "ct_chain"}},
		{ID: "carrier_cu", Enabled: true, Priority: 210, Match: PolicyMatch{CarrierSets: []string{"cu4"}}, Action: PolicyAction{EgressGroup: "cu_chain"}},
		{ID: "default_foreign", Enabled: true, Priority: 900, Match: PolicyMatch{AnyDestination: true}, Action: PolicyAction{EgressGroup: "foreign_chain"}},
	}
	cfg.CarrierLists.Sources = map[string]CarrierSource{
		"ct4": {File: "chinanet.list", Required: true},
		"cu4": {File: "unicom.list", Required: false},
		"cn4": {File: "china.list", Required: true},
	}
	cfg.ApplyDefaults()

	nsBackend := &netnsBackend{ns: ns}
	eng, err := NewEngine(cfg, nsBackend)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start in netns: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background(), false) }()

	// Verify LAN route lookup beats fwmark table via pref 98 suppress_prefixlength 0
	routeOut := runNS("ip", "-4", "route", "get", "192.168.1.50", "mark", "0x79")
	if !strings.Contains(routeOut, "dev br-lan") {
		t.Fatalf("expected suppress_prefixlength 0 main lookup for LAN return, got: %s", routeOut)
	}
	// Verify carrier mark routes via table 121 -> wan-ct
	wanOut := runNS("ip", "-4", "route", "get", "8.8.8.8", "mark", "0x79")
	if !strings.Contains(wanOut, "dev wan-ct") {
		t.Fatalf("expected mark 121 (0x79) to route via wan-ct, got: %s", wanOut)
	}
	// Verify inbound pin mark 102 (0x66) returns via wan-cu
	inOut := runNS("ip", "-4", "route", "get", "8.8.8.8", "mark", "0x66")
	if !strings.Contains(inOut, "dev wan-cu") {
		t.Fatalf("expected inbound return mark 102 (0x66) via wan-cu, got: %s", inOut)
	}
}

type netnsBackend struct {
	OSBackend
	ns string
}

func (n *netnsBackend) RunNFT(ctx context.Context, script string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", n.ns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	return cmd.CombinedOutput()
}

func (n *netnsBackend) ListNFTTable(ctx context.Context, table string) (bool, []byte, error) {
	out, err := exec.CommandContext(ctx, "ip", "netns", "exec", n.ns, "nft", "-j", "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "No such file") {
			return false, nil, nil
		}
		return false, out, err
	}
	return true, out, nil
}

func (n *netnsBackend) DeleteNFTTable(ctx context.Context, table string) error {
	exists, _, _ := n.ListNFTTable(ctx, table)
	if !exists {
		return nil
	}
	_, err := n.RunNFT(ctx, "delete table inet "+table+"\n")
	return err
}

func (n *netnsBackend) RunIP(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"-n", n.ns}, args...)
	return exec.CommandContext(ctx, "ip", full...).CombinedOutput()
}

func (n *netnsBackend) ResolveInterface(_ context.Context, logical, overrideDev string) (InterfaceInfo, error) {
	dev := overrideDev
	if dev == "" {
		dev = logical
	}
	return InterfaceInfo{
		Logical:   logical,
		Device:    dev,
		Up:        true,
		IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")},
	}, nil
}

func (n *netnsBackend) ExistingDevices(_ context.Context) (map[string]bool, error) {
	return map[string]bool{"br-lan": true, "wan-ct": true, "wan-cu": true, "utun": true}, nil
}
