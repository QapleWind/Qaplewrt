//go:build linux

package netnslab

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newLab(t *testing.T, timeout int) *Lab {
	t.Helper()
	if os.Getenv("HPC_KERNEL_TEST") != "1" {
		t.Skip("real kernel test requires explicit NIC-free VM")
	}
	l, e := Create(context.Background(), filepath.Join(t.TempDir(), "kernel"), input(t, timeout))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := l.Close(); e != nil {
			t.Error(e)
		}
	})
	return l
}

// Child process sockets are bound inside a freshly-created fixture namespace.
func TestPeerProcess(t *testing.T) {
	mode := os.Getenv("HPC_PEER_MODE")
	if mode == "" {
		t.Skip("namespace socket helper")
	}
	self, _ := inode("/proc/self/ns/net")
	root, _ := inode("/proc/1/ns/net")
	b, _ := os.ReadFile("/proc/cmdline")
	if self == root || !strings.Contains(string(b), "hpc.isolated_vm=1") {
		os.Exit(4)
	}
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 18080}
	if mode == "echo" {
		for _, target := range []string{"198.51.100.20", "203.0.113.20"} {
			c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(target), Port: 18080})
			if e != nil {
				fmt.Println(e)
				os.Exit(4)
			}
			go func() {
				for {
					buf := make([]byte, 1024)
					n, peer, e := c.ReadFromUDP(buf)
					if e != nil {
						os.Exit(4)
					}
					_, _ = c.WriteToUDP([]byte(os.Getenv("HPC_PEER_ROLE")+":"+string(buf[:n])), peer)
				}
			}()
		}
		select {}
	}
	if target := os.Getenv("HPC_PEER_DESTINATION"); target != "" {
		addr.IP = net.ParseIP(target)
	}
	local := &net.UDPAddr{IP: net.ParseIP(os.Getenv("HPC_PEER_SOURCE")), Port: 19080}
	if p := os.Getenv("HPC_PEER_PORT"); p != "" {
		local.Port, _ = strconv.Atoi(p)
	}
	c, e := net.DialUDP("udp4", local, addr)
	if e != nil {
		fmt.Println(e)
		os.Exit(3)
	}
	defer c.Close()
	for i := 0; i < 3; i++ {
		_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = c.Write([]byte("kernel-probe"))
		buf := make([]byte, 1024)
		n, e := c.Read(buf)
		if e == nil {
			fmt.Print(string(buf[:n]))
			os.Exit(0)
		}
	}
	os.Exit(3)
}
func (l *Lab) peers(t *testing.T) {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, role := range []string{"wan", "t1", "t2"} {
		c := exec.Command(l.ip, "netns", "exec", l.names[role], exe, "-test.run=^TestPeerProcess$")
		c.Env = append(os.Environ(), "HPC_PEER_MODE=echo", "HPC_PEER_ROLE="+role)
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	}
	time.Sleep(50 * time.Millisecond)
}
func (l *Lab) probe(t *testing.T, source, want string) {
	l.probeTo(t, source, "198.51.100.20", want)
}
func (l *Lab) probeTo(t *testing.T, source, target, want string) {
	l.probePort(t, source, target, 19080, want)
}
func (l *Lab) probePort(t *testing.T, source, target string, port int, want string) {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command(l.ip, "netns", "exec", l.names["lan"], exe, "-test.run=^TestPeerProcess$")
	c.Env = append(os.Environ(), "HPC_PEER_MODE=probe", "HPC_PEER_SOURCE="+source, "HPC_PEER_DESTINATION="+target, "HPC_PEER_PORT="+strconv.Itoa(port))
	b, e := c.CombinedOutput()
	if want == "blocked" {
		exit, ok := e.(*exec.ExitError)
		if !ok || exit.ExitCode() != 3 {
			t.Fatalf("wanted blocked, received %s", b)
		}
		return
	}
	if e != nil || string(b) != want+":kernel-probe" {
		t.Fatalf("probe got %q, %v; want %s", b, e, want)
	}
}
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestKernelApplyConfirmAndReply(t *testing.T) {
	l := newLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	// Separate delegated source establishes a legacy connection before apply.
	l.probe(t, "192.0.2.10", "wan")
	j, e := l.Apply(ctx)
	must(t, e)
	if j.Phase != "applied_pending_confirm" {
		t.Fatal(j.Phase)
	}
	l.probe(t, "192.0.2.20", "t1")
	l.probe(t, "192.0.2.10", "wan")
	b, e := l.command(ctx, "", l.ip, "netns", "exec", l.names["r"], "conntrack", "-L", "-o", "extended")
	must(t, e)
	if !strings.Contains(string(b), "mark=256") || !strings.Contains(string(b), "mark=101") {
		t.Fatal(string(b))
	}
	b, e = l.ipIn(ctx, "r", "-4", "route", "get", "192.0.2.20", "from", "198.51.100.20", "iif", "wg-demo-us1", "mark", "0x100")
	must(t, e)
	if !strings.Contains(string(b), "dev lan-demo") {
		t.Fatal(string(b))
	}
	j, e = l.Confirm(ctx)
	must(t, e)
	if j.Phase != "confirmed" {
		t.Fatal(j.Phase)
	}
	// Actual reply packets already reached the LAN client despite full dwsplit
	// ct-mark restoration. Foreign nft/routing state must remain unchanged.
	must(t, l.checkForeign(ctx))
}
func TestKernelSNATReply(t *testing.T) {
	l := newLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	_, e := l.nftIn(ctx, `table ip fixture_nat { chain post { type nat hook postrouting priority srcnat; oifname "wg-demo-us1" masquerade; }
 }`, "-f", "-")
	must(t, e)
	_, e = l.Apply(ctx)
	must(t, e)
	l.probe(t, "192.0.2.20", "t1")
	_, e = l.Confirm(ctx)
	must(t, e)
}
func TestKernelFaults(t *testing.T) {
	for _, fault := range []string{"empty_table", "missing_rule", "missing_classifier", "tunnel_removed"} {
		t.Run(fault, func(t *testing.T) {
			l := newLab(t, 30)
			ctx := context.Background()
			l.peers(t)
			_, e := l.Apply(ctx)
			must(t, e)
			switch fault {
			case "empty_table":
				_, e = l.ipIn(ctx, "r", "route", "flush", "table", "200")
			case "missing_rule":
				_, e = l.ipIn(ctx, "r", "rule", "del", "pref", "10000")
			case "missing_classifier":
				_, e = l.nftIn(ctx, "delete table inet hpc_class\n", "-f", "-")
			case "tunnel_removed":
				_, e = l.ipIn(ctx, "r", "link", "del", "wg-demo-us1")
			}
			must(t, e)
			l.probe(t, "192.0.2.20", "blocked")
			l.probe(t, "192.0.2.10", "wan")
			if _, e = l.Confirm(ctx); e == nil {
				t.Fatal("confirmation accepted kernel drift")
			}
			if fault != "tunnel_removed" {
				must(t, l.checkForeign(ctx))
			}
		})
	}
}
func TestKernelTimeoutRollback(t *testing.T) {
	l := newLab(t, 1)
	ctx := context.Background()
	l.peers(t)
	_, e := l.Apply(ctx)
	must(t, e)
	watch, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	must(t, l.Watch(watch))
	if l.Status().Phase != "rolled_back_protected" {
		t.Fatal(l.Status().Phase)
	}
	l.probe(t, "192.0.2.20", "blocked")
	l.probe(t, "192.0.2.10", "wan")
	must(t, l.checkForeign(ctx))
}
func TestKernelExplicitRollback(t *testing.T) {
	l := newLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.Rollback(ctx)
	must(t, e)
	l.probe(t, "192.0.2.20", "blocked")
	must(t, l.checkForeign(ctx))
}
func TestKernelAllSafeguardsLost(t *testing.T) {
	l := newLab(t, 30)
	ctx := context.Background()
	l.peers(t)
	_, e := l.Apply(ctx)
	must(t, e)
	_, e = l.nftIn(ctx, "delete table inet hpc_class\ndelete table inet hpc_guard\n", "-f", "-")
	must(t, e)
	_, e = l.ipIn(ctx, "r", "route", "flush", "table", "200")
	must(t, e)
	// Loss of all protection actually exposes WAN fallback; do not claim a
	// watchdog can prevent the window after a global external ruleset flush.
	l.probe(t, "192.0.2.20", "wan")
	if _, e = l.Confirm(ctx); e == nil {
		t.Fatal("lost protection accepted")
	}
}

func TestKernelAllocationCollision(t *testing.T) {
	for _, kind := range []string{"table", "rule", "nft"} {
		t.Run(kind, func(t *testing.T) {
			l := newLab(t, 30)
			ctx := context.Background()
			var e error
			switch kind {
			case "table":
				_, e = l.ipIn(ctx, "r", "route", "add", "unreachable", "default", "table", "200", "proto", "99")
			case "rule":
				_, e = l.ipIn(ctx, "r", "rule", "add", "pref", "10000", "fwmark", "0x999", "table", "201", "protocol", "99")
			case "nft":
				_, e = l.nftIn(ctx, "table inet hpc_class {\n chain foreign { }\n}\n", "-f", "-")
			}
			must(t, e)
			before, e := l.ipIn(ctx, "r", "-j", "route", "show", "table", "all")
			must(t, e)
			if _, e = l.Apply(ctx); e == nil {
				t.Fatal("allocation collision accepted")
			}
			if l.Status().Phase != "ready" {
				t.Fatal("mutated transaction before collision rejection")
			}
			after, e := l.ipIn(ctx, "r", "-j", "route", "show", "table", "all")
			must(t, e)
			if string(before) != string(after) {
				t.Fatal("foreign routes changed")
			}
		})
	}
}
