//go:build linux

package netnslab

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/dns/dnsmessage"
	"homelab-policy-controller/internal/components"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

func TestComponentFixtureServer(t *testing.T) {
	role := os.Getenv("HPC_COMPONENT_FIXTURE")
	if role == "" {
		t.Skip("isolated component peer helper")
	}
	self, _ := inode("/proc/self/ns/net")
	root, _ := inode("/proc/1/ns/net")
	if self == root {
		os.Exit(4)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		for {
			fmt.Fprintf(w, "%s|%d\n", role, time.Now().UnixNano())
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, role) })
	listener, e := net.Listen("tcp4", "0.0.0.0:18080")
	if e != nil {
		os.Exit(4)
	}
	go http.Serve(listener, mux)
	// Bind replies to the requested fixture IP, as a real routed UDP peer must.
	for _, address := range []string{"198.51.100.20:18080", "203.0.113.20:18080"} {
		udp, e := net.ListenPacket("udp4", address)
		if e != nil {
			os.Exit(4)
		}
		go func() {
			for {
				buf := make([]byte, 1024)
				n, peer, e := udp.ReadFrom(buf)
				if e != nil {
					return
				}
				_, _ = udp.WriteTo(append([]byte(role+":"), buf[:n]...), peer)
			}
		}()
	}
	socks, e := net.Listen("tcp4", "127.0.0.1:19081")
	if e != nil {
		os.Exit(4)
	}
	go func() {
		for {
			c, e := socks.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				header := make([]byte, 2)
				if _, e := io.ReadFull(c, header); e != nil {
					return
				}
				methods := make([]byte, int(header[1]))
				if _, e := io.ReadFull(c, methods); e != nil {
					return
				}
				c.Write([]byte{5, 0})
				req := make([]byte, 4)
				if _, e := io.ReadFull(c, req); e != nil || req[3] != 1 {
					return
				}
				dest := make([]byte, 6)
				if _, e := io.ReadFull(c, dest); e != nil {
					return
				}
				target := net.JoinHostPort(net.IP(dest[:4]).String(), fmt.Sprint(binary.BigEndian.Uint16(dest[4:])))
				peer, e := net.DialTimeout("tcp4", target, time.Second)
				if e != nil {
					return
				}
				defer peer.Close()
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go io.Copy(peer, c)
				io.Copy(c, peer)
			}()
		}
	}()
	answer := func(wire []byte, port int) []byte {
		var m dnsmessage.Message
		if m.Unpack(wire) != nil || len(m.Questions) != 1 {
			return nil
		}
		ip := [4]byte{198, 51, 100, 20}
		if port == 15454 {
			ip = [4]byte{203, 0, 113, 20}
		}
		qname := strings.ToLower(m.Questions[0].Name.String())
		if path := os.Getenv("HPC_DNS_AUDIT"); path != "" {
			f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if err == nil {
				fmt.Fprintf(f, "%d %s\n", port, qname)
				f.Close()
			}
		}
		if strings.HasPrefix(qname, "runtime-shared.domestic") {
			ip = [4]byte{198, 51, 100, 20}
		}
		m.Header.Response = true
		m.Header.RecursionAvailable = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: ip}}}
		if strings.HasPrefix(qname, "runtime-") {
			m.Answers[0].Header.TTL = 30
		}
		if strings.HasPrefix(qname, "runtime-short") {
			m.Answers[0].Header.TTL = 2
		}
		if strings.HasPrefix(qname, "runtime-alias") {
			alias, _ := dnsmessage.NewName("edge.fixture.example.")
			a := m.Answers[0]
			a.Header.Name = alias
			a.Header.TTL = 30
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 2}, Body: &dnsmessage.CNAMEResource{CNAME: alias}}, a}
		}
		b, _ := m.Pack()
		return b
	}
	for _, port := range []int{15453, 15454} {
		p := port
		u, e := net.ListenPacket("udp4", fmt.Sprint("127.0.0.1:", p))
		if e != nil {
			os.Exit(4)
		}
		go func() {
			for {
				wire := make([]byte, 4096)
				n, peer, e := u.ReadFrom(wire)
				if e != nil {
					return
				}
				u.WriteTo(answer(wire[:n], p), peer)
			}
		}()
		l, e := net.Listen("tcp4", fmt.Sprint("127.0.0.1:", p))
		if e != nil {
			os.Exit(4)
		}
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				go func() {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					size := make([]byte, 2)
					if _, e := io.ReadFull(c, size); e != nil {
						return
					}
					wire := make([]byte, binary.BigEndian.Uint16(size))
					if _, e := io.ReadFull(c, wire); e != nil {
						return
					}
					out := answer(wire, p)
					binary.BigEndian.PutUint16(size, uint16(len(out)))
					c.Write(append(size, out...))
				}()
			}
		}()
	}
	select {}
}
func componentServers(t *testing.T, l *Lab) {
	t.Helper()
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, role := range []string{"wan", "t1", "t2"} {
		cmd := exec.Command(l.ip, "netns", "exec", l.names[role], self, "-test.run=^TestComponentFixtureServer$")
		cmd.Env = append(os.Environ(), "HPC_COMPONENT_FIXTURE="+role, "HPC_DNS_AUDIT="+filepath.Join(l.dir, "fixture-dns-"+role+".log"))
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	time.Sleep(60 * time.Millisecond)
}
func componentCandidate(t *testing.T, l *Lab, version int) (*Spec, *components.Bundle) {
	t.Helper()
	c, e := policy.Load("/work/examples/components.yaml")
	if e != nil {
		t.Fatal(e)
	}
	c.Metadata.Version = fmt.Sprint("component-v", version)
	c.Controller.Publishing.ConfirmationTimeoutSeconds = 20
	if version == 2 {
		for i := range c.EgressGroups {
			if c.EgressGroups[i].ID == "us-ai" {
				c.EgressGroups[i].Members[0].Priority = 30
				c.EgressGroups[i].Members[1].Priority = 10
			}
		}
		c.Management.DNSPreview.Cache.SizeBytes = 8388608
	}
	h, e := policy.LoadHealth("/work/examples/health.yaml", c)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	h.EvaluatedAt = now.Format(time.RFC3339Nano)
	for i := range h.Members {
		h.Members[i].ObservedAt = h.EvaluatedAt
	}
	source, e := policy.InspectDWSplit("/work/internal/policy/testdata/dwsplit-1.4.4")
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "model")
	if e = executor.Init(dir, l.Environment(), now); e != nil {
		t.Fatal(e)
	}
	state, e := executor.Status(dir)
	if e != nil {
		t.Fatal(e)
	}
	p, e := executor.BuildComponents(c, source, state, h, now)
	if e != nil {
		t.Fatal(e)
	}
	b, e := components.Compile(c, p, l.Environment(), source)
	if e != nil {
		t.Fatal(e)
	}
	spec, e := Prepare(p, l.Environment())
	if e != nil {
		t.Fatal(e)
	}
	return spec, b
}
func newComponents(t *testing.T) *Lab {
	t.Helper()
	if os.Getenv("HPC_COMPONENT_TEST") != "1" {
		t.Skip("real components require explicit NIC-free VM")
	}
	l, e := CreateUnified(context.Background(), filepath.Join(t.TempDir(), "components"), input(t, 30), "/work/internal/policy/testdata/dwsplit-1.4.4")
	if e != nil {
		t.Fatal(e)
	}
	componentServers(t, l)
	t.Cleanup(func() {
		if e := l.Close(); e != nil {
			t.Error(e)
		}
	})
	return l
}
func (l *Lab) tcpProbe(t *testing.T, source, want string) {
	t.Helper()
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command(l.ip, "netns", "exec", l.names["lan"], self, "-test.run=^TestComponentTCPProbe$")
	c.Env = append(os.Environ(), "HPC_COMPONENT_SOURCE="+source)
	out, e := c.CombinedOutput()
	if want == "blocked" {
		exit, ok := e.(*exec.ExitError)
		if !ok || exit.ExitCode() != 3 {
			t.Fatalf("wanted blocked, got %s", out)
		}
		return
	}
	if e != nil || !strings.Contains(string(out), "COMPONENT_BODY="+want) {
		t.Fatalf("TCP core path wanted %s: %s %v", want, out, e)
	}
}

func TestComponentsIndependentWatchdogAfterPublisherKill(t *testing.T) {
	l := newComponents(t)
	ctx := context.Background()
	s, b := componentCandidate(t, l, 1)
	if _, e := l.PublishComponents(ctx, s, b, 0, "confirmed-base"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.Confirm(ctx); e != nil {
		t.Fatal(e)
	}
	_, next := componentCandidate(t, l, 2)
	config := filepath.Join(t.TempDir(), "candidate.yaml")
	raw, e := yaml.Marshal(next.Config)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(config, raw, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/hpc-agent", "publish", "--state-dir", l.dir, "--config", config, "--health", "/work/examples/health.yaml", "--dwsplit-source", "/work/internal/policy/testdata/dwsplit-1.4.4", "--synthetic-fixture", "--id", "interrupted-new", "--expected-generation", fmt.Sprint(l.Status().Generation))
	cmd.Env = append(os.Environ(), "HPC_COMPONENT_INTERRUPT=after-start")
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	deadline := time.Now().Add(15 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, e = os.Stat(filepath.Join(l.dir, "component-fault.marker")); e == nil {
			ready = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("publisher did not reach durable interruption point")
	}
	l.tcpProbe(t, "192.0.2.21", "blocked")
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = cmd.Wait()
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	watch := exec.Command("/hpc-agent", "watchdog", "--state-dir", l.dir, "--duration", "2s")
	if out, e := watch.CombinedOutput(); e != nil {
		t.Fatalf("independent component watchdog: %s %v", out, e)
	}
	fresh, e := OpenPersistent(ctx, l.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	if fresh.Status().Components.Confirmed != b.Digest || fresh.Status().Phase != "rolled_back_protected" {
		t.Fatal("wrong combined version after publisher death")
	}
	fresh.tcpProbe(t, "192.0.2.20", "t1")
	if e = fresh.ComponentEvidence(ctx); e != nil {
		t.Fatal(e)
	}
}
func TestComponentTCPProbe(t *testing.T) {
	source := os.Getenv("HPC_COMPONENT_SOURCE")
	if source == "" {
		t.Skip("namespace TCP helper")
	}
	self, _ := inode("/proc/self/ns/net")
	root, _ := inode("/proc/1/ns/net")
	if self == root {
		os.Exit(4)
	}
	dial := &net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	client := &http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{Proxy: nil, DialContext: dial.DialContext}}
	r, e := client.Get("http://198.51.100.20:18080/real-forward")
	if e != nil {
		os.Exit(3)
	}
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	if e != nil {
		os.Exit(3)
	}
	fmt.Println("COMPONENT_BODY=" + string(b))
	os.Exit(0)
}
func TestComponentsPublishConfirmAndRollback(t *testing.T) {
	l := newComponents(t)
	ctx := context.Background()
	s, b := componentCandidate(t, l, 1)
	if _, e := l.PublishComponents(ctx, s, b, 0, "components-v1"); e != nil {
		t.Fatal(e)
	}
	deadline := l.Status().Deadline
	if _, e := l.PublishComponents(ctx, s, b, 0, "components-v1"); e != nil || l.Status().Deadline != deadline {
		t.Fatal("retry changed transaction or renewed deadline", e)
	}
	if _, e := l.PublishComponents(ctx, s, b, 0, "stale-writer"); e == nil {
		t.Fatal("stale writer accepted")
	}
	l.tcpProbe(t, "192.0.2.20", "t1")
	l.tcpProbe(t, "192.0.2.10", "wan")
	l.probePort(t, "192.0.2.20", "198.51.100.20", 18080, "blocked")
	l.probePort(t, "192.0.2.10", "198.51.100.20", 18080, "wan")
	// Removing redirect alone cannot expose a native service on the handoff.
	if _, e := l.componentNFT(ctx, "t1", "delete table inet hpc_component\n", "-f", "-"); e != nil {
		t.Fatal(e)
	}
	l.tcpProbe(t, "192.0.2.21", "blocked")
	if _, e := l.Confirm(ctx); e == nil {
		t.Fatal("missing handoff rules confirmed")
	}
	if e := l.installPeerNFT(ctx, "t1"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.Confirm(ctx); e != nil {
		t.Fatal(e)
	}
	if l.Status().Components.Confirmed != b.Digest {
		t.Fatal("combined confirmation absent")
	}
	s2, b2 := componentCandidate(t, l, 2)
	if _, e := l.PublishComponents(ctx, s2, b2, l.Status().Generation, "components-v2"); e != nil {
		t.Fatal(e)
	}
	l.tcpProbe(t, "192.0.2.21", "t2")
	if _, e := l.Rollback(ctx); e != nil {
		t.Fatal(e)
	}
	if l.Status().Components.Confirmed != b.Digest {
		t.Fatal("rollback lost prior component revision")
	}
	l.tcpProbe(t, "192.0.2.20", "t1")
	if e := l.ComponentEvidence(ctx); e != nil {
		t.Fatal(e)
	}
	// A slow readback may never promote the candidate beyond the original
	// persisted deadline, nor overwrite the previous confirmed component set.
	s3, b3 := componentCandidate(t, l, 2)
	if _, e := l.PublishComponents(ctx, s3, b3, l.Status().Generation, "late-confirm"); e != nil {
		t.Fatal(e)
	}
	boot, e := bootUptime()
	if e != nil {
		t.Fatal(e)
	}
	l.journal.Deadline = time.Now().Add(500 * time.Millisecond)
	l.journal.DeadlineBootNanos = int64(boot + 500*time.Millisecond)
	if e = l.persist(); e != nil {
		t.Fatal(e)
	}
	t.Setenv("HPC_COMPONENT_INTERRUPT", "during-confirm")
	if _, e = l.Confirm(ctx); e == nil || !strings.Contains(e.Error(), "during readback") {
		t.Fatal("late confirmation was not rejected after readback", e)
	}
	if l.Status().Components.Confirmed != b.Digest || l.Status().Phase != "rolled_back_protected" {
		t.Fatal("late confirmation replaced the confirmed version")
	}
	l.tcpProbe(t, "192.0.2.20", "t1")
}
func TestComponentsCoreFailureAndPersistentRecovery(t *testing.T) {
	l := newComponents(t)
	ctx := context.Background()
	s, b := componentCandidate(t, l, 1)
	if _, e := l.PublishComponents(ctx, s, b, 0, "first"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.Confirm(ctx); e != nil {
		t.Fatal(e)
	}
	s2, b2 := componentCandidate(t, l, 2)
	if _, e := l.PublishComponents(ctx, s2, b2, l.Status().Generation, "second"); e != nil {
		t.Fatal(e)
	}
	ps, e := l.ownedProcesses()
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range ps {
		if p.role == "t2" && p.argv[0] == "/components/sing-box" {
			proc, _ := os.FindProcess(p.pid)
			_ = proc.Kill()
		}
	}
	time.Sleep(50 * time.Millisecond)
	l.tcpProbe(t, "192.0.2.21", "blocked")
	if _, e = l.Confirm(ctx); e == nil {
		t.Fatal("dead core confirmed")
	}
	// Force a durable expired confirmation, then recover from a fresh handle.
	l.mu.Lock()
	l.journal.Deadline = time.Now().Add(-time.Second)
	if e = l.persist(); e != nil {
		t.Fatal(e)
	}
	l.mu.Unlock()
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	fresh, e := OpenPersistent(ctx, l.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	if _, e = fresh.Tick(ctx); e != nil {
		t.Fatal(e)
	}
	fresh.tcpProbe(t, "192.0.2.20", "t1")
	if fresh.Status().Components.Confirmed != b.Digest {
		t.Fatal("fresh watchdog restored wrong bundle")
	}
	// The network rollback intent may survive a publisher crash before
	// component restoration changes its pending phase.
	s3, b3 := componentCandidate(t, fresh, 2)
	if _, e = fresh.PublishComponents(ctx, s3, b3, fresh.Status().Generation, "rollback-interrupted"); e != nil {
		t.Fatal(e)
	}
	fresh.journal.Phase = "rolling_back"
	if e = fresh.persist(); e != nil {
		t.Fatal(e)
	}
	if e = fresh.Release(); e != nil {
		t.Fatal(e)
	}
	resumed, e := OpenPersistent(ctx, l.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer resumed.Close()
	if _, e = resumed.Tick(ctx); e != nil {
		t.Fatal(e)
	}
	if resumed.Status().Phase != "rolled_back_protected" || resumed.Status().Components.Confirmed != b.Digest {
		t.Fatal("interrupted rollback not resumed")
	}
	resumed.tcpProbe(t, "192.0.2.20", "t1")
}

func TestComponentsUnconfirmedStartupFailureProtected(t *testing.T) {
	l := newComponents(t)
	s, b := componentCandidate(t, l, 1)
	t.Setenv("HPC_COMPONENT_INTERRUPT", "after-start")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, e := l.PublishComponents(ctx, s, b, 0, "first-interrupted"); e == nil {
		t.Fatal("interruption did not fail")
	}
	if _, e := os.Stat(filepath.Join(l.dir, "component-fault.marker")); e != nil {
		t.Fatal("did not reach pre-network interruption", e)
	}
	if l.Status().RequestID != "" || l.Status().Phase != "rolled_back_protected" || l.Status().Components.Confirmed != "" {
		t.Fatal("first startup failure has incorrect recovery state")
	}
	if e := l.Release(); e != nil {
		t.Fatal(e)
	}
	fresh, e := OpenPersistent(context.Background(), l.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	fresh.tcpProbe(t, "192.0.2.20", "blocked")
	fresh.tcpProbe(t, "192.0.2.10", "wan")
}
