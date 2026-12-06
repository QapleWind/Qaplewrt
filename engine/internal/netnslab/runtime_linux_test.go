//go:build linux

package netnslab

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"homelab-policy-controller/internal/components"
	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/policy"
)

func runtimeCandidate(t *testing.T, l *Lab) (*Spec, *components.Bundle) {
	return runtimeCandidateWith(t, l, nil)
}
func runtimeCandidateWith(t *testing.T, l *Lab, mutate func(*policy.Config)) (*Spec, *components.Bundle) {
	t.Helper()
	c, e := policy.Load("/work/examples/runtime.yaml")
	if e != nil {
		t.Fatal(e)
	}
	if mutate != nil {
		mutate(c)
	}
	now := time.Now().UTC()
	dir := filepath.Join(t.TempDir(), "model")
	if e = executor.Init(dir, l.Environment(), now); e != nil {
		t.Fatal(e)
	}
	state, e := executor.Status(dir)
	if e != nil {
		t.Fatal(e)
	}
	source, e := policy.InspectDWSplit("/work/internal/policy/testdata/dwsplit-1.4.4")
	if e != nil {
		t.Fatal(e)
	}
	p, e := executor.BuildComponents(c, source, state, nil, now)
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
func runtimeLab(t *testing.T) *Lab {
	t.Helper()
	l := newComponents(t)
	s, b := runtimeCandidate(t, l)
	if _, e := l.PublishComponents(context.Background(), s, b, 0, "runtime-base"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.Confirm(context.Background()); e != nil {
		t.Fatal(e)
	}
	return l
}
func freshRuntime(t *testing.T, l *Lab, fn func(*Lab)) {
	t.Helper()
	v, e := OpenPersistent(context.Background(), l.dir)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Release()
	fn(v)
}
func warmRuntime(t *testing.T, l *Lab) uint64 {
	t.Helper()
	leases, e := LoadRuntimeLeases("/work/examples/runtime-clients.yaml")
	if e != nil {
		t.Fatal(e)
	}
	epoch, e := l.StartRuntime(context.Background(), leases)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.RuntimeSample(context.Background(), epoch); e != nil {
		t.Fatal(e)
	}
	time.Sleep(1100 * time.Millisecond)
	if e = l.RuntimeSample(context.Background(), epoch); e != nil {
		t.Fatal(e)
	}
	for _, m := range l.Status().Runtime.Members {
		if m.State != "healthy" {
			t.Fatalf("actual bearer probe not healthy: %+v", l.Status().Runtime)
		}
	}
	return epoch
}
func startDNSHelper(t *testing.T, l *Lab) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(l.ip, "netns", "exec", l.names["r"], "/hpc-agent", "runtime-dns", "--state-dir", l.dir, "--duration", "1m")
	log, e := os.Create(filepath.Join(t.TempDir(), "dns.log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		raw, _ := os.ReadFile(log.Name())
		log.Close()
		if t.Failed() {
			t.Log(string(raw))
		}
	})
	time.Sleep(80 * time.Millisecond)
	return cmd
}
func TestRuntimeDNSClient(t *testing.T) {
	source := os.Getenv("HPC_RUNTIME_SOURCE")
	if source == "" {
		t.Skip("private namespace DNS client")
	}
	self, _ := inode("/proc/self/ns/net")
	root, _ := inode("/proc/1/ns/net")
	if self == root {
		os.Exit(4)
	}
	name, e := dnsmessage.NewName(os.Getenv("HPC_RUNTIME_NAME") + ".")
	if e != nil {
		os.Exit(4)
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 3141, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, _ := q.Pack()
	var out []byte
	if os.Getenv("HPC_RUNTIME_TCP") == "1" {
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		c, e := d.Dial("tcp4", "192.0.2.1:15553")
		if e != nil {
			os.Exit(3)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		size := make([]byte, 2)
		binary.BigEndian.PutUint16(size, uint16(len(wire)))
		_, _ = c.Write(append(size, wire...))
		if _, e = io.ReadFull(c, size); e != nil {
			os.Exit(3)
		}
		out = make([]byte, int(binary.BigEndian.Uint16(size)))
		if _, e = io.ReadFull(c, out); e != nil {
			os.Exit(3)
		}
	} else {
		c, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(source)}, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 15553})
		if e != nil {
			os.Exit(3)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write(wire)
		buf := make([]byte, 4096)
		n, e := c.Read(buf)
		if e != nil {
			os.Exit(3)
		}
		out = buf[:n]
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"wire": out})
	os.Exit(0)
}
func (l *Lab) dnsProbe(t *testing.T, source, name string) dnsmessage.Message {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command(l.ip, "netns", "exec", l.names["lan"], self, "-test.run=^TestRuntimeDNSClient$")
	cmd.Env = append(os.Environ(), "HPC_RUNTIME_SOURCE="+source, "HPC_RUNTIME_NAME="+name)
	raw, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("DNS client: %s %v", raw, e)
	}
	var got struct {
		Wire []byte `json:"wire"`
	}
	if e = json.Unmarshal(raw, &got); e != nil {
		t.Fatalf("DNS output %s: %v", raw, e)
	}
	var m dnsmessage.Message
	if e = m.Unpack(got.Wire); e != nil {
		t.Fatal(e)
	}
	return m
}
func wantAddress(t *testing.T, m dnsmessage.Message, want string) {
	t.Helper()
	for _, rr := range m.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok && net.IP(a.A[:]).String() == want {
			return
		}
	}
	t.Fatalf("expected address %s, response %+v", want, m)
}
func TestRuntimeRealDNSFirstConnectionAndProfiles(t *testing.T) {
	l := runtimeLab(t)
	warmRuntime(t, l)
	startDNSHelper(t, l)
	l.tcpProbe(t, "192.0.2.20", "blocked")
	response := l.dnsProbe(t, "192.0.2.20", "profile.ai.example")
	wantAddress(t, response, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.20", "t1")
	response = l.dnsProbe(t, "192.0.2.10", "profile.ai.example")
	wantAddress(t, response, "203.0.113.20")
	response = l.dnsProbe(t, "192.0.2.20", "ordinary.example")
	wantAddress(t, response, "203.0.113.20")
	response = l.dnsProbe(t, "192.0.2.20", "nas.home.arpa")
	wantAddress(t, response, "192.0.2.10")
}

func startRuntimeProcess(t *testing.T, l *Lab) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/hpc-agent", "runtime", "--state-dir", l.dir, "--clients", "/work/examples/runtime-clients.yaml", "--duration", "2m")
	log, e := os.Create(filepath.Join(t.TempDir(), "runtime.log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		raw, _ := os.ReadFile(log.Name())
		log.Close()
		if t.Failed() {
			t.Log(string(raw))
		}
	})
	waitRuntime(t, l, func(s *RuntimeStatus) bool {
		return s != nil && s.Members["us-wg-01"].State == "healthy" && s.Members["us-wg-02"].State == "healthy"
	})
	return cmd
}
func waitRuntime(t *testing.T, l *Lab, check func(*RuntimeStatus) bool) {
	t.Helper()
	end := time.Now().Add(12 * time.Second)
	var last *RuntimeStatus
	for time.Now().Before(end) {
		v, e := OpenPersistent(context.Background(), l.dir)
		if e == nil {
			last = v.Status().Runtime
			_ = v.Release()
			if check(last) {
				return
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	for _, role := range []string{"r", "t1"} {
		for _, args := range [][]string{{"-j", "link", "show"}, {"-4", "route", "show", "table", "all"}} {
			raw, _ := l.ipIn(context.Background(), role, args...)
			t.Log(role, args, string(raw))
		}
	}
	t.Fatalf("runtime state did not settle: %+v", last)
}
func TestRuntimeStreamClient(t *testing.T) {
	if os.Getenv("HPC_RUNTIME_STREAM") != "1" {
		t.Skip("private streaming TCP client")
	}
	self, _ := inode("/proc/self/ns/net")
	root, _ := inode("/proc/1/ns/net")
	if self == root {
		os.Exit(4)
	}
	dial := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.20")}}
	c, e := dial.Dial("tcp4", "198.51.100.20:18080")
	if e != nil {
		os.Exit(3)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: fixture.example\r\n\r\n")
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		os.Exit(3)
	}
	defer r.Body.Close()
	out := bufio.NewReader(r.Body)
	line, e := out.ReadString('\n')
	if e != nil {
		os.Exit(3)
	}
	first := strings.Split(strings.TrimSpace(line), "|")
	if len(first) != 2 {
		os.Exit(4)
	}
	fmt.Println("STREAM=" + first[0])
	signal := make([]byte, 8)
	if _, e = io.ReadFull(os.Stdin, signal); e != nil {
		os.Exit(4)
	}
	after := int64(binary.BigEndian.Uint64(signal))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		line, e = out.ReadString('\n')
		if e != nil {
			if os.Getenv("HPC_RUNTIME_EXPECT_BLOCK") == "1" {
				fmt.Println("STREAM_BLOCKED")
				os.Exit(0)
			}
			os.Exit(3)
		}
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 2 {
			os.Exit(4)
		}
		stamp, _ := strconv.ParseInt(fields[1], 10, 64)
		if stamp >= after {
			fmt.Println("STREAM=" + fields[0])
			break
		}
	}
	os.Exit(0)
}
func TestRuntimeAutomaticFailoverPinningAndSupervisorDeath(t *testing.T) {
	l := runtimeLab(t)
	runtime := startRuntimeProcess(t, l)
	m := l.dnsProbe(t, "192.0.2.20", "runtime-switch.ai.example")
	wantAddress(t, m, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.20", "t1")
	must(t, func() error {
		_, e := l.ipIn(context.Background(), "r", "link", "set", "wg-demo-us1", "down")
		return e
	}())
	waitRuntime(t, l, func(s *RuntimeStatus) bool {
		return s.Members["us-wg-01"].State == "down" && s.Members["us-wg-02"].State == "healthy"
	})
	// No DNS refresh: the original source/TTL binding follows group failover.
	l.tcpProbe(t, "192.0.2.20", "t2")
	self, _ := os.Executable()
	stream := exec.Command(l.ip, "netns", "exec", l.names["lan"], self, "-test.run=^TestRuntimeStreamClient$")
	stream.Env = append(os.Environ(), "HPC_RUNTIME_STREAM=1")
	input, _ := stream.StdinPipe()
	output, _ := stream.StdoutPipe()
	if e := stream.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = stream.Process.Kill() })
	reader := bufio.NewReader(output)
	line, e := reader.ReadString('\n')
	if e != nil || strings.TrimSpace(line) != "STREAM=t2" {
		t.Fatal("backup stream did not establish", line, e)
	}
	_, e = l.ipIn(context.Background(), "r", "link", "set", "wg-demo-us1", "up")
	must(t, e)
	waitRuntime(t, l, func(s *RuntimeStatus) bool { return s.Members["us-wg-01"].State == "healthy" })
	l.tcpProbe(t, "192.0.2.20", "t1")
	signal := make([]byte, 8)
	binary.BigEndian.PutUint64(signal, uint64(time.Now().Add(100*time.Millisecond).UnixNano()))
	_, _ = input.Write(signal)
	line, e = reader.ReadString('\n')
	if e != nil || strings.TrimSpace(line) != "STREAM=t2" {
		t.Fatal("existing connection was moved on failback", line, e)
	}
	must(t, stream.Wait())
	for _, name := range []string{"wg-demo-us1", "wg-demo-us2"} {
		_, e = l.ipIn(context.Background(), "r", "link", "set", name, "down")
		must(t, e)
	}
	waitRuntime(t, l, func(s *RuntimeStatus) bool {
		return s.Members["us-wg-01"].State == "down" && s.Members["us-wg-02"].State == "down"
	})
	m = l.dnsProbe(t, "192.0.2.20", "runtime-all-down.ai.example")
	if m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("all-down DNS fell through", m)
	}
	m = l.dnsProbe(t, "192.0.2.20", "runtime-domestic-down.example")
	wantAddress(t, m, "203.0.113.20")
	l.tcpProbe(t, "192.0.2.20", "blocked")
	for _, name := range []string{"wg-demo-us1", "wg-demo-us2"} {
		_, e = l.ipIn(context.Background(), "r", "link", "set", name, "up")
		must(t, e)
	}
	waitRuntime(t, l, func(s *RuntimeStatus) bool {
		return s.Members["us-wg-01"].State == "healthy" && s.Members["us-wg-02"].State == "healthy"
	})
	m = l.dnsProbe(t, "192.0.2.20", "runtime-supervision-fresh.ai.example")
	wantAddress(t, m, "198.51.100.20")
	firstTTL := m.Answers[len(m.Answers)-1].Header.TTL
	if firstTTL < 20 {
		t.Fatal("supervision test DNS evidence was already expiring")
	}
	// Kill every runtime refresher; only kernel timeout protection remains.
	must(t, runtime.Process.Kill())
	time.Sleep(5500 * time.Millisecond)
	l.tcpProbe(t, "192.0.2.20", "blocked")
	freshRuntime(t, l, func(v *Lab) {
		if v.Status().Runtime.Members["us-wg-01"].State != "unknown" {
			t.Fatal("stale status still claims a healthy line")
		}
	})
	l.tcpProbe(t, "192.0.2.10", "wan")
	startRuntimeProcess(t, l)
	l.tcpProbe(t, "192.0.2.20", "blocked")
	m = l.dnsProbe(t, "192.0.2.20", "runtime-supervision-fresh.ai.example")
	wantAddress(t, m, "198.51.100.20")
	if m.Answers[len(m.Answers)-1].Header.TTL >= firstTTL {
		t.Fatal("AGH hot cache restarted the original DNS TTL")
	}
	l.tcpProbe(t, "192.0.2.20", "t1")
}
func TestRuntimeTTLConflictAndLeaseRevocation(t *testing.T) {
	l := runtimeLab(t)
	startRuntimeProcess(t, l)
	m := l.dnsProbe(t, "192.0.2.20", "runtime-short.ai.example")
	wantAddress(t, m, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.20", "t1")
	time.Sleep(2200 * time.Millisecond)
	l.tcpProbe(t, "192.0.2.20", "blocked")
	m = l.dnsProbe(t, "192.0.2.20", "runtime-alias.ai.example")
	wantAddress(t, m, "198.51.100.20")
	for _, rr := range m.Answers {
		if rr.Header.TTL > 2 {
			t.Fatal("CNAME shortest TTL was extended")
		}
	}
	time.Sleep(2200 * time.Millisecond)
	l.tcpProbe(t, "192.0.2.20", "blocked")
	m = l.dnsProbe(t, "192.0.2.20", "runtime-shared.ai.example")
	wantAddress(t, m, "198.51.100.20")
	m = l.dnsProbe(t, "192.0.2.20", "runtime-shared.domestic.example")
	if m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("shared IP conflict answered", m)
	}
	l.tcpProbe(t, "192.0.2.20", "blocked")
	m = l.dnsProbe(t, "192.0.2.21", "runtime-shared.ai.example")
	wantAddress(t, m, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.21", "t1")
	freshRuntime(t, l, func(v *Lab) {
		must(t, v.RotateRuntimeLease(context.Background(), "192.0.2.21", "client-b-reused-address"))
	})
	l.tcpProbe(t, "192.0.2.21", "blocked")
	m = l.dnsProbe(t, "192.0.2.21", "runtime-shared.ai.example")
	wantAddress(t, m, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.21", "t1")
}

func rawProfileQuery(l *Lab, b *components.Bundle, name string, proxy bool) (dnsmessage.Message, error) {
	n, e := dnsmessage.NewName(name + ".")
	if e != nil {
		return dnsmessage.Message{}, e
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 8721, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, _ := q.Pack()
	args := []string{"netns", "exec", l.names["t1"], "/hpc-agent", "dns-fetch", "--role", "t1", "--dns-intent", l.componentDir(b, "t1") + "/desired-agh.yaml"}
	if proxy {
		args = append(args, "--proxy-profile")
	}
	cmd := exec.Command(l.ip, args...)
	cmd.Stdin = strings.NewReader(string(wire))
	raw, e := cmd.CombinedOutput()
	if e != nil {
		return dnsmessage.Message{}, fmt.Errorf("%s %w", raw, e)
	}
	var r struct {
		Wire []byte `json:"wire"`
	}
	if e = json.Unmarshal(raw, &r); e != nil {
		return dnsmessage.Message{}, e
	}
	var m dnsmessage.Message
	e = m.Unpack(r.Wire)
	return m, e
}
func TestRuntimeConcurrentProfilesCoreRestartAndNoFallback(t *testing.T) {
	l := runtimeLab(t)
	startRuntimeProcess(t, l)
	// Direct calls to the sealed AGH helper overlap in the same AGH process;
	// the frontend's coordinator cannot accidentally serialize this countercase.
	for round := 0; round < 2; round++ {
		type result struct {
			m     dnsmessage.Message
			e     error
			proxy bool
		}
		done := make(chan result, 2)
		for _, proxy := range []bool{true, false} {
			proxy := proxy
			go func() {
				m, e := rawProfileQuery(l, l.components.Confirmed, fmt.Sprint("runtime-cold-", round, ".ai.example"), proxy)
				done <- result{m, e, proxy}
			}()
		}
		for i := 0; i < 2; i++ {
			r := <-done
			if r.e != nil {
				t.Fatal(r.e)
			}
			want := "203.0.113.20"
			if r.proxy {
				want = "198.51.100.20"
			}
			wantAddress(t, r.m, want)
		}
	}
	// Both directions hit hot caches without crossing resolver profiles.
	for _, proxy := range []bool{false, true, false, true} {
		m, e := rawProfileQuery(l, l.components.Confirmed, "runtime-cold-0.ai.example", proxy)
		must(t, e)
		want := "203.0.113.20"
		if proxy {
			want = "198.51.100.20"
		}
		wantAddress(t, m, want)
	}
	m := l.dnsProbe(t, "192.0.2.20", "runtime-core-restart.ai.example")
	wantAddress(t, m, "198.51.100.20")
	freshRuntime(t, l, func(v *Lab) {
		ps, e := v.ownedProcesses()
		must(t, e)
		for _, p := range ps {
			if p.role == "t1" && p.argv[0] == "/components/sing-box" {
				must(t, v.signalComponent(p, syscall.SIGKILL))
			}
		}
	})
	time.Sleep(70 * time.Millisecond)
	noFallbackName := "runtime-no-fallback.ai.example"
	m, e := rawProfileQuery(l, l.components.Confirmed, noFallbackName, true)
	if e == nil && m.RCode == dnsmessage.RCodeSuccess {
		t.Fatal("failed proxy profile returned a positive answer", m)
	}
	audit, _ := os.ReadFile(filepath.Join(l.dir, "fixture-dns-t1.log"))
	if strings.Contains(string(audit), "15454 "+noFallbackName+".") {
		t.Fatal("proxy failure queried domestic upstream")
	}
	waitRuntime(t, l, func(s *RuntimeStatus) bool {
		return s.Members["us-wg-01"].State == "down" && s.Members["us-wg-02"].State == "healthy"
	})
	l.tcpProbe(t, "192.0.2.20", "t2")
	core := exec.Command(l.ip, "netns", "exec", l.names["t1"], "/components/sing-box", "run", "-c", l.componentDir(l.components.Confirmed, "t1")+"/core.json")
	if e = core.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = core.Process.Kill(); _ = core.Wait() })
	waitRuntime(t, l, func(s *RuntimeStatus) bool { return s.Members["us-wg-01"].State == "healthy" })
	l.tcpProbe(t, "192.0.2.20", "t1")
	// TCP frontend also preserves actual LAN source and acknowledges bindings.
	t.Setenv("HPC_RUNTIME_TCP", "1")
	m = l.dnsProbe(t, "192.0.2.21", "runtime-tcp.ai.example")
	wantAddress(t, m, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.21", "t1")
}
func TestRuntimeManualMemberNeverFallsBack(t *testing.T) {
	l := newComponents(t)
	s, b := runtimeCandidateWith(t, l, func(c *policy.Config) {
		for i := range c.EgressGroups {
			if c.EgressGroups[i].ID == "us-ai" {
				c.EgressGroups[i].Selector = "manual"
				c.EgressGroups[i].Selected = "us-wg-01"
			}
		}
	})
	_, e := l.PublishComponents(context.Background(), s, b, 0, "manual-runtime")
	must(t, e)
	_, e = l.Confirm(context.Background())
	must(t, e)
	startRuntimeProcess(t, l)
	m := l.dnsProbe(t, "192.0.2.20", "runtime-manual.ai.example")
	wantAddress(t, m, "198.51.100.20")
	l.tcpProbe(t, "192.0.2.20", "t1")
	_, e = l.ipIn(context.Background(), "r", "link", "set", "wg-demo-us1", "down")
	must(t, e)
	waitRuntime(t, l, func(s *RuntimeStatus) bool {
		return s.Members["us-wg-01"].State == "down" && s.Members["us-wg-02"].State == "healthy"
	})
	l.tcpProbe(t, "192.0.2.20", "blocked")
	m = l.dnsProbe(t, "192.0.2.20", "runtime-manual-new.ai.example")
	if m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("manual member failure selected another exit", m)
	}
}

func TestRuntimeTTLRetainsEstablishedFlowAndACKExpiry(t *testing.T) {
	l := runtimeLab(t)
	startRuntimeProcess(t, l)
	m := l.dnsProbe(t, "192.0.2.20", "runtime-short-stream.ai.example")
	wantAddress(t, m, "198.51.100.20")
	self, _ := os.Executable()
	stream := exec.Command(l.ip, "netns", "exec", l.names["lan"], self, "-test.run=^TestRuntimeStreamClient$")
	stream.Env = append(os.Environ(), "HPC_RUNTIME_STREAM=1")
	input, _ := stream.StdinPipe()
	output, _ := stream.StdoutPipe()
	must(t, stream.Start())
	t.Cleanup(func() { _ = stream.Process.Kill() })
	reader := bufio.NewReader(output)
	line, e := reader.ReadString('\n')
	if e != nil || strings.TrimSpace(line) != "STREAM=t1" {
		t.Fatal("stream did not establish", line, e)
	}
	time.Sleep(2200 * time.Millisecond)
	l.tcpProbe(t, "192.0.2.20", "blocked")
	signal := make([]byte, 8)
	binary.BigEndian.PutUint64(signal, uint64(time.Now().Add(100*time.Millisecond).UnixNano()))
	_, _ = input.Write(signal)
	line, e = reader.ReadString('\n')
	if e != nil || strings.TrimSpace(line) != "STREAM=t1" {
		t.Fatal("DNS TTL killed an established stream", line, e)
	}
	must(t, stream.Wait())
	// Delay the acknowledgement beyond the real installed DNS lifetime.
	t.Setenv("HPC_RUNTIME_TEST_ACK_DELAY", "1")
	freshRuntime(t, l, func(v *Lab) {
		n, _ := dnsmessage.NewName("runtime-short-ack.ai.example.")
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1341, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		wire, _ := q.Pack()
		out, e := v.RuntimeDNS(context.Background(), "192.0.2.20", wire)
		var reply dnsmessage.Message
		_ = reply.Unpack(out)
		if e == nil || reply.RCode != dnsmessage.RCodeServerFailure {
			t.Fatal("expired binding acknowledged", e, reply)
		}
	})
}
func TestRuntimeRejectsMixedPendingGeneration(t *testing.T) {
	l := runtimeLab(t)
	warmRuntime(t, l)
	n, _ := dnsmessage.NewName("runtime-pending.ai.example.")
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 22, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, _ := q.Pack()
	_, e := l.RuntimeDNS(context.Background(), "192.0.2.20", wire)
	must(t, e)
	pending := deep(l.runtime.Ledger)
	key := "192.0.2.20 . 198.51.100.20"
	delete(pending["selected_1"], key)
	pending["selected_2"][key] = l.runtime.Ledger["selected_1"][key]
	_, e = l.nftIn(context.Background(), "add element inet hpc_runtime selected_2 { 192.0.2.20 . 198.51.100.20 timeout 200ms }\n", "-f", "-")
	must(t, e)
	if _, e = l.runtimeRead(context.Background(), l.runtime.Ledger, pending); e == nil {
		t.Fatal("mixed old/new generation accepted")
	}
}

func TestRuntimeLocalNamesWithoutHealthySoftware(t *testing.T) {
	l := newComponents(t)
	s, b := runtimeCandidateWith(t, l, func(c *policy.Config) {
		for i := range c.Management.DNSPreview.LocalNamespaces {
			c.Management.DNSPreview.LocalNamespaces[i] = strings.ToUpper(c.Management.DNSPreview.LocalNamespaces[i]) + "."
		}
		for i := range c.Management.DNSPreview.LocalRecords {
			c.Management.DNSPreview.LocalRecords[i].Name = strings.ToUpper(c.Management.DNSPreview.LocalRecords[i].Name) + "."
		}
		for i := range c.Policies {
			if c.Policies[i].ID == "default" {
				c.Policies[i].Action.EgressGroup = "us-ai"
			}
		}
	})
	_, e := l.PublishComponents(context.Background(), s, b, 0, "local-runtime")
	must(t, e)
	_, e = l.Confirm(context.Background())
	must(t, e)
	leases, e := LoadRuntimeLeases("/work/examples/runtime-clients.yaml")
	must(t, e)
	_, e = l.StartRuntime(context.Background(), leases)
	must(t, e)
	query := func(name string, typ dnsmessage.Type) dnsmessage.Message {
		t.Helper()
		n, _ := dnsmessage.NewName(name + ".")
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 55, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
		wire, _ := q.Pack()
		out, e := l.RuntimeDNS(context.Background(), "192.0.2.20", wire)
		var m dnsmessage.Message
		_ = m.Unpack(out)
		if e != nil && m.RCode == dnsmessage.RCodeSuccess {
			t.Fatal(e)
		}
		return m
	}
	wantAddress(t, query("nas.home.arpa", dnsmessage.TypeA), "192.0.2.10")
	ptr := query("10.2.0.192.in-addr.arpa", dnsmessage.TypePTR)
	if ptr.RCode != dnsmessage.RCodeSuccess || len(ptr.Answers) == 0 {
		t.Fatal("local PTR waited for software health", ptr)
	}
	unknown := query("11.2.0.192.in-addr.arpa", dnsmessage.TypePTR)
	if unknown.RCode != dnsmessage.RCodeNameError {
		t.Fatal("unknown local PTR escaped", unknown)
	}
	outside := query("runtime-outside.example", dnsmessage.TypeA)
	if outside.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("unknown software health allowed external DNS", outside)
	}
}
