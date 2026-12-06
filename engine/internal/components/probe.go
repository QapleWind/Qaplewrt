package components

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/dns/dnsmessage"
)

// Probe is called only by the sealed namespace laboratory helper. It verifies
// actual AGH readback/DNS and an HTTP request through the real core's SOCKS inlet.
func Probe(role, intent string) error {
	if role != "t1" && role != "t2" {
		return fmt.Errorf("unknown fixture role")
	}
	raw, e := os.ReadFile(intent)
	if e != nil || len(raw) > 4<<20 {
		return fmt.Errorf("invalid DNS intent")
	}
	var desired map[string]any
	if e = yaml.Unmarshal(raw, &desired); e != nil {
		return e
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
	get := func(path string) (map[string]any, error) {
		r, e := client.Get("http://127.0.0.1:13053/control/" + path)
		if e != nil {
			return nil, e
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, fmt.Errorf("AGH readback status %d", r.StatusCode)
		}
		var v map[string]any
		e = json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&v)
		return v, e
	}
	got, e := get("dns_info")
	if e != nil {
		return e
	}
	dns := desired["dns"].(map[string]any)
	// AGH v0.107.79 getDNSConfig serializes LoadBalance as the legacy empty
	// enum. Only that explicit value is equivalent; missing fields still fail.
	if got["upstream_mode"] == "" {
		got["upstream_mode"] = "load_balance"
	}
	for _, key := range []string{"upstream_dns", "fallback_dns", "upstream_mode", "cache_enabled", "cache_size", "cache_ttl_min", "cache_ttl_max", "cache_optimistic", "use_private_ptr_resolvers"} {
		a, _ := json.Marshal(got[key])
		b, _ := json.Marshal(dns[key])
		if !bytes.Equal(a, b) {
			return fmt.Errorf("AGH readback differs at %s: got %s expected %s", key, a, b)
		}
	}
	filtering, e := get("filtering/status")
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(filtering["user_rules"], desired["user_rules"]) {
		return fmt.Errorf("AGH user rule readback differs")
	}
	if clients, ok := desired["clients"].(map[string]any)["persistent"].([]any); ok && len(clients) > 0 {
		readback, err := get("clients")
		if err != nil {
			return err
		}
		observed, _ := readback["clients"].([]any)
		for _, value := range clients {
			want := value.(map[string]any)
			found := false
			for _, item := range observed {
				got, ok := item.(map[string]any)
				if !ok || got["name"] != want["name"] {
					continue
				}
				found = true
				for _, key := range []string{"ids", "upstreams", "upstreams_cache_enabled", "upstreams_cache_size", "use_global_settings"} {
					a, _ := json.Marshal(got[key])
					b, _ := json.Marshal(want[key])
					if !bytes.Equal(a, b) {
						return fmt.Errorf("AGH resolver profile differs at %s", key)
					}
				}
			}
			if !found {
				return fmt.Errorf("AGH resolver profile is not loaded")
			}
		}
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(intent), "AdGuardHome.yaml"))
		if err != nil {
			return err
		}
		var live map[string]any
		if err = yaml.Unmarshal(raw, &live); err != nil {
			return err
		}
		actualDNS, _ := live["dns"].(map[string]any)
		pending, _ := actualDNS["pending_requests"].(map[string]any)
		if pending["enabled"] != false {
			return fmt.Errorf("cross-profile pending request coalescing must be disabled")
		}
	}
	rewrites := desired["filtering"].(map[string]any)["rewrites"].([]any)
	if len(rewrites) == 0 {
		return fmt.Errorf("fixture requires an explicit local A record")
	}
	record := rewrites[0].(map[string]any)
	if e = queryDNS(record["domain"].(string), record["answer"].(string)); e != nil {
		return e
	}
	for _, line := range dns["upstream_dns"].([]any) {
		value := line.(string)
		if strings.HasPrefix(value, "[/") {
			parts := strings.Split(value, "/")
			if len(parts) > 2 {
				if e = queryDNS("hpc-probe."+parts[1], "198.51.100.20"); e != nil {
					return e
				}
			}
			break
		}
	}
	if e = queryDNS("domestic.fixture.example", "203.0.113.20"); e != nil {
		return e
	}
	return probeHTTP(role, []byte{198, 51, 100, 20})
}

func ProbeLink() error {
	if e := queryDNS("domestic.fixture.example", "203.0.113.20"); e != nil {
		return e
	}
	return probeHTTP("wan", []byte{10, 112, 1, 2})
}
func probeHTTP(role string, target []byte) error {
	c, e := net.DialTimeout("tcp4", "127.0.0.1:18082", time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return e
	}
	v := make([]byte, 2)
	if _, e = io.ReadFull(c, v); e != nil || !bytes.Equal(v, []byte{5, 0}) {
		return fmt.Errorf("core SOCKS greeting failed")
	}
	if _, e = c.Write(append(append([]byte{5, 1, 0, 1}, target...), 0x46, 0xa0)); e != nil {
		return e
	}
	header := make([]byte, 4)
	if _, e = io.ReadFull(c, header); e != nil || header[1] != 0 {
		return fmt.Errorf("core exit connection failed: reply=%x read=%v", header, e)
	}
	size := 6
	switch header[3] {
	case 4:
		size = 18
	case 3:
		if _, e = io.ReadFull(c, v[:1]); e != nil {
			return e
		}
		size = int(v[0]) + 2
	}
	if _, e = io.CopyN(io.Discard, c, int64(size)); e != nil {
		return e
	}
	if _, e = io.WriteString(c, "GET /component-health HTTP/1.1\r\nHost: fixture.example\r\nConnection: close\r\n\r\n"); e != nil {
		return e
	}
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	body, e := io.ReadAll(io.LimitReader(r.Body, 1024))
	if e != nil || r.StatusCode != 200 || strings.TrimSpace(string(body)) != role {
		return fmt.Errorf("core exit behavior mismatch")
	}
	return nil
}
func queryDNS(name, want string) error {
	n, e := dnsmessage.NewName(name + ".")
	if e != nil {
		return e
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 4103, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, e := q.Pack()
	if e != nil {
		return e
	}
	c, e := net.DialTimeout("udp4", "127.0.0.1:15353", time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, e = c.Write(wire); e != nil {
		return e
	}
	reply := make([]byte, 4096)
	count, e := c.Read(reply)
	if e != nil {
		return e
	}
	var m dnsmessage.Message
	if e = m.Unpack(reply[:count]); e != nil {
		return e
	}
	if m.ID != 4103 || m.RCode != dnsmessage.RCodeSuccess {
		return fmt.Errorf("AGH DNS query failed")
	}
	for _, a := range m.Answers {
		if v, ok := a.Body.(*dnsmessage.AResource); ok && net.IP(v.A[:]).String() == want {
			return nil
		}
	}
	return fmt.Errorf("AGH DNS answer differs")
}

// FetchDNS is invoked in one sealed component namespace. The selected AGH
// profile has its own upstream/cache. No caller-provided host or resolver runs.
func FetchDNS(proxy bool, wire []byte) ([]byte, error) {
	if len(wire) > 4096 {
		return nil, fmt.Errorf("oversized DNS query")
	}
	ip := "127.0.0.1"
	if proxy {
		ip = "127.0.0.10"
	}
	d := net.Dialer{Timeout: 500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
	c, e := d.Dial("tcp4", "127.0.0.1:15353")
	if e != nil {
		return nil, e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
	header := []byte{byte(len(wire) >> 8), byte(len(wire))}
	if _, e = c.Write(append(header, wire...)); e != nil {
		return nil, e
	}
	if _, e = io.ReadFull(c, header); e != nil {
		return nil, e
	}
	n := int(header[0])<<8 | int(header[1])
	if n < 12 {
		return nil, fmt.Errorf("short DNS frame")
	}
	out := make([]byte, n)
	_, e = io.ReadFull(c, out)
	return out, e
}
