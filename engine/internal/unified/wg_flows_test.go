package unified

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testWGConfig(dataDir string) *Config {
	cfg := &Config{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   Metadata{Name: "wg-test", Version: "1.0.0"},
		Runtime: RuntimeConfig{
			NFTTable:           "sdwan_unified",
			DataDir:            dataDir,
			MarkMask:           0x0000ffff,
			TProxyMark:         0x00020000,
			SingBoxRoutingMark: 0x000000ff,
			OffloadFlowtable: FlowtableConfig{
				Enabled:      false,
				Name:         "ft_sdwan",
				HookPriority: 0,
			},
		},
		BootGuard: BootGuardConfig{
			Enabled:          true,
			TableName:        "sdwan_boot_guard",
			AllowRouterLocal: true,
			LANInterfaces:    []string{"br-lan"},
			SourceCIDRs:      []string{"192.168.0.0/16"},
			DestinationCIDRs: []string{"0.0.0.0/0"},
		},
		Egresses: []Egress{
			{
				ID:        "wan_ct",
				Type:      "physical_wan",
				Interface: "wanct",
				Device:    "pppoe-wanct",
				Mark:      101,
				Table:     101,
				Offload:   true,
				Probe:     ProbeConfig{Method: "link", IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 2, SuccessesToUp: 2},
			},
			{
				ID:        "wg_us",
				Type:      "wireguard",
				Interface: "wg_us",
				Device:    "wg_us",
				Mark:      110,
				Table:     110,
				Offload:   false,
				Probe:     ProbeConfig{Method: "link", IntervalSeconds: 5, TimeoutSeconds: 2, FailuresToDown: 2, SuccessesToUp: 2},
			},
		},
		EgressGroups: []EgressGroup{
			{
				ID:           "foreign_chain",
				Members:      []string{"wg_us"},
				FailAction:   "unreachable",
				Mark:         125,
				Table:        125,
				RulePriority: 125,
			},
		},
		Policies: []Policy{
			{
				ID:       "foreign_default",
				Enabled:  true,
				Priority: 100,
				Match:    PolicyMatch{DestCIDRs: []string{"0.0.0.0/0"}},
				Action:   PolicyAction{EgressGroup: "foreign_chain"},
			},
		},
	}
	cfg.ApplyDefaults()
	return cfg
}

func TestWGTrackSpecBitAllocation(t *testing.T) {
	cfg := testWGConfig(t.TempDir())
	cfg.Egresses = append(cfg.Egresses, Egress{
		ID:        "wg_jp",
		Type:      "wireguard",
		Interface: "wg_jp",
		Device:    "wg_jp",
		Mark:      111,
		Table:     111,
	})
	snap := RuntimeSnapshot{
		Interfaces: map[string]InterfaceInfo{
			"wg_us": {Logical: "wg_us", Device: "wg_us", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("10.77.77.2/24")}},
			"wg_jp": {Logical: "wg_jp", Device: "wg_jp", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("10.88.88.2/24")}},
		},
	}

	spec := ComputeWGTrackSpec(cfg, snap)
	if spec.Mask != 0xff000000 || spec.Shift != 24 {
		t.Fatalf("expected mask 0xff000000 shift 24, got 0x%x shift %d", spec.Mask, spec.Shift)
	}
	if len(spec.Slots) != 2 {
		t.Fatalf("expected 2 slots, got %d", len(spec.Slots))
	}
	// Sorted by Egress.ID: wg_jp=slot 1, wg_us=slot 2.
	if spec.Slots[0].EgressID != "wg_jp" || spec.Slots[0].Tag != 0x01000000 {
		t.Fatalf("unexpected slot 0: %+v", spec.Slots[0])
	}
	if spec.Slots[1].EgressID != "wg_us" || spec.Slots[1].Tag != 0x02000000 {
		t.Fatalf("unexpected slot 1: %+v", spec.Slots[1])
	}
	used := cfg.Runtime.MarkMask | OffloadBit(cfg.Runtime.MarkMask) | cfg.Runtime.TProxyMark
	if spec.Mask&used != 0 {
		t.Fatalf("track mask 0x%x overlaps used bits 0x%x", spec.Mask, used)
	}

	// Fallback when high byte 0xff000000 is already occupied in MarkMask.
	cfg.Runtime.MarkMask = 0xff00ffff
	fallbackSpec := ComputeWGTrackSpec(cfg, snap)
	used2 := cfg.Runtime.MarkMask | OffloadBit(cfg.Runtime.MarkMask) | cfg.Runtime.TProxyMark
	if fallbackSpec.Mask == 0 || (fallbackSpec.Mask&used2) != 0 {
		t.Fatalf("expected non-zero non-overlapping fallback mask, got 0x%x (used 0x%x)", fallbackSpec.Mask, used2)
	}
	if len(fallbackSpec.Slots) != 2 || fallbackSpec.Slots[0].Tag == fallbackSpec.Slots[1].Tag {
		t.Fatalf("expected distinct fallback tags, got %+v", fallbackSpec.Slots)
	}
}

func TestRenderForwardWGTrackingRules(t *testing.T) {
	cfg := testWGConfig(t.TempDir())
	snap := RuntimeSnapshot{
		Interfaces: map[string]InterfaceInfo{
			"wan_ct": {Logical: "wanct", Device: "pppoe-wanct", Up: true},
			"wg_us":  {Logical: "wg_us", Device: "wg_us", Up: true},
		},
		ActiveMember: map[string]string{"foreign_chain": "wg_us"},
		ExistDevices: map[string]bool{"br-lan": true, "pppoe-wanct": true, "wg_us": true},
	}

	wantRule := `oifname "wg_us" ct mark & 0xff000000 == 0 ct mark set (ct mark & 0xffffff) | 0x1000000`
	initScript := RenderTableInit(cfg, snap)
	if !strings.Contains(initScript, wantRule) {
		t.Fatalf("expected WG forward tracking rule even with offload disabled:\n%s", initScript)
	}
	if strings.Contains(initScript, `oifname "pppoe-wanct" ct mark`) {
		t.Fatalf("physical WAN should not have WG tracking rule:\n%s", initScript)
	}

	syncScript := RenderChainSync(cfg, snap)
	if !strings.Contains(syncScript, "add rule inet sdwan_unified forward "+wantRule) {
		t.Fatalf("expected WG tracking rule in RenderChainSync:\n%s", syncScript)
	}
}

func TestParseProcConntrackAndFiltering(t *testing.T) {
	// Include actual router patterns:
	// 1. Local DNS query with mark=125 (MUST be excluded)
	// 2. IPv6 entry (MUST be excluded)
	// 3. Tagged WG client HTTPS flow (mark = 0x01000000 | 125 = 16777341)
	// 4. Pre-existing masqueraded WG flow before next forward packet (reply.dst = 10.77.77.2, mark = 125)
	// 5. Router-local WG health probe (orig.src == reply.dst == 10.77.77.2, MUST be excluded)
	raw := strings.Join([]string{
		`ipv4     2 udp      17 9 src=192.168.159.175 dst=192.168.15.1 sport=62323 dport=53 packets=1 bytes=79 src=192.168.15.1 dst=192.168.159.175 sport=53 dport=62323 packets=1 bytes=109 mark=125 zone=0 use=2`,
		`ipv6     10 udp      17 26 src=240e:0b8f:093b:7b04:4c57:a759:b4af:2b0a dst=2604:2dc0:0100:073f:0000:0000:0000:0001 sport=51413 dport=31254 packets=1 bytes=106 src=2604:2dc0:0100:073f:0000:0000:0000:0001 dst=240e:0b8f:093b:7b04:4c57:a759:b4af:2b0a sport=31254 dport=51413 packets=1 bytes=97 mark=0 zone=0 use=2`,
		`ipv4     2 tcp      6 1789 ESTABLISHED src=192.168.159.193 dst=104.18.39.21 sport=52887 dport=443 packets=112 bytes=11151 src=104.18.39.21 dst=10.77.77.2 sport=443 dport=52887 packets=122 bytes=10159 [ASSURED] mark=16777341 zone=0 use=2`,
		`ipv4     2 udp      17 25 src=192.168.159.200 dst=8.8.8.8 sport=40000 dport=53 packets=2 bytes=140 src=8.8.8.8 dst=10.77.77.2 sport=53 dport=40000 packets=2 bytes=280 mark=125 zone=0 use=2`,
		`ipv4     2 icmp     1 29 src=10.77.77.2 dst=10.77.77.1 type=8 code=0 id=42 packets=1 bytes=84 src=10.77.77.1 dst=10.77.77.2 type=0 code=0 id=42 packets=1 bytes=84 mark=0 zone=0 use=2`,
	}, "\n")

	entries := ParseProcConntrack(strings.NewReader(raw))
	if len(entries) != 4 {
		t.Fatalf("expected 4 IPv4 entries (1 IPv6 skipped), got %d", len(entries))
	}

	cfg := testWGConfig(t.TempDir())
	snap := RuntimeSnapshot{
		Interfaces: map[string]InterfaceInfo{
			"wg_us": {Logical: "wg_us", Device: "wg_us", Up: true, IPv4Addrs: []netip.Prefix{netip.MustParsePrefix("10.77.77.2/24")}},
		},
	}
	wt := NewWGFlowTracker(cfg)
	wt.UpdateConfig(cfg, snap)
	wt.IngestSnapshot(entries)

	res := wt.Snapshot(WGFlowFilter{})
	if len(res.Flows) != 2 {
		t.Fatalf("expected exactly 2 WG client flows (local DNS and router probe excluded), got %d: %+v", len(res.Flows), res.Flows)
	}
	if res.Summary.ActiveFlows != 2 || res.Summary.TxBytes != 11151+140 || res.Summary.RxBytes != 10159+280 {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}
	foundPreNAT := false
	for _, f := range res.Flows {
		if f.SrcIP == "192.168.159.193" && f.DstIP == "104.18.39.21" && f.DstPort == 443 && f.State == "ESTABLISHED" {
			foundPreNAT = true
		}
		if f.DstIP == "192.168.15.1" || f.SrcIP == "10.77.77.2" {
			t.Fatalf("excluded flow leaked into WG results: %+v", f)
		}
	}
	if !foundPreNAT {
		t.Fatalf("expected pre-NAT flow 192.168.159.193 -> 104.18.39.21:443 in %+v", res.Flows)
	}
}

func TestParseCTNetlinkMsg(t *testing.T) {
	nlAttr := func(typ uint16, val []byte) []byte {
		total := 4 + len(val)
		aligned := (total + 3) &^ 3
		buf := make([]byte, aligned)
		binary.NativeEndian.PutUint16(buf[0:2], uint16(total))
		binary.NativeEndian.PutUint16(buf[2:4], typ)
		copy(buf[4:], val)
		return buf
	}
	be16 := func(v uint16) []byte {
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, v)
		return b
	}
	be32 := func(v uint32) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, v)
		return b
	}
	be64 := func(v uint64) []byte {
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, v)
		return b
	}
	buildTuple := func(src, dst string, proto uint8, sport, dport uint16) []byte {
		var ipAttrs bytes.Buffer
		s4 := netip.MustParseAddr(src).As4()
		d4 := netip.MustParseAddr(dst).As4()
		ipAttrs.Write(nlAttr(1, s4[:]))
		ipAttrs.Write(nlAttr(2, d4[:]))

		var protoAttrs bytes.Buffer
		protoAttrs.Write(nlAttr(1, []byte{proto}))
		protoAttrs.Write(nlAttr(2, be16(sport)))
		protoAttrs.Write(nlAttr(3, be16(dport)))

		var tuple bytes.Buffer
		tuple.Write(nlAttr(0x8000|1, ipAttrs.Bytes()))
		tuple.Write(nlAttr(0x8000|2, protoAttrs.Bytes()))
		return tuple.Bytes()
	}
	buildCounters := func(pkts, bytesVal uint64) []byte {
		var c bytes.Buffer
		c.Write(nlAttr(1, be64(pkts)))
		c.Write(nlAttr(2, be64(bytesVal)))
		return c.Bytes()
	}

	var payload bytes.Buffer
	payload.Write([]byte{2, 0, 0, 0}) // nfgenmsg: AF_INET, NFNETLINK_V0, res_id=0
	payload.Write(nlAttr(0x8000|1, buildTuple("192.168.159.10", "1.1.1.1", 6, 51234, 443)))
	payload.Write(nlAttr(0x8000|2, buildTuple("1.1.1.1", "10.77.77.2", 6, 443, 51234)))
	tcpInfo := nlAttr(0x8000|1, nlAttr(1, []byte{3})) // ESTABLISHED
	payload.Write(nlAttr(0x8000|4, tcpInfo))
	payload.Write(nlAttr(8, be32(0x0100007d)))
	payload.Write(nlAttr(0x8000|9, buildCounters(15, 2048)))
	payload.Write(nlAttr(0x8000|10, buildCounters(22, 16384)))
	payload.Write(nlAttr(12, be32(0xdeadbeef)))

	entry, ok := ParseCTNetlinkMsg((1<<8)|0, payload.Bytes())
	if !ok {
		t.Fatal("ParseCTNetlinkMsg failed for NEW message")
	}
	if entry.Event != "new" || entry.Proto != "tcp" || entry.OrigSrc != "192.168.159.10" ||
		entry.OrigDst != "1.1.1.1" || entry.OrigSport != 51234 || entry.OrigDport != 443 ||
		entry.ReplyDst != "10.77.77.2" || entry.Mark != 0x0100007d || entry.CTID != 0xdeadbeef ||
		entry.TxPackets != 15 || entry.TxBytes != 2048 || entry.RxPackets != 22 || entry.RxBytes != 16384 ||
		entry.TCPState != "ESTABLISHED" {
		t.Fatalf("unexpected decoded CTEntry: %+v", entry)
	}

	delEntry, ok := ParseCTNetlinkMsg((1<<8)|2, payload.Bytes())
	if !ok || delEntry.Event != "destroy" {
		t.Fatalf("expected destroy event, got ok=%v entry=%+v", ok, delEntry)
	}
}

func TestWGFlowTrackerDeltaAccountingPersistenceAndClear(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "lists")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	cfg := testWGConfig(dataDir)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	wt := newWGFlowTrackerWithClock(cfg, func() time.Time { return now })
	wt.UpdateConfig(cfg, RuntimeSnapshot{})

	// Flow begins: 100 tx / 200 rx
	wt.IngestEvent(CTEntry{
		Event: "new", CTID: 1, Proto: "tcp",
		OrigSrc: "192.168.159.50", OrigSport: 10001, OrigDst: "142.250.1.1", OrigDport: 443,
		TxBytes: 100, RxBytes: 200, TxPackets: 1, RxPackets: 2, Mark: 0x0100007d, TCPState: "SYN_SENT",
	})
	// Flow updates: cumulative 600 tx / 1200 rx (deltas +500 / +1000)
	now = now.Add(2 * time.Second)
	wt.IngestEvent(CTEntry{
		Event: "update", CTID: 1, Proto: "tcp",
		OrigSrc: "192.168.159.50", OrigSport: 10001, OrigDst: "142.250.1.1", OrigDport: 443,
		TxBytes: 600, RxBytes: 1200, TxPackets: 5, RxPackets: 8, Mark: 0x0100007d, TCPState: "ESTABLISHED",
	})
	// Flow ends: cumulative 900 tx / 1800 rx (deltas +300 / +600)
	now = now.Add(3 * time.Second)
	wt.IngestEvent(CTEntry{
		Event: "destroy", CTID: 1, Proto: "tcp",
		OrigSrc: "192.168.159.50", OrigSport: 10001, OrigDst: "142.250.1.1", OrigDport: 443,
		TxBytes: 900, RxBytes: 1800, TxPackets: 7, RxPackets: 10, Mark: 0x0100007d, TCPState: "TIME_WAIT",
	})

	snap := wt.Snapshot(WGFlowFilter{})
	if snap.Summary.TotalFlows != 1 || snap.Summary.ActiveFlows != 0 {
		t.Fatalf("unexpected flow counts: %+v", snap.Summary)
	}
	if snap.Summary.TxBytes != 900 || snap.Summary.RxBytes != 1800 {
		t.Fatalf("expected exact non-duplicated bytes 900/1800, got %d/%d", snap.Summary.TxBytes, snap.Summary.RxBytes)
	}
	if len(snap.TopSources) != 1 || snap.TopSources[0].IP != "192.168.159.50" || snap.TopSources[0].TotalBytes != 2700 {
		t.Fatalf("unexpected TopSources: %+v", snap.TopSources)
	}

	// Stop persists wg-usage.json; a new tracker should reload persisted usage.
	wt.Stop()
	usagePath := filepath.Join(dir, "wg-usage.json")
	if _, err := os.Stat(usagePath); err != nil {
		t.Fatalf("expected persisted wg-usage.json: %v", err)
	}

	wt2 := newWGFlowTrackerWithClock(cfg, func() time.Time { return now })
	wt2.UpdateConfig(cfg, RuntimeSnapshot{})
	snap2 := wt2.Snapshot(WGFlowFilter{})
	if snap2.Summary.TodayTxBytes != 900 || snap2.Summary.TodayRxBytes != 1800 || snap2.Summary.MonthTxBytes != 900 {
		t.Fatalf("expected persisted daily/monthly usage on reload, got %+v", snap2.Summary)
	}

	// Day rollover resets daily bytes while keeping monthly/total bytes.
	now = now.Add(24 * time.Hour)
	snapNextDay := wt2.Snapshot(WGFlowFilter{})
	if snapNextDay.Summary.TodayTxBytes != 0 || snapNextDay.Summary.MonthTxBytes != 900 || snapNextDay.Summary.TxBytes != 900 {
		t.Fatalf("expected day rollover to zero daily only, got %+v", snapNextDay.Summary)
	}

	// Clear history only -> preserves metered usage.
	wt.Clear(false, "")
	snapAfterClear := wt.Snapshot(WGFlowFilter{})
	if len(snapAfterClear.Flows) != 0 || snapAfterClear.Summary.TxBytes != 900 {
		t.Fatalf("expected closed flows cleared while preserving usage, got flows=%d tx=%d", len(snapAfterClear.Flows), snapAfterClear.Summary.TxBytes)
	}

	// Clear with resetUsage -> zeroes metered usage and persists.
	wt.Clear(true, "wg_us")
	snapAfterReset := wt.Snapshot(WGFlowFilter{})
	if snapAfterReset.Summary.TxBytes != 0 || snapAfterReset.Summary.RxBytes != 0 || snapAfterReset.Summary.TotalFlows != 0 {
		t.Fatalf("expected zeroed usage after reset, got %+v", snapAfterReset.Summary)
	}
}

func TestWGFlowsAPI(t *testing.T) {
	cfg := testWGConfig(t.TempDir())
	eng, err := NewEngine(cfg, newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	eng.wgFlows.IngestEvent(CTEntry{
		Event: "new", CTID: 11, Proto: "udp",
		OrigSrc: "192.168.159.11", OrigSport: 50000, OrigDst: "8.8.8.8", OrigDport: 53,
		TxBytes: 80, RxBytes: 160, Mark: 0x0100007d,
	})
	eng.wgFlows.IngestEvent(CTEntry{
		Event: "destroy", CTID: 12, Proto: "tcp",
		OrigSrc: "192.168.159.12", OrigSport: 50001, OrigDst: "1.1.1.1", OrigDport: 443,
		TxBytes: 300, RxBytes: 900, Mark: 0x0100007d,
	})

	api := NewAPIHandler(eng)

	// Filter active_only=1
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/wg/flows?active_only=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/wg/flows status %d: %s", rec.Code, rec.Body.String())
	}
	var snap WGFlowSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Flows) != 1 || snap.Flows[0].SrcIP != "192.168.159.11" {
		t.Fatalf("expected 1 active flow, got %+v", snap.Flows)
	}

	// Clear history only (keeps active flow)
	rec2 := httptest.NewRecorder()
	api.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/wg/flows/clear", strings.NewReader(`{"reset_usage":false}`)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/wg/flows/clear status %d: %s", rec2.Code, rec2.Body.String())
	}
	var afterClear WGFlowSnapshot
	if err := json.Unmarshal(rec2.Body.Bytes(), &afterClear); err != nil {
		t.Fatal(err)
	}
	if len(afterClear.Flows) != 1 || afterClear.Summary.TxBytes != 380 {
		t.Fatalf("expected active flow and preserved usage after clear, got flows=%d tx=%d", len(afterClear.Flows), afterClear.Summary.TxBytes)
	}
}
