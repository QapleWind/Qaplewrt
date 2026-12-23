package unified

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func monitorTestConfig(t *testing.T) *Config {
	t.Helper()
	dir := t.TempDir()
	raw := []byte(`api_version: sdwan/v1
kind: UnifiedEgressPolicy
metadata:
  name: monitor-test
  version: "1.0"
runtime:
  state_dir: ` + dir + `/state
  data_dir: ` + dir + `/lists
  status_file: ` + dir + `/status.json
  sysupgrade_conf: ` + dir + `/sysupgrade.conf
source_scopes:
  - id: lan_all
    iifnames: [br-lan, 10g-2]
    source_cidrs: [192.168.15.0/24, 192.168.159.0/24]
egresses:
  - id: wan_ct
    type: physical_wan
    interface: wanct
    mark: 101
    table: 101
    rule_priority: 101
  - id: wan_cu
    type: physical_wan
    interface: wancu
    mark: 102
    table: 102
    rule_priority: 102
egress_groups:
  - id: ct_chain
    members: [wan_ct, wan_cu]
    mark: 121
    table: 121
    rule_priority: 121
    fail_action: unreachable
  - id: cu_chain
    members: [wan_cu, wan_ct]
    mark: 122
    table: 122
    rule_priority: 122
    fail_action: unreachable
policies:
  - id: default_ct
    enabled: true
    priority: 900
    match:
      source_scopes: [lan_all]
      any_destination: true
    action:
      egress_group: ct_chain
`)
	cfg, err := ParseYAML(raw)
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	return cfg
}

func TestParseProcNetDevAndBandwidthMonitor(t *testing.T) {
	sample1 := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
pppoe-wanct: 100000 100 0 0 0 0 0 0 20000 20 0 0 0 0 0 0
pppoe-wancu: 50000 50 0 0 0 0 0 0 10000 10 0 0 0 0 0 0
 wg_us: 10000 10 0 0 0 0 0 0 5000 5 0 0 0 0 0 0
`
	m1 := ParseProcNetDev(strings.NewReader(sample1))
	if m1["pppoe-wanct"][0] != 100000 || m1["pppoe-wanct"][1] != 20000 {
		t.Fatalf("unexpected wanct counters: %+v", m1["pppoe-wanct"])
	}

	cfg := monitorTestConfig(t)
	bm := NewBandwidthMonitor(cfg)
	bm.UpdateConfig(cfg, RuntimeSnapshot{
		Interfaces: map[string]InterfaceInfo{
			"wan_ct": {Device: "pppoe-wanct"},
			"wan_cu": {Device: "pppoe-wancu"},
		},
	})

	now := time.Unix(1700000000, 0)
	bm.nowFn = func() time.Time { return now }
	step := 0
	bm.readCounters = func() (map[string][2]uint64, error) {
		if step == 0 {
			return map[string][2]uint64{
				"pppoe-wanct": {100000, 20000},
				"pppoe-wancu": {50000, 10000},
			}, nil
		}
		return map[string][2]uint64{
			"pppoe-wanct": {300000, 60000}, // +200000 rx, +40000 tx over 2s => 100000 / 20000 B/s
			"pppoe-wancu": {150000, 30000}, // +100000 rx, +20000 tx over 2s => 50000 / 10000 B/s
		}, nil
	}

	bm.SampleNow()
	step = 1
	now = now.Add(2 * time.Second)
	bm.SampleNow()

	snap := bm.Snapshot()
	if len(snap.Points) != 1 {
		t.Fatalf("expected 1 point, got %d", len(snap.Points))
	}
	if snap.TotalRxBps != 150000 || snap.TotalTxBps != 30000 {
		t.Fatalf("unexpected total rate: rx=%v tx=%v", snap.TotalRxBps, snap.TotalTxBps)
	}
}

func TestAppFlowMonitorDNSAndConntrack(t *testing.T) {
	cfg := monitorTestConfig(t)
	dr := NewDNSRouter(cfg, nil)
	dr.RecordIPDomain("104.18.32.47", "api.openai.com", 10*time.Minute)
	dr.RecordIPDomain("119.29.29.29", "upos-sz-mirrorcos.bilivideo.com", 10*time.Minute)

	am := NewAppFlowMonitor(cfg, dr.LookupDomainByIP)
	am.UpdateConfig(cfg, RuntimeSnapshot{
		ActiveMember: map[string]string{
			"ct_chain": "wan_ct",
			"cu_chain": "wan_cu",
		},
	}, dr.LookupDomainByIP)
	am.SetEntries([]CTEntry{
		{
			Proto:     "tcp",
			OrigSrc:   "192.168.15.108",
			OrigDst:   "104.18.32.47",
			OrigDport: 443,
			TxBytes:   12000,
			RxBytes:   240000,
			Mark:      121,
			TCPState:  "ESTABLISHED",
		},
		{
			Proto:     "tcp",
			OrigSrc:   "192.168.15.108",
			OrigDst:   "119.29.29.29",
			OrigDport: 443,
			TxBytes:   8000,
			RxBytes:   900000,
			Mark:      101,
			TCPState:  "ESTABLISHED",
		},
		{
			// Private dst should be excluded
			Proto:     "tcp",
			OrigSrc:   "192.168.15.108",
			OrigDst:   "192.168.159.158",
			OrigDport: 8787,
			TxBytes:   1000,
			RxBytes:   1000,
		},
	})

	snap := am.Snapshot(AppMonitorFilter{})
	if snap.Summary.ActiveFlows != 2 || snap.Summary.ClientCount != 1 || snap.Summary.AppCount != 2 {
		t.Fatalf("unexpected summary: %+v", snap.Summary)
	}
	if snap.Summary.IdentifiedFlows != 2 || snap.Summary.IdentifiedRatio != 1.0 {
		t.Fatalf("expected 100%% DNS identification, got %+v", snap.Summary)
	}
	if len(snap.TopApps) != 2 || snap.TopApps[0].App != "哔哩哔哩" || snap.TopApps[1].App != "OpenAI / ChatGPT" {
		t.Fatalf("unexpected top apps: %+v", snap.TopApps)
	}

	filtered := am.Snapshot(AppMonitorFilter{App: "OpenAI / ChatGPT"})
	if len(filtered.Flows) != 1 || filtered.Flows[0].Domain != "api.openai.com" || filtered.Flows[0].EgressID != "wan_ct" {
		t.Fatalf("unexpected filtered flows: %+v", filtered.Flows)
	}
}

func TestMonitorAPIEndpoints(t *testing.T) {
	cfg := monitorTestConfig(t)
	e, err := NewEngine(cfg, newFakeBackend())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	h := NewAPIHandler(e)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/monitor/bandwidth", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("bandwidth status=%d body=%s", rec.Code, rec.Body.String())
	}
	var bw BandwidthSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &bw); err != nil {
		t.Fatalf("unmarshal bandwidth: %v", err)
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/monitor/apps?limit=10", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("apps status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var apps AppMonitorSnapshot
	if err := json.Unmarshal(rec2.Body.Bytes(), &apps); err != nil {
		t.Fatalf("unmarshal apps: %v", err)
	}
}
