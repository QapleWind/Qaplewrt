package unified

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// NewAPIHandler exposes the unified engine management API and lightweight built-in dashboard.
func NewAPIHandler(e *Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/toggle", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if r.ContentLength > 0 {
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		running, err := e.Toggle(r.Context(), req.Enabled)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"running": running, "status": e.Status()})
	})
	mux.HandleFunc("POST /api/v1/reload", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			err = e.ReloadConfig(r.Context(), body)
		} else {
			err = e.ReloadFromDisk(r.Context())
		}
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/lists/update", func(w http.ResponseWriter, r *http.Request) {
		res, err := e.UpdateLists(r.Context())
		code := http.StatusOK
		if err != nil {
			code = http.StatusBadGateway
		}
		writeJSON(w, code, res)
	})
	mux.HandleFunc("POST /api/v1/lists/import", func(w http.ResponseWriter, r *http.Request) {
		kind := r.URL.Query().Get("kind")
		if kind == "" {
			writeJSONError(w, http.StatusBadRequest, "query parameter kind required")
			return
		}
		payload, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		counts, err := e.lists.ImportList(r.Context(), kind, payload)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"counts": counts})
	})
	mux.HandleFunc("GET /api/v1/lists/export", func(w http.ResponseWriter, r *http.Request) {
		archive, err := e.lists.ExportBackup()
		if err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", "attachment; filename=sdwan-lists-backup.tar.gz")
		_, _ = w.Write(archive)
	})
	mux.HandleFunc("POST /api/v1/ddns/sync", func(w http.ResponseWriter, r *http.Request) {
		if err := e.SyncDDNS(r.Context()); err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.Status())
	})
	mux.HandleFunc("POST /api/v1/explain", func(w http.ResponseWriter, r *http.Request) {
		var q ExplainQuery
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&q); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, e.ExplainFlow(q))
	})
	mux.HandleFunc("GET /api/v1/counters", func(w http.ResponseWriter, r *http.Request) {
		counters, err := e.RuleCounters(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"counters": counters})
	})
	mux.HandleFunc("POST /api/v1/geo/update", func(w http.ResponseWriter, r *http.Request) {
		counts, err := e.UpdateGeo(r.Context())
		code := http.StatusOK
		out := map[string]any{"counts": counts}
		if err != nil {
			code = http.StatusBadGateway
			out["error"] = err.Error()
		}
		writeJSON(w, code, out)
	})
	mux.HandleFunc("POST /api/v1/airports/sync", func(w http.ResponseWriter, r *http.Request) {
		res, err := e.SyncAirports(r.Context())
		if err != nil {
			res["error"] = err.Error()
			writeJSON(w, http.StatusBadGateway, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /api/v1/singbox", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.SingBoxStatus())
	})
	mux.HandleFunc("GET /api/v1/dns", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.DNSRouterStatus())
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

const dashboardHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SD-WAN 多维分流统一引擎</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;max-width:1040px;margin:24px auto;padding:0 16px;background:#0f172a;color:#e2e8f0}
h1,h2{color:#f8fafc}button{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer;margin:4px 8px 4px 0}
input,select{background:#1e293b;color:#f8fafc;border:1px solid #334155;border-radius:6px;padding:6px 10px;margin:4px 6px 4px 0;font-size:13px}
table{width:100%;border-collapse:collapse;margin:12px 0;background:#1e293b;border-radius:8px;overflow:hidden}
th,td{padding:8px 12px;border-bottom:1px solid #334155;text-align:left;font-size:14px}th{background:#0f172a}
.ok{color:#4ade80}.bad{color:#f87171}.muted{color:#94a3b8}.card{background:#1e293b;border-radius:8px;padding:12px;margin:12px 0}
pre{background:#020617;padding:10px;border-radius:6px;overflow:auto;font-size:12px;color:#cbd5e1}
</style>
</head>
<body>
<h1>SD-WAN 多维分流统一引擎</h1>
<div>
  <button onclick="act('/api/v1/toggle', {})">启停分流</button>
  <button onclick="act('/api/v1/lists/update', {})">更新运营商清单</button>
  <button onclick="act('/api/v1/geo/update', {})">更新国家/GeoIP</button>
  <button onclick="act('/api/v1/airports/sync', {})">同步机场订阅</button>
  <button onclick="act('/api/v1/ddns/sync', {})">立即同步 DDNS</button>
  <button onclick="act('/api/v1/reload', '')">重载配置</button>
  <button onclick="refresh()">刷新状态</button>
</div>
<p id="summary" class="muted">加载中...</p>
<h2>出口健康与接口</h2>
<table><thead><tr><th>ID</th><th>接口 / 设备</th><th>状态</th><th>目标</th><th>详情</th></tr></thead><tbody id="egresses"></tbody></table>
<h2>策略组当前选路</h2>
<table><thead><tr><th>策略组</th><th>当前出口</th><th>首选</th><th>回落/应急</th><th>路由表 / Mark</th></tr></thead><tbody id="groups"></tbody></table>
<h2>策略规则命中统计</h2>
<table><thead><tr><th>策略 ID</th><th>数据包数</th><th>字节数</th></tr></thead><tbody id="counters"></tbody></table>
<h2>多维分流路径诊断 (Explain)</h2>
<div class="card">
  <input id="q_srcip" placeholder="源 IP (192.168.10.20)">
  <input id="q_mac" placeholder="源 MAC (aa:bb:cc:11:22:33)">
  <input id="q_proto" placeholder="协议 (tcp/udp)">
  <input id="q_dport" type="number" placeholder="目的端口 (443)">
  <input id="q_domain" placeholder="域名 (openai.com)">
  <input id="q_dstip" placeholder="目的 IP (8.8.8.8)">
  <input id="q_cc" placeholder="国家 (JP/US)">
  <input id="q_reg" placeholder="大洲 (ASIA/EUROPE/AMERICAS)">
  <button onclick="runExplain()">诊断路由</button>
  <pre id="explain_out">输入特征后点击“诊断路由”查看实际命中规则、出口和 Failover 链路...</pre>
</div>
<h2>智能 DDNS 线路</h2>
<table><thead><tr><th>主机记录</th><th>线路</th><th>主出口</th><th>当前出口</th><th>公网 IP</th><th>同步时间</th></tr></thead><tbody id="ddns"></tbody></table>
<script>
async function act(url, body){
  await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:typeof body==='string'?body:JSON.stringify(body)});
  await refresh();
}
async function runExplain(){
  const q = {
    source_ip: document.getElementById('q_srcip').value,
    source_mac: document.getElementById('q_mac').value,
    protocol: document.getElementById('q_proto').value,
    dest_port: parseInt(document.getElementById('q_dport').value||'0',10)||0,
    domain: document.getElementById('q_domain').value,
    dest_ip: document.getElementById('q_dstip').value,
    country: document.getElementById('q_cc').value,
    region: document.getElementById('q_reg').value
  };
  const r = await (await fetch('/api/v1/explain',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(q)})).json();
  document.getElementById('explain_out').textContent = JSON.stringify(r, null, 2);
}
async function refresh(){
  const s = await (await fetch('/api/v1/status')).json();
  const c = await (await fetch('/api/v1/counters')).json();
  const sb = s.singbox||{};
  const dns = s.dns_router||{};
  document.getElementById('summary').textContent =
    '状态: '+(s.running?'运行中':'已停止')+' | BootGuard: '+(s.boot_released?'已放行':'阻断/未就绪')+
    ' | Offload: '+(s.offload_enabled?(s.hardware_offload?'硬件加速':'flowtable'):'关闭')+
    ' | sing-box: '+(sb.running?'运行中':'未启动')+' ('+(s.proxy_nodes||0)+'节点)'+
    ' | DNS路由: '+(dns.enabled?(dns.queries||0)+'次解析/'+(dns.injected_elements||0)+'条注入':'关闭')+
    ' | '+s.message;
  document.getElementById('egresses').innerHTML = (s.egresses||[]).map(e=>
    '<tr><td>'+e.egress_id+'</td><td>'+(e.device||e.interface)+'</td><td class="'+(e.healthy?'ok':'bad')+'">'+e.state+'</td><td>'+(e.last_target||'-')+'</td><td>'+(e.last_error||'OK')+'</td></tr>'
  ).join('');
  document.getElementById('groups').innerHTML = (s.groups||[]).map(g=>
    '<tr><td>'+g.id+'</td><td>'+g.active_member+'</td><td>'+g.primary_member+'</td><td>'+(g.emergency?'应急':'')+(g.fallback_active?'回落':'主线')+'</td><td>table '+g.table+' / 0x'+g.mark.toString(16)+'</td></tr>'
  ).join('');
  const cMap = (c&&c.counters)||{};
  document.getElementById('counters').innerHTML = Object.keys(cMap).sort().map(k=>
    '<tr><td>'+k+'</td><td>'+cMap[k].packets+'</td><td>'+cMap[k].bytes+'</td></tr>'
  ).join('');
  document.getElementById('ddns').innerHTML = (s.ddns||[]).map(d=>
    '<tr><td>'+d.rr+'</td><td>'+d.line+'</td><td>'+d.primary_egress+'</td><td>'+d.active_egress+(d.fallback_active?' (备用)':'')+'</td><td>'+(d.current_ip||'-')+'</td><td>'+(d.last_error||d.last_synced_at||'-')+'</td></tr>'
  ).join('');
}
refresh();
</script>
</body>
</html>`
