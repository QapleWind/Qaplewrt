/* SD-WAN 统一引擎 控制台 — 原生 JS，无依赖；所有动态内容均通过 DOM API/textContent 渲染（防 XSS） */
(function () {
  'use strict';

  // ---------------------------------------------------------------- helpers
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const SVGNS = 'http://www.w3.org/2000/svg';

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const k in attrs) {
        const v = attrs[k];
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'style') el.style.cssText = v;
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    append(el, kids);
    return el;
  }
  function append(el, kids) {
    for (const c of kids) {
      if (c == null || c === false) continue;
      if (Array.isArray(c)) append(el, c);
      else if (c instanceof Node) el.appendChild(c);
      else el.appendChild(document.createTextNode(String(c)));
    }
  }
  function icon(name, cls) {
    const s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('class', 'ic' + (cls ? ' ' + cls : ''));
    const u = document.createElementNS(SVGNS, 'use');
    u.setAttribute('href', '#i-' + name);
    s.appendChild(u);
    return s;
  }
  function setIcon(svg, name) { const u = svg && svg.querySelector('use'); if (u) u.setAttribute('href', '#i-' + name); }

  function fmtBytes(n) {
    n = Number(n) || 0;
    const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n.toFixed(0) : n < 10 ? n.toFixed(2) : n < 100 ? n.toFixed(1) : n.toFixed(0)) + ' ' + u[i];
  }
  const fmtRate = (bps) => fmtBytes(bps) + '/s';
  const fmtNum = (n) => (Number(n) || 0).toLocaleString('zh-CN');
  function fmtCompact(n) {
    n = Number(n) || 0;
    if (n >= 1e8) return (n / 1e8).toFixed(1) + '亿';
    if (n >= 1e4) return (n / 1e4).toFixed(1) + '万';
    return fmtNum(n);
  }
  function parseTime(t) {
    if (!t || String(t).startsWith('0001-')) return null;
    const d = new Date(t);
    return isNaN(d) ? null : d;
  }
  function ago(t) {
    const d = parseTime(t);
    if (!d) return '—';
    const s = Math.round((Date.now() - d.getTime()) / 1000);
    if (s < -1) return Math.abs(s) + ' 秒后';
    if (s < 5) return '刚刚';
    if (s < 60) return s + ' 秒前';
    if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
    if (s < 86400) return Math.floor(s / 3600) + ' 小时前';
    return Math.floor(s / 86400) + ' 天前';
  }
  function clock(d) {
    d = d || new Date();
    const p = (x) => String(x).padStart(2, '0');
    return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }
  function store(k, v) { try { if (v === undefined) return JSON.parse(localStorage.getItem('sdwan.' + k)); localStorage.setItem('sdwan.' + k, JSON.stringify(v)); } catch (e) { return null; } }

  // ---------------------------------------------------------------- labels
  const EGRESS_NAMES = { wan_ct: '中国电信', wan_cu: '中国联通', wan_cmcc: '中国移动' };
  const GROUP_NAMES = { ct_chain: '电信目的地', cu_chain: '联通目的地', cmcc_chain: '移动目的地', cn_chain: '国内其他', foreign_chain: '海外默认' };
  const LIST_NAMES = { ct4: '电信 IPv4', cu4: '联通 IPv4', cmcc4: '移动 IPv4', cn4: '国内全量' };
  const STATE = {
    healthy: { t: '健康', c: 'ok' }, recovering: { t: '恢复中', c: 'warn' },
    down: { t: '离线', c: 'bad' }, unknown: { t: '未知', c: 'mute' }
  };
  const egName = (id) => EGRESS_NAMES[id] || id || '—';
  function egIP(st, id) {
    const raw = (st.interfaces || {})[id] || '';
    const m = /\(([^)]*)\)/.exec(raw);
    return m && m[1] ? m[1] : '';
  }

  // ---------------------------------------------------------------- API
  async function api(method, path, body, timeoutMs) {
    const opt = { method, headers: {}, cache: 'no-store', credentials: 'same-origin' };
    if (body !== undefined) {
      if (typeof body === 'string' || body instanceof Blob || body instanceof ArrayBuffer) opt.body = body;
      else { opt.body = JSON.stringify(body); opt.headers['Content-Type'] = 'application/json'; }
    }
    const ctrl = new AbortController();
    const tm = setTimeout(() => ctrl.abort(), timeoutMs || 15000);
    opt.signal = ctrl.signal;
    let res;
    try { res = await fetch(path, opt); }
    catch (e) { throw new Error(e.name === 'AbortError' ? '请求超时' : '网络错误：' + e.message); }
    finally { clearTimeout(tm); }
    const text = await res.text();
    let data = text;
    try { data = text ? JSON.parse(text) : {}; } catch (e) { /* keep text */ }
    if (!res.ok) {
      let msg = (data && data.error) || '';
      if (!msg && data && data.errors) msg = Object.entries(data.errors).map(([k, v]) => k + ': ' + v).join('；');
      if (!msg) msg = 'HTTP ' + res.status + (typeof data === 'string' && data ? ' · ' + data.slice(0, 200) : '');
      if (res.status === 401 && path !== '/api/v1/auth/login' && path !== '/api/v1/auth/status') {
        state.auth.authenticated = false;
        renderAuth();
        openLoginDlg();
      }
      const err = new Error(msg); err.data = data; err.status = res.status;
      throw err;
    }
    return data;
  }

  // ---------------------------------------------------------------- toast / dialog / log
  function toast(kind, title, msg, ms) {
    const el = h('div', { class: 'toast ' + kind },
      icon(kind === 'ok' ? 'check' : kind === 'bad' ? 'alert' : 'info'),
      h('div', null, h('div', { class: 'toast-title', text: title }), msg ? h('div', { class: 'toast-msg', text: msg }) : null));
    $('#toasts').appendChild(el);
    const kill = () => { el.classList.add('out'); setTimeout(() => el.remove(), 220); };
    el.addEventListener('click', kill);
    setTimeout(kill, ms || (kind === 'bad' ? 7000 : 3800));
  }

  function confirmDlg({ title, body, ok, tone }) {
    const dlg = $('#confirmDlg');
    $('#dlgTitle').textContent = title;
    $('#dlgBody').textContent = body;
    const okBtn = $('#dlgOk');
    okBtn.textContent = ok || '确认';
    okBtn.className = 'btn ' + (tone === 'bad' ? 'danger' : tone === 'ok' ? 'success' : 'primary');
    const ic = $('#dlgIcon');
    ic.className = 'dlg-icon ' + (tone || '');
    setIcon($('svg', ic), tone === 'ok' ? 'power' : 'alert');
    return new Promise((resolve) => {
      if (typeof dlg.showModal !== 'function') { resolve(window.confirm(title + '\n\n' + body)); return; }
      dlg.returnValue = '';
      dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'), { once: true });
      dlg.showModal();
      okBtn.focus();
    });
  }

  let opLog = store('oplog') || [];
  function logOp(ok, name, detail) {
    opLog.unshift({ t: Date.now(), ok, name, detail: String(detail || '').slice(0, 600) });
    opLog = opLog.slice(0, 50);
    store('oplog', opLog);
    renderLog();
  }
  function renderLog() {
    const ul = $('#opLog');
    if (!opLog.length) { ul.replaceChildren(h('li', { class: 'empty', text: '暂无操作记录' })); return; }
    ul.replaceChildren(...opLog.map((o) => h('li', { class: o.ok ? 'ok' : 'bad' },
      icon(o.ok ? 'check' : 'x'),
      h('span', { class: 't', text: clock(new Date(o.t)) }),
      h('span', { class: 'd' }, h('b', { text: o.name }), o.detail ? ' — ' + o.detail : ''))));
  }

  async function withBusy(btns, fn) {
    btns = [].concat(btns).filter(Boolean);
    btns.forEach((b) => { b.disabled = true; b.classList.add('loading'); });
    try { return await fn(); }
    finally { btns.forEach((b) => { b.disabled = false; b.classList.remove('loading'); }); }
  }

  // ---------------------------------------------------------------- actions
  function summarizeCounts(c) {
    if (!c || typeof c !== 'object') return '';
    return Object.keys(c).sort().map((k) => (LIST_NAMES[k] || k) + ' ' + fmtNum(c[k])).join('，');
  }
  const ACTIONS = {
    lists: {
      name: '更新运营商清单', run: () => api('POST', '/api/v1/lists/update', {}, 180000),
      ok: (r) => summarizeCounts(r.counts) || '完成',
      partial: (r) => r && r.errors && Object.keys(r.errors).length ? Object.entries(r.errors).map(([k, v]) => k + ': ' + v).join('；') : ''
    },
    geo: {
      name: '更新国家 / GeoIP', run: () => api('POST', '/api/v1/geo/update', {}, 300000),
      ok: (r) => { const n = r && r.counts ? Object.keys(r.counts).length : 0; return n ? n + ' 个数据集已更新' : '完成'; }
    },
    airports: {
      name: '同步机场订阅', run: () => api('POST', '/api/v1/airports/sync', {}, 180000),
      ok: (r) => '节点数 ' + fmtNum(r.node_count || 0) + (r.running ? '，sing-box 运行中' : '')
    },
    ddns: { name: '同步智能 DDNS', run: () => api('POST', '/api/v1/ddns/sync', {}, 60000), ok: () => '各线路记录已同步' },
    reload: {
      name: '从磁盘重载配置', confirm: { title: '从磁盘重载配置？', body: '将重新读取 /etc/sdwan-unified/policy.yaml 并重建规则，期间分流规则会短暂刷新。', ok: '重载' },
      run: () => api('POST', '/api/v1/reload', undefined, 60000), ok: (r) => r && r.message ? r.message : '配置已生效'
    }
  };
  async function runAction(key, btn) {
    const a = ACTIONS[key];
    if (!a) return;
    if (a.confirm && !(await confirmDlg(a.confirm))) return;
    const btns = $$('[data-action="' + key + '"]');
    await withBusy(btns.length ? btns : btn, async () => {
      try {
        const r = await a.run();
        const detail = a.ok(r);
        const partial = a.partial && a.partial(r);
        if (partial) { toast('bad', a.name + '部分失败', partial); logOp(false, a.name, partial); }
        else { toast('ok', a.name + '成功', detail); logOp(true, a.name, detail); }
      } catch (e) {
        let extra = '';
        if (e.data && e.data.counts) extra = '（已获取：' + summarizeCounts(e.data.counts) + '）';
        toast('bad', a.name + '失败', e.message + extra);
        logOp(false, a.name, e.message + extra);
      }
      refresh(true);
    });
  }

  async function toggleEngine() {
    if (!state.status) return;
    const running = !!state.status.running;
    const ok = await confirmDlg(running
      ? { title: '停止分流引擎？', body: '停止后所有多维分流规则与策略路由将被移除，流量将回落到主路由表（默认出口）。', ok: '停止引擎', tone: 'bad' }
      : { title: '启动分流引擎？', body: '将加载运营商清单、下发 nftables 规则与策略路由表。', ok: '启动引擎', tone: 'ok' });
    if (!ok) return;
    const btn = $('#toggleBtn');
    await withBusy(btn, async () => {
      try {
        const r = await api('POST', '/api/v1/toggle', { enabled: !running }, 60000);
        const now = r && r.running;
        toast('ok', now ? '引擎已启动' : '引擎已停止');
        logOp(true, now ? '启动引擎' : '停止引擎', r && r.status ? r.status.message : '');
        if (r && r.status) { state.status = r.status; renderStatus(); }
      } catch (e) {
        toast('bad', '启停失败', e.message);
        logOp(false, running ? '停止引擎' : '启动引擎', e.message);
      }
    });
    refresh(true);
  }

  // ---------------------------------------------------------------- state & polling
  const state = {
    status: null, counters: null, prevCounters: null, prevAt: 0,
    rates: {}, history: {}, totalHist: [],
    wgData: null, wgErr: '', wgTab: 'flows', wgRateHist: [], curView: 'overview',
    ddnsCfg: null, ddnsRecords: [], ddnsDirty: false, ddnsLoaded: false,
    domCfg: null, domRules: [], domDirty: false, domLoaded: false,
    auth: { enabled: false, authenticated: false, username: '', acl: [] },
    v6map: null, v6mapLoaded: false, v6mapEditId: null, v6mapDiagId: null,
    bwData: null, bwMode: 'rx', bwHidden: { _total: false }, bwHoverIdx: -1,
    appData: null, appFilterApp: '', appFilterClient: '', appFilterEgress: '', appQuery: '',
    interval: store('interval') ?? 5000, timer: null, inflight: false, failCount: 0
  };

  async function refresh(force) {
    if (state.inflight && !force) return;
    state.inflight = true;
    const rb = $('#refreshBtn');
    rb.classList.add('spin');
    try {
      const jobs = [api('GET', '/api/v1/status'), api('GET', '/api/v1/counters')];
      if (state.curView === 'overview') jobs.push(api('GET', '/api/v1/monitor/bandwidth'));
      if (state.curView === 'apps') jobs.push(api('GET', appMonitorURL()));
      if (state.curView === 'wg') jobs.push(api('GET', wgFlowURL()));
      if (state.curView === 'domains') jobs.push(api('GET', '/api/v1/domain-rules'));
      if (state.curView === 'v6map') jobs.push(api('GET', '/api/v1/v6map/status'));
      const res = await Promise.allSettled(jobs);
      const st = res[0], ct = res[1];
      let extraIdx = 2;
      const bw = state.curView === 'overview' ? res[extraIdx++] : null;
      const apps = state.curView === 'apps' ? res[extraIdx++] : null;
      const wg = state.curView === 'wg' ? res[extraIdx++] : null;
      const dom = state.curView === 'domains' ? res[extraIdx++] : null;
      const v6 = state.curView === 'v6map' ? res[extraIdx++] : null;
      if (st.status === 'fulfilled') {
        state.status = st.value; state.failCount = 0;
        $('#connBanner').hidden = true;
        renderStatus();
      } else {
        state.failCount++;
        $('#connText').textContent = '无法连接到引擎 API：' + st.reason.message + (state.status ? '（显示的是最后一次成功数据）' : '');
        $('#connBanner').hidden = false;
        setPill('bad', '连接失败');
      }
      if (ct.status === 'fulfilled') ingestCounters(ct.value.counters || {});
      else if (st.status === 'fulfilled') state.counterErr = ct.reason.message;
      renderCounters();
      if (bw && bw.status === 'fulfilled') {
        state.bwData = bw.value;
        renderBandwidth();
      }
      if (apps && apps.status === 'fulfilled') {
        state.appData = apps.value;
        renderApps();
      }
      if (wg) {
        if (wg.status === 'fulfilled') ingestWG(wg.value);
        else if (st.status === 'fulfilled') state.wgErr = wg.reason.message;
        renderWG();
      }
      if (dom && dom.status === 'fulfilled') {
        const tbl = $('#domRulesList');
        const editingTbl = tbl && tbl.contains(document.activeElement);
        if (!state.domDirty && !editingTbl) applyDomainRulesConfig(dom.value);
        else updateDomainLiveCells(dom.value);
      } else if (state.curView === 'domains') {
        updateDomainLiveCells(state.domCfg);
      }
      if (v6 && v6.status === 'fulfilled') {
        state.v6map = v6.value;
        state.v6mapLoaded = true;
        renderV6Map();
      }
    } finally {
      state.inflight = false;
      setTimeout(() => rb.classList.remove('spin'), 300);
    }
  }
  function schedule() {
    clearTimeout(state.timer);
    if (!state.interval || document.hidden) return;
    state.timer = setTimeout(async () => { await refresh(); schedule(); }, state.interval);
  }
  function setIntervalMs(ms) {
    state.interval = ms; store('interval', ms);
    $$('#intervalSeg button').forEach((b) => b.classList.toggle('on', Number(b.dataset.iv) === ms));
    schedule();
  }

  function ingestCounters(map) {
    const now = performance.now();
    state.counterErr = '';
    if (state.counters && state.prevAt) {
      const dt = (now - state.prevAt) / 1000;
      if (dt > 0.3) {
        let tot = 0;
        for (const k in map) {
          const prev = state.counters[k];
          let r = 0;
          if (prev && map[k].bytes >= prev.bytes) r = (map[k].bytes - prev.bytes) / dt;
          state.rates[k] = r; tot += r;
          (state.history[k] = state.history[k] || []).push(r);
          if (state.history[k].length > 40) state.history[k].shift();
        }
        state.totalHist.push(tot);
        if (state.totalHist.length > 40) state.totalHist.shift();
      }
    }
    state.counters = map; state.prevAt = now;
  }

  // ---------------------------------------------------------------- render: status
  function setPill(kind, text) {
    const p = $('#enginePill');
    p.className = 'pill ' + kind;
    p.lastElementChild.textContent = text;
  }

  function renderStatus() {
    const s = state.status;
    if (!s) return;
    $('#ver').textContent = s.version || '—';
    const upd = parseTime(s.updated_at);
    $('#updated').textContent = upd ? clock(upd) : clock();
    if (s.emergency_active) setPill('warn', '应急模式');
    else setPill(s.running ? 'ok' : 'bad', s.running ? '运行中' : '已停止');

    // hero
    const hero = $('.hero');
    hero.classList.toggle('is-on', !!s.running);
    hero.classList.toggle('is-off', !s.running);
    $('#heroState').textContent = s.running ? '运行中' : '已停止';
    const trivial = !s.message || s.message === 'running' || s.message === 'stopped';
    $('#heroMsg').textContent = trivial
      ? (s.running ? '规则与策略路由已下发' : '分流规则未生效，流量走主路由表') + (upd ? ' · 更新于 ' + clock(upd) : '')
      : s.message;
    const tb = $('#toggleBtn');
    if (!tb.classList.contains('loading')) tb.disabled = false;
    tb.className = 'btn btn-lg ' + (s.running ? 'danger' : 'success') + (tb.classList.contains('loading') ? ' loading' : '');
    tb.lastElementChild.textContent = s.running ? '停止引擎' : '启动引擎';

    const sb = s.singbox || {};
    const dns = s.dns_router || {};
    const chip = (kind, ic, label, val) => h('span', { class: 'chip ' + kind }, icon(ic), label, h('b', { text: val }));
    $('#heroChips').replaceChildren(
      chip(s.boot_released ? 'ok' : 'warn', 'shield', 'BootGuard', s.boot_released ? '已放行' : (s.boot_guard_armed ? '阻断中' : '未就绪')),
      chip(s.offload_enabled ? 'ok' : 'mute', 'zap', 'Offload', s.offload_enabled ? (s.hardware_offload ? '硬件加速' : 'flowtable') : '关闭'),
      chip(sb.running ? 'ok' : 'mute', 'box', 'sing-box', sb.running ? '运行中' : '未启动'),
      chip(dns.enabled ? (dns.running ? 'ok' : 'warn') : 'mute', 'server', 'DNS 路由', dns.enabled ? (dns.running ? '运行中' : '未运行') : '关闭'),
      chip(s.emergency_active ? 'bad' : 'ok', 'alert', '应急出口', s.emergency_active ? '已启用' : '未触发')
    );

    // stat tiles
    const eg = s.egresses || [];
    const healthy = eg.filter((e) => e.healthy).length;
    const groups = s.groups || [];
    const fb = groups.filter((g) => g.fallback_active || g.emergency).length;
    const lc = s.list_counts || {};
    const listTotal = Object.values(lc).reduce((a, b) => a + (Number(b) || 0), 0);
    const tile = (cls, ic, label, val, unit, sub) => h('div', { class: 'stat' },
      h('div', { class: 'stat-ic ' + cls }, icon(ic)),
      h('div', null, h('div', { class: 'stat-label', text: label }),
        h('div', { class: 'stat-val' }, val, unit ? h('small', { text: unit }) : null),
        sub ? h('div', { class: 'stat-sub', text: sub }) : null));
    $('#statTiles').replaceChildren(
      tile(healthy === eg.length && eg.length ? 'ok' : healthy ? 'warn' : 'bad', 'logo', '健康出口', String(healthy), '/ ' + eg.length, eg.length - healthy ? (eg.length - healthy) + ' 条链路异常' : '全部链路正常'),
      tile(fb ? 'warn' : 'ok', 'route', '策略组选路', String(groups.length - fb), '/ ' + groups.length + ' 主线', fb ? fb + ' 个组处于回落/应急' : '全部走首选出口'),
      tile('info', 'list', '运营商清单', fmtCompact(listTotal), '条', Object.keys(lc).length + ' 个集合'),
      tile(sb.running ? 'ok' : '', 'box', '代理节点', fmtNum(s.proxy_nodes || sb.node_count || 0), '个', sb.running ? 'sing-box 运行中' : 'sing-box 未启动'),
      tile(dns.enabled ? 'info' : '', 'server', 'DNS 解析', dns.enabled ? fmtCompact(dns.queries) : '—', dns.enabled ? '次' : '', dns.enabled ? fmtNum(dns.injected_elements) + ' 条集合注入' : 'dns_router 未启用')
    );

    renderEgresses(s);
    renderGroups(s);
    renderServices(s);
    renderDDNS(s);
    renderMaintCounts(s);
  }

  function renderEgresses(s) {
    const eg = s.egresses || [];
    const box = $('#egressCards');
    if (!eg.length) { box.replaceChildren(h('div', { class: 'card empty-state' }, h('div', { text: '未配置出口健康检查' }))); return; }
    $('#egressSummary').textContent = eg.filter((e) => e.healthy).length + ' / ' + eg.length + ' 在线';
    box.replaceChildren(...eg.map((e) => {
      const st = STATE[e.state] || STATE.unknown;
      const ip = egIP(s, e.egress_id);
      const total = (e.successes || 0) + (e.failures || 0);
      const okPct = total ? (e.successes / total) * 100 : 0;
      const rec = parseTime(e.recover_after);
      return h('div', { class: 'egress st-' + (e.state || 'unknown') },
        h('div', { class: 'eg-top' },
          h('div', null, h('div', { class: 'eg-name', text: egName(e.egress_id) }), h('div', { class: 'eg-id', text: e.egress_id })),
          h('span', { class: 'pill sm ' + st.c }, h('i', { class: 'dot' }), st.t)),
        h('div', { class: 'eg-ip' + (ip ? '' : ' none'), text: ip || (e.link_up ? '未获取公网 IP' : '链路未连接') }),
        h('dl', { class: 'kv' },
          h('dt', { text: '接口 / 设备' }), h('dd', { text: (e.interface || '—') + ' / ' + (e.device || '—'), title: e.device || '' }),
          h('dt', { text: '物理链路' }), h('dd', { text: e.link_up ? 'UP' : 'DOWN' }),
          h('dt', { text: '探测目标' }), h('dd', { text: e.last_target || '—' }),
          h('dt', { text: '最近探测' }), h('dd', { text: ago(e.last_probe_at) }),
          h('dt', { text: '成功 / 失败' }), h('dd', { text: fmtNum(e.successes) + ' / ' + fmtNum(e.failures) }),
          rec && rec > Date.now() ? [h('dt', { text: '下次恢复判定' }), h('dd', { text: ago(e.recover_after) })] : null),
        h('div', { class: 'probe-bar', title: '探测成功率 ' + okPct.toFixed(1) + '%' },
          h('i', { style: 'width:' + okPct + '%;background:var(--ok)' }),
          h('i', { style: 'width:' + (total ? 100 - okPct : 0) + '%;background:var(--bad)' })),
        e.last_error ? h('div', { class: 'eg-err' }, icon('alert'), h('span', { text: e.last_error })) : null);
    }));
  }

  function renderGroups(s) {
    const groups = s.groups || [];
    const box = $('#groupFlows');
    if (!groups.length) { box.replaceChildren(h('div', { class: 'empty-state', text: '未配置策略组' })); return; }
    const egMap = {};
    (s.egresses || []).forEach((e) => { egMap[e.egress_id] = e; });
    box.replaceChildren(...groups.map((g) => {
      const tone = g.emergency ? 'bad' : g.fallback_active ? 'warn' : 'ok';
      const label = g.emergency ? '应急' : g.fallback_active ? '回落' : '主线';
      const switched = g.active_member && g.active_member !== g.primary_member;
      const active = g.active_member || '';
      const ip = egIP(s, active);
      return h('div', { class: 'flow ' + tone },
        h('div', { class: 'flow-group' }, h('div', { class: 'fg-name', text: g.id }), h('div', { class: 'fg-sub', text: GROUP_NAMES[g.id] || '策略组' })),
        h('div', { class: 'flow-path' },
          switched ? h('span', { class: 'flow-node strike', title: '首选出口不可用' }, egName(g.primary_member)) : null,
          h('div', { class: 'flow-line' }),
          h('span', { class: 'flow-arrow' }, icon('arrow'))),
        h('div', { class: 'flow-dest' },
          h('span', { class: 'fd-dot' }),
          h('div', null, h('div', { class: 'fd-name', text: active ? egName(active) : '无可用出口' }),
            h('div', { class: 'fd-id', text: active ? active + (ip ? ' · ' + ip : '') : '—' }))),
        h('div', { class: 'flow-meta' },
          h('span', { class: 'pill sm ' + tone }, label + (switched ? '：首选 ' + egName(g.primary_member) : '')),
          h('span', { class: 'tag', text: 'table ' + g.table + ' / 0x' + Number(g.mark || 0).toString(16) })));
    }));
  }

  function renderServices(s) {
    const sb = s.singbox || {};
    const dns = s.dns_router || {};
    const ms = (l, v, bad) => h('div', { class: 'ms' }, h('div', { class: 'ms-l', text: l }), h('div', { class: 'ms-v' + (bad ? ' bad' : ''), text: v }));
    const known = { running: 1, node_count: 1, last_error: 1 };
    const sbExtra = Object.keys(sb).filter((k) => !known[k] && (typeof sb[k] !== 'object' || sb[k] === null))
      .map((k) => ms(k, String(sb[k])));
    $('#serviceCards').replaceChildren(
      h('div', { class: 'card' },
        h('div', { class: 'svc-head' }, h('div', { class: 'stat-ic ' + (sb.running ? 'ok' : '') }, icon('box')), h('h3', { text: 'sing-box 代理' }),
          h('span', { class: 'pill sm ' + (sb.running ? 'ok' : 'mute') }, h('i', { class: 'dot' }), sb.running ? '运行中' : '未启动')),
        h('div', { class: 'mini-stats' }, ms('节点数', fmtNum(sb.node_count ?? s.proxy_nodes ?? 0)), ms('进程状态', sb.running ? '运行中' : '未启动'), ms('最近错误', sb.last_error ? '有' : '无', !!sb.last_error), sbExtra),
        !sb.running && !sb.last_error ? h('div', { class: 'muted small', style: 'margin-top:10px', text: '未配置或尚未同步机场订阅；可在“维护与配置”中同步机场订阅后启动' }) : null,
        sb.last_error ? h('div', { class: 'eg-err' }, icon('alert'), h('span', { text: sb.last_error })) : null),
      h('div', { class: 'card' },
        h('div', { class: 'svc-head' }, h('div', { class: 'stat-ic ' + (dns.running ? 'ok' : '') }, icon('server')), h('h3', { text: 'DNS 分流路由' }),
          h('span', { class: 'pill sm ' + (!dns.enabled ? 'mute' : dns.running ? 'ok' : 'warn') }, h('i', { class: 'dot' }), !dns.enabled ? '关闭' : dns.running ? '运行中' : '未运行')),
        h('div', { class: 'mini-stats' },
          ms('总解析', fmtCompact(dns.queries)), ms('国内 / 远端', fmtCompact(dns.domestic_queries) + ' / ' + fmtCompact(dns.remote_queries)),
          ms('集合注入', fmtCompact(dns.injected_elements)), ms('活跃绑定', fmtNum(dns.active_bindings)),
          ms('冲突规避', fmtNum(dns.conflicts_avoided)), ms('nft / 上游失败', fmtNum(dns.nft_failures) + ' / ' + fmtNum(dns.upstream_failures), (dns.nft_failures || 0) + (dns.upstream_failures || 0) > 0)),
        h('div', { class: 'muted small', style: 'margin-top:10px' }, '监听 ', h('code', { text: dns.listen || '—' }), dns.per_source_binding ? ' · 按源绑定' : ''))
    );
  }

  function renderDDNS(s) {
    const rows = s.ddns || [];
    const body = $('#ddnsBody');
    if (!rows.length) { body.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 6, text: '未配置智能 DDNS 记录' }))); return; }
    body.replaceChildren(...rows.map((d) => h('tr', null,
      h('td', null, h('b', { class: 'mono', text: d.rr || '@' })),
      h('td', null, h('span', { class: 'tag', text: d.line || 'default' })),
      h('td', { text: egName(d.primary_egress) }),
      h('td', null, egName(d.active_egress), ' ', d.fallback_active ? h('span', { class: 'pill sm warn', text: '备用' }) : h('span', { class: 'pill sm ok', text: '主线' })),
      h('td', { class: 'mono', text: d.current_ip || '—' }),
      h('td', null, d.last_error
        ? h('span', { class: 'err-text' }, icon('alert'), h('span', { text: d.last_error }))
        : h('span', { class: 'muted small', text: d.last_synced_at ? ago(d.last_synced_at) : '尚未同步' })))));
  }

  function markDDNSDirty() { state.ddnsDirty = true; }

  function ddnsEgressList() {
    const cfgEgs = (state.ddnsCfg && state.ddnsCfg.available_egresses) || [];
    if (cfgEgs.length) return cfgEgs;
    return ((state.status && state.status.egresses) || []).map((e) => ({
      id: e.egress_id, interface: e.interface, device: e.device, ip: egIP(state.status || {}, e.egress_id)
    }));
  }

  function applyDDNSConfigToForm(cfg) {
    cfg = cfg || {};
    state.ddnsCfg = cfg;
    state.ddnsLoaded = true;
    state.ddnsDirty = false;
    $('#ddnsEnabled').checked = !!cfg.enabled;
    $('#ddnsProvider').value = cfg.provider || 'alidns';
    $('#ddnsDomain').value = cfg.domain || '';
    $('#ddnsTTL').value = cfg.ttl || 600;
    $('#ddnsInterval').value = cfg.sync_interval_seconds || 30;

    const akIn = $('#ddnsAK');
    const skIn = $('#ddnsSK');
    akIn.value = '';
    skIn.value = '';
    skIn.type = 'password';
    setIcon($('#ddnsSKToggle svg'), 'eye');

    const akBadge = $('#ddnsAKBadge');
    akBadge.className = 'pill sm ' + (cfg.access_key_id_set ? 'ok' : 'mute');
    akBadge.textContent = cfg.access_key_id_set ? ('已配置 ' + (cfg.access_key_id_hint || '')) : '未配置';
    akIn.placeholder = cfg.access_key_id_set
      ? '留空保留当前 (' + (cfg.access_key_id_hint || '已保存') + ')，或粘贴新 Key 覆盖'
      : '粘贴 RAM AccessKey ID（例如 LTAI5t...）';

    const skBadge = $('#ddnsSKBadge');
    skBadge.className = 'pill sm ' + (cfg.access_key_secret_set ? 'ok' : 'mute');
    skBadge.textContent = cfg.access_key_secret_set ? ('已配置 ' + (cfg.access_key_secret_hint || '')) : '未配置';
    skIn.placeholder = cfg.access_key_secret_set
      ? '留空保留当前 (' + (cfg.access_key_secret_hint || '已保存') + ')，或粘贴新 Secret 覆盖'
      : '粘贴 RAM AccessKey Secret';

    state.ddnsRecords = (cfg.records || []).map((r) => ({
      rr: r.rr || '',
      line: r.line || '',
      egress: r.egress || '',
      fallback_egresses: Array.isArray(r.fallback_egresses) ? r.fallback_egresses.slice() : []
    }));
    renderDDNSRecords();
  }

  async function loadDDNSConfig(force) {
    if (!force && state.ddnsDirty) return;
    const run = async () => {
      try {
        const cfg = await api('GET', '/api/v1/ddns/config');
        if (!force && state.ddnsDirty) return;
        applyDDNSConfigToForm(cfg);
        if (force) toast('ok', '已加载最新 DDNS 配置');
      } catch (e) {
        if (force) toast('bad', '读取 DDNS 配置失败', e.message);
      }
    };
    if (force) return withBusy($('#ddnsReloadBtn'), run);
    return run();
  }

  function renderDDNSRecords() {
    const body = $('#ddnsRecList');
    const rows = state.ddnsRecords;
    if (!rows.length) {
      body.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 5, text: '暂无解析记录，可点击上方“按出口自动填充”或“添加记录”' })));
      return;
    }
    const egs = ddnsEgressList();
    const egLabel = (e) => {
      const ip = egIP(state.status || {}, e.id) || e.ip || '';
      const base = EGRESS_NAMES[e.id] ? (EGRESS_NAMES[e.id] + ' (' + e.id + ')') : e.id;
      return ip ? base + ' · ' + ip : base;
    };

    body.replaceChildren(...rows.map((rec, idx) => {
      if (!rec.egress && egs.length) rec.egress = egs[0].id;
      const optList = egs.map((e) => h('option', { value: e.id, text: egLabel(e) }));
      if (rec.egress && !egs.some((e) => e.id === rec.egress)) {
        optList.unshift(h('option', { value: rec.egress, text: rec.egress }));
      }
      const egSel = h('select', {
        'aria-label': '主出口',
        onchange: (ev) => {
          rec.egress = ev.target.value;
          rec.fallback_egresses = (rec.fallback_egresses || []).filter((id) => id !== rec.egress);
          markDDNSDirty();
          renderDDNSRecords();
        }
      }, optList);
      egSel.value = rec.egress || '';

      const fbList = egs.filter((e) => e.id !== rec.egress);
      const fbCell = fbList.length
        ? h('div', { class: 'fb-chips' }, fbList.map((e) => {
          const order = (rec.fallback_egresses || []).indexOf(e.id);
          return h('button', {
            type: 'button',
            class: 'fb-chip' + (order >= 0 ? ' on' : ''),
            title: order >= 0 ? '点击取消备选' : '点击按顺序加入备选',
            onclick: () => {
              const arr = (rec.fallback_egresses = rec.fallback_egresses || []);
              const pos = arr.indexOf(e.id);
              if (pos >= 0) arr.splice(pos, 1);
              else arr.push(e.id);
              markDDNSDirty();
              renderDDNSRecords();
            }
          }, order >= 0 ? h('span', { class: 'ord', text: String(order + 1) }) : null, egName(e.id));
        }))
        : h('span', { class: 'muted small', text: '无其他出口' });

      return h('tr', null,
        h('td', null, h('input', {
          class: 'mono',
          value: rec.rr,
          placeholder: '@ 或 home',
          spellcheck: 'false',
          oninput: (ev) => { rec.rr = ev.target.value; markDDNSDirty(); }
        })),
        h('td', null, h('input', {
          class: 'mono',
          value: rec.line,
          list: 'ddnsLineList',
          placeholder: 'default',
          spellcheck: 'false',
          oninput: (ev) => { rec.line = ev.target.value; markDDNSDirty(); }
        })),
        h('td', null, egSel),
        h('td', null, fbCell),
        h('td', null, h('button', {
          type: 'button',
          class: 'icon-btn sm',
          title: '删除此记录',
          'aria-label': '删除此记录',
          onclick: () => {
            state.ddnsRecords.splice(idx, 1);
            markDDNSDirty();
            renderDDNSRecords();
          }
        }, icon('x', 'sm'))));
    }));
  }

  function addDDNSRecord() {
    const egs = ddnsEgressList();
    const wan = egs.filter((e) => !e.type || e.type === 'physical_wan' || e.type === 'vlan_wan');
    const pool = wan.length ? wan : egs;
    const defEg = pool.length ? pool[0].id : '';
    const line = state.ddnsRecords.length ? '' : 'default';
    state.ddnsRecords.push({
      rr: (state.ddnsRecords[0] && state.ddnsRecords[0].rr) || '@',
      line,
      egress: defEg,
      fallback_egresses: pool.slice(1).map((e) => e.id)
    });
    markDDNSDirty();
    renderDDNSRecords();
  }

  function autoFillDDNSRecords() {
    const egs = ddnsEgressList();
    if (!egs.length) { toast('bad', '暂无可用出口', '请先确认引擎配置中已定义 egresses'); return; }
    const wan = egs.filter((e) => !e.type || e.type === 'physical_wan' || e.type === 'vlan_wan');
    const pool = wan.length ? wan : egs;
    const rr = (state.ddnsRecords[0] && state.ddnsRecords[0].rr && state.ddnsRecords[0].rr.trim()) || '@';
    const fallbackLine = { wan_ct: 'telecom', wan_cu: 'unicom', wan_cmcc: 'mobile' };
    const next = [];
    const seenLine = {};
    for (const e of pool) {
      const ln = e.ddns_line || fallbackLine[e.id] || '';
      if (!ln || seenLine[ln]) continue;
      seenLine[ln] = true;
      next.push({
        rr,
        line: ln,
        egress: e.id,
        fallback_egresses: pool.filter((x) => x.id !== e.id).map((x) => x.id)
      });
    }
    if (!seenLine.default && pool.length) {
      next.push({
        rr,
        line: 'default',
        egress: pool[0].id,
        fallback_egresses: pool.slice(1).map((x) => x.id)
      });
    }
    state.ddnsRecords = next;
    markDDNSDirty();
    renderDDNSRecords();
    toast('info', '已按出口生成 ' + next.length + ' 条记录', '请填写主域名与密钥后保存');
  }

  async function saveDDNSConfig(syncNow) {
    const enabled = $('#ddnsEnabled').checked;
    const provider = $('#ddnsProvider').value || 'alidns';
    const domain = ($('#ddnsDomain').value || '').trim();
    const ttl = parseInt($('#ddnsTTL').value, 10) || 600;
    const syncInterval = parseInt($('#ddnsInterval').value, 10) || 30;
    const ak = ($('#ddnsAK').value || '').trim();
    const sk = ($('#ddnsSK').value || '').trim();
    const records = state.ddnsRecords.map((r) => ({
      rr: (r.rr || '').trim(),
      line: (r.line || '').trim(),
      egress: (r.egress || '').trim(),
      fallback_egresses: (r.fallback_egresses || []).filter((id) => id && id !== (r.egress || '').trim())
    }));

    if (enabled) {
      if (!domain) { toast('bad', '请填写主域名', '例如 example.com'); $('#ddnsDomain').focus(); return; }
      if (ttl < 1 || ttl > 86400) { toast('bad', 'TTL 范围为 1..86400 秒'); $('#ddnsTTL').focus(); return; }
      if (syncInterval < 5) { toast('bad', '同步周期不能小于 5 秒'); $('#ddnsInterval').focus(); return; }
      if (!ak && !(state.ddnsCfg && state.ddnsCfg.access_key_id_set)) {
        toast('bad', '请粘贴 AccessKey ID', '首次启用需要填写阿里云 AccessKey ID'); $('#ddnsAK').focus(); return;
      }
      if (!sk && !(state.ddnsCfg && state.ddnsCfg.access_key_secret_set)) {
        toast('bad', '请粘贴 AccessKey Secret', '首次启用需要填写阿里云 AccessKey Secret'); $('#ddnsSK').focus(); return;
      }
      if (!records.length) {
        toast('bad', '请至少添加一条解析记录', '可点击“按出口自动填充”快速生成'); return;
      }
      const seen = {};
      for (const r of records) {
        if (!r.rr || !r.line || !r.egress) {
          toast('bad', '解析记录填写不完整', '每条记录的主机记录 (RR)、解析线路和主出口均不能为空'); return;
        }
        const key = r.rr + '|' + r.line;
        if (seen[key]) {
          toast('bad', '存在重复的解析记录', key + ' 重复'); return;
        }
        seen[key] = true;
      }
    }

    const payload = {
      enabled,
      provider,
      domain,
      ttl,
      sync_interval_seconds: syncInterval,
      access_key_id: ak,
      access_key_secret: sk,
      records,
      sync_now: !!syncNow && enabled
    };
    const btns = [$('#ddnsSaveSyncBtn'), $('#ddnsSaveOnlyBtn')];
    await withBusy(btns, async () => {
      try {
        const r = await api('PUT', '/api/v1/ddns/config', payload, 60000);
        if (r && r.config) applyDDNSConfigToForm(r.config);
        if (r && r.status) { state.status = r.status; renderStatus(); }
        if (r && r.sync_error) {
          toast('bad', '配置已保存，但同步失败', r.sync_error);
          logOp(false, '保存并同步 DDNS', '配置已保存，同步失败：' + r.sync_error);
        } else {
          const title = syncNow && enabled ? '配置已保存并完成同步' : 'DDNS 配置已保存并生效';
          toast('ok', title, domain || (enabled ? '已启用' : '已停用'));
          logOp(true, syncNow && enabled ? '保存并同步 DDNS' : '保存 DDNS 配置', domain || (enabled ? '已启用' : '已停用'));
        }
      } catch (e) {
        toast('bad', '保存 DDNS 配置失败', e.message);
        logOp(false, '保存 DDNS 配置', e.message);
      }
    });
    refresh(true);
  }

  function renderMaintCounts(s) {
    const ms = (l, v) => h('div', { class: 'ms' }, h('div', { class: 'ms-l', text: l }), h('div', { class: 'ms-v', text: v }));
    const lc = s.list_counts || {};
    const keys = Object.keys(lc).sort();
    $('#listCounts').replaceChildren(...(keys.length ? keys.map((k) => ms((LIST_NAMES[k] || k) + ' · ' + k, fmtNum(lc[k]))) : [h('div', { class: 'muted small', text: '暂无清单' })]));
    const gc = s.geo_counts || {};
    const gk = Object.keys(gc).sort();
    const shown = gk.slice(0, 11).map((k) => ms(k, fmtNum(gc[k])));
    if (gk.length > 11) shown.push(ms('其余 ' + (gk.length - 11) + ' 项', fmtNum(gk.slice(11).reduce((a, k) => a + (gc[k] || 0), 0))));
    shown.push(ms('代理节点', fmtNum(s.proxy_nodes || 0)));
    $('#geoCounts').replaceChildren(...(gk.length ? shown : [ms('GeoIP 数据集', '未加载'), ms('代理节点', fmtNum(s.proxy_nodes || 0))]));
    // import kind options (preserve selection)
    const sel = $('#importKind');
    const cur = sel.value;
    const want = ['backup'].concat(keys);
    const have = $$('option', sel).map((o) => o.value);
    if (want.join() !== have.join()) {
      sel.replaceChildren(h('option', { value: 'backup', text: '备份包 (.tar.gz)' }), ...keys.map((k) => h('option', { value: k, text: (LIST_NAMES[k] || k) + ' (' + k + ')' })));
      if (want.includes(cur)) sel.value = cur;
    }
  }

  // ---------------------------------------------------------------- render: counters
  function sparkline(vals) {
    const W = 110, H = 28;
    const svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('class', 'spark'); svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H); svg.setAttribute('preserveAspectRatio', 'none');
    if (!vals || vals.length < 2) return svg;
    const max = Math.max(...vals, 2048); // floor avoids full-height spikes for a few bytes/s
    const step = W / (vals.length - 1);
    const pts = vals.map((v, i) => [i * step, H - 2 - (v / max) * (H - 4)]);
    const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    const area = document.createElementNS(SVGNS, 'path');
    area.setAttribute('class', 'area'); area.setAttribute('d', line + ' L' + W + ' ' + H + ' L0 ' + H + ' Z');
    const ln = document.createElementNS(SVGNS, 'path');
    ln.setAttribute('class', 'line'); ln.setAttribute('d', line);
    svg.append(area, ln);
    return svg;
  }

  function renderCounters() {
    const map = state.counters;
    const body = $('#ctrBody');
    if (!map) {
      body.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 6, text: state.counterErr ? '读取计数失败：' + state.counterErr : '加载中…' })));
      return;
    }
    const ids = Object.keys(map);
    let totB = 0, totP = 0, totR = 0;
    ids.forEach((k) => { totB += map[k].bytes || 0; totP += map[k].packets || 0; totR += state.rates[k] || 0; });
    const hot = ids.reduce((a, k) => ((state.rates[k] || 0) > (state.rates[a] || 0) ? k : a), ids[0]);
    const tile = (cls, ic, label, val, sub, extra) => h('div', { class: 'stat' + (extra ? ' wide' : '') },
      h('div', { class: 'stat-ic ' + cls }, icon(ic)),
      h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-val', text: val }), sub ? h('div', { class: 'stat-sub', text: sub }) : null),
      extra || null);
    $('#trafficTiles').replaceChildren(
      tile('', 'chart', '当前总速率', fmtRate(totR), state.interval ? '每 ' + state.interval / 1000 + 's 采样' : '自动刷新已暂停', sparkline(state.totalHist)),
      tile('info', 'download', '累计字节', fmtBytes(totB), ids.length + ' 条策略'),
      tile('info', 'list', '累计数据包', fmtCompact(totP), fmtNum(totP) + ' pkts'),
      tile(hot && state.rates[hot] > 0 ? 'ok' : '', 'zap', '最活跃策略', hot && state.rates[hot] > 0 ? hot : '—', hot && state.rates[hot] > 0 ? fmtRate(state.rates[hot]) : '暂无流量'));

    const q = ($('#ctrFilter').value || '').trim().toLowerCase();
    const sortBy = $('#ctrSort').value;
    const list = ids.filter((k) => !q || k.toLowerCase().includes(q));
    list.sort((a, b) => {
      if (sortBy === 'name') return a.localeCompare(b);
      if (sortBy === 'rate') return (state.rates[b] || 0) - (state.rates[a] || 0) || a.localeCompare(b);
      if (sortBy === 'packets') return (map[b].packets || 0) - (map[a].packets || 0) || a.localeCompare(b);
      return (map[b].bytes || 0) - (map[a].bytes || 0) || a.localeCompare(b);
    });
    if (!list.length) {
      body.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 6, text: ids.length ? '没有匹配的策略' : '暂无规则计数（引擎未运行或 nft 表不存在）' })));
      return;
    }
    body.replaceChildren(...list.map((k) => {
      const c = map[k];
      const pct = totB ? (c.bytes / totB) * 100 : 0;
      const r = state.rates[k];
      return h('tr', null,
        h('td', null, h('span', { class: 'mono', style: 'font-weight:600', text: k })),
        h('td', { class: 'num', text: fmtNum(c.packets) }),
        h('td', { class: 'num', text: fmtBytes(c.bytes), title: fmtNum(c.bytes) + ' B' }),
        h('td', null, h('div', { class: 'share' }, h('div', { class: 'share-bar' }, h('i', { style: 'width:' + pct.toFixed(2) + '%' })), h('span', { text: pct.toFixed(1) + '%' }))),
        h('td', { class: 'num' + (r > 0 ? ' rate-hot' : ''), text: r == null ? '…' : fmtRate(r) }),
        h('td', null, sparkline(state.history[k])));
    }));
  }

  // ---------------------------------------------------------------- WireGuard flows
  const WG_MODES = {
    'ctnetlink+proc': '内核 ctnetlink 事件流 + conntrack 同步',
    proc: 'conntrack 轮询采集',
    memory: '内存模式',
    idle: '未启动'
  };

  function wgFlowURL() {
    const eg = $('#wgEgressSel') ? $('#wgEgressSel').value : '';
    const p = new URLSearchParams({ limit: '1000' });
    if (eg) p.set('egress', eg);
    return '/api/v1/wg/flows?' + p.toString();
  }

  function ingestWG(data) {
    state.wgErr = '';
    state.wgData = data || null;
    const sum = (data && data.summary) || {};
    const rate = (Number(sum.tx_rate_bps) || 0) + (Number(sum.rx_rate_bps) || 0);
    state.wgRateHist.push(rate);
    if (state.wgRateHist.length > 40) state.wgRateHist.shift();
  }

  async function refreshWG() {
    try {
      const data = await api('GET', wgFlowURL());
      ingestWG(data);
    } catch (e) {
      state.wgErr = e.message;
    }
    renderWG();
  }

  function setWGTab(tab) {
    state.wgTab = tab;
    $$('#wgTabSeg button').forEach((b) => b.classList.toggle('on', b.dataset.wgtab === tab));
    $('#wgFlowsWrap').hidden = tab !== 'flows';
    $('#wgSrcWrap').hidden = tab !== 'src';
    $('#wgDstWrap').hidden = tab !== 'dst';
    renderWG();
  }

  function filterByWGIP(ip) {
    if (!ip) return;
    $('#wgSearch').value = ip;
    if (state.wgTab !== 'flows') setWGTab('flows');
    else renderWG();
  }

  function filteredWGFlows() {
    const d = state.wgData;
    const raw = (d && d.flows) || [];
    const eg = $('#wgEgressSel').value;
    const st = $('#wgStateSel').value;
    const pr = $('#wgProtoSel').value;
    const q = ($('#wgSearch').value || '').trim().toLowerCase();
    const sortBy = $('#wgSortSel').value;

    const list = raw.filter((f) => {
      if (eg && f.egress_id !== eg) return false;
      if (st === 'active' && !f.active) return false;
      if (st === 'closed' && f.active) return false;
      if (pr && String(f.proto || '').toLowerCase() !== pr) return false;
      if (q) {
        const hay = [f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto, f.egress_id, f.state].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list.sort((a, b) => {
      const ta = (a.tx_bytes || 0) + (a.rx_bytes || 0);
      const tb = (b.tx_bytes || 0) + (b.rx_bytes || 0);
      if (sortBy === 'total') return tb - ta || (b.id || 0) - (a.id || 0);
      if (sortBy === 'tx') return (b.tx_bytes || 0) - (a.tx_bytes || 0) || (b.id || 0) - (a.id || 0);
      if (sortBy === 'rx') return (b.rx_bytes || 0) - (a.rx_bytes || 0) || (b.id || 0) - (a.id || 0);
      if (!!a.active !== !!b.active) return a.active ? -1 : 1;
      const dt = (parseTime(b.last_seen)?.getTime() || 0) - (parseTime(a.last_seen)?.getTime() || 0);
      return dt || (b.id || 0) - (a.id || 0);
    });
    return list;
  }

  function renderWGRankTable(tbody, rows, emptyMsg) {
    if (!rows.length) {
      tbody.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 6, text: emptyMsg })));
      return;
    }
    const maxTot = rows.reduce((m, r) => Math.max(m, r.total_bytes || 0), 0);
    const sumTot = rows.reduce((s, r) => s + (r.total_bytes || 0), 0);
    tbody.replaceChildren(...rows.map((r) => {
      const pct = sumTot ? ((r.total_bytes || 0) / sumTot) * 100 : 0;
      const barPct = maxTot ? ((r.total_bytes || 0) / maxTot) * 100 : 0;
      return h('tr', null,
        h('td', null, h('button', { type: 'button', class: 'ip-link mono', title: '点击筛选该 IP 的请求明细', text: r.ip, onclick: () => filterByWGIP(r.ip) })),
        h('td', { class: 'num', text: fmtNum(r.active_flows || 0) + ' / ' + fmtNum(r.flows || 0) }),
        h('td', { class: 'num tx', text: fmtBytes(r.tx_bytes) }),
        h('td', { class: 'num rx', text: fmtBytes(r.rx_bytes) }),
        h('td', { class: 'num', text: fmtBytes(r.total_bytes) }),
        h('td', null, h('div', { class: 'share' }, h('div', { class: 'share-bar' }, h('i', { style: 'width:' + barPct.toFixed(2) + '%' })), h('span', { text: pct.toFixed(1) + '%' }))));
    }));
  }

  function renderWG() {
    const d = state.wgData;
    const fBody = $('#wgFlowsBody');
    if (!d) {
      const msg = state.wgErr ? '加载失败：' + state.wgErr : '加载中…';
      fBody.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 9, text: msg })));
      $('#wgSrcBody').replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 6, text: msg })));
      $('#wgDstBody').replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 6, text: msg })));
      return;
    }

    const sum = d.summary || {};
    const txRate = Number(sum.tx_rate_bps) || 0;
    const rxRate = Number(sum.rx_rate_bps) || 0;
    const todayTot = (sum.today_tx_bytes || 0) + (sum.today_rx_bytes || 0);
    const monthTot = (sum.month_tx_bytes || 0) + (sum.month_rx_bytes || 0);
    const tile = (cls, ic, label, val, sub, extra) => h('div', { class: 'stat' + (extra ? ' wide' : '') },
      h('div', { class: 'stat-ic ' + cls }, icon(ic)),
      h('div', { style: 'flex:1;min-width:0' }, h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-val', text: val }), sub ? h('div', { class: 'stat-sub', text: sub }) : null),
      extra || null);
    $('#wgTiles').replaceChildren(
      tile(txRate + rxRate > 0 ? 'ok' : '', 'chart', 'WG 实时速率', fmtRate(txRate + rxRate), '↑ ' + fmtRate(txRate) + ' · ↓ ' + fmtRate(rxRate), sparkline(state.wgRateHist)),
      tile('info', 'upload', '今日已计费', fmtBytes(todayTot), '↑ ' + fmtBytes(sum.today_tx_bytes) + ' · ↓ ' + fmtBytes(sum.today_rx_bytes)),
      tile('info', 'download', '本月已计费', fmtBytes(monthTot), '↑ ' + fmtBytes(sum.month_tx_bytes) + ' · ↓ ' + fmtBytes(sum.month_rx_bytes)),
      tile(sum.active_flows ? 'ok' : '', 'shield', '活跃 / 累计连接', fmtNum(sum.active_flows) + ' / ' + fmtCompact(sum.total_flows), '当前明细缓存 ' + fmtNum(sum.recorded_flows) + ' 条')
    );

    const modeTxt = WG_MODES[d.mode] || d.mode || '未知';
    $('#wgModeInfo').textContent = d.enabled
      ? modeTxt + (d.track_mask ? ' · 追踪标记 ' + d.track_mask : '')
      : '未配置 type: wireguard 出口通道';

    // Sync channel select while preserving current selection
    const egs = d.egresses || [];
    const sel = $('#wgEgressSel');
    const curSel = sel.value;
    const wantIds = [''].concat(egs.map((e) => e.egress_id));
    const haveIds = $$('option', sel).map((o) => o.value);
    if (wantIds.join() !== haveIds.join()) {
      sel.replaceChildren(
        h('option', { value: '', text: '全部 WG 通道' }),
        ...egs.map((e) => h('option', { value: e.egress_id, text: e.egress_id + (e.device && e.device !== e.egress_id ? ' (' + e.device + ')' : '') }))
      );
      if (wantIds.includes(curSel)) sel.value = curSel;
    }

    const cards = $('#wgEgressCards');
    if (!egs.length) {
      cards.replaceChildren(h('div', { class: 'card empty-state' }, h('div', { text: '未检测到 WireGuard 出口' }), h('div', { class: 'muted small', text: '可在 policy.yaml 的 egresses 中配置 type: wireguard 通道' })));
    } else {
      cards.replaceChildren(...egs.map((e) => {
        const selected = sel.value === e.egress_id;
        const todayB = (e.today_tx_bytes || 0) + (e.today_rx_bytes || 0);
        const monthB = (e.month_tx_bytes || 0) + (e.month_rx_bytes || 0);
        const totalB = (e.total_tx_bytes || 0) + (e.total_rx_bytes || 0);
        const rateB = (e.tx_rate_bps || 0) + (e.rx_rate_bps || 0);
        return h('div', { class: 'egress ' + (e.active_flows > 0 ? 'st-healthy' : 'st-unknown') + (selected ? ' is-selected' : '') },
          h('div', { class: 'eg-top' },
            h('div', null, h('div', { class: 'eg-name', text: e.egress_id }), h('div', { class: 'eg-id', text: (e.device || '—') + (e.tunnel_ip ? ' · ' + e.tunnel_ip : '') })),
            h('span', { class: 'pill sm ' + (e.active_flows > 0 ? 'ok' : 'mute') }, h('i', { class: 'dot' }), (e.active_flows || 0) + ' 条活跃')),
          h('div', { class: 'eg-ip', text: fmtBytes(todayB) }, h('span', { class: 'muted small', style: 'font-weight:500;margin-left:8px', text: '今日用量' })),
          h('dl', { class: 'kv' },
            h('dt', { text: '实时速率' }), h('dd', { text: fmtRate(rateB) + ' (↑' + fmtRate(e.tx_rate_bps) + ' / ↓' + fmtRate(e.rx_rate_bps) + ')' }),
            h('dt', { text: '今日上传 / 下载' }), h('dd', { text: fmtBytes(e.today_tx_bytes) + ' / ' + fmtBytes(e.today_rx_bytes) }),
            h('dt', { text: '本月累计' }), h('dd', { text: fmtBytes(monthB) + ' (' + fmtCompact(e.month_flows) + ' 条)' }),
            h('dt', { text: '历史总计' }), h('dd', { text: fmtBytes(totalB) + ' (' + fmtCompact(e.total_flows) + ' 条)' }),
            h('dt', { text: '统计起点' }), h('dd', { text: e.reset_at ? ago(e.reset_at) : '—' })),
          h('div', { class: 'btn-row' },
            h('button', {
              type: 'button', class: 'btn sm' + (selected ? ' primary' : ''),
              text: selected ? '显示全部通道' : '仅看此通道',
              onclick: () => { sel.value = selected ? '' : e.egress_id; refreshWG(); }
            })));
      }));
    }

    if (state.wgTab === 'src') {
      renderWGRankTable($('#wgSrcBody'), d.top_sources || [], '暂无源 IP 流量记录');
      return;
    }
    if (state.wgTab === 'dst') {
      renderWGRankTable($('#wgDstBody'), d.top_dests || [], '暂无目的 IP 流量记录');
      return;
    }

    const flows = filteredWGFlows();
    if (!flows.length) {
      fBody.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 9, text: (d.flows && d.flows.length) ? '没有符合筛选条件的连接' : '暂无经过 WireGuard 出口的请求记录' })));
      return;
    }
    fBody.replaceChildren(...flows.map((f) => {
      const firstD = parseTime(f.first_seen);
      const lastD = parseTime(f.last_seen);
      const tot = (f.tx_bytes || 0) + (f.rx_bytes || 0);
      const stLabel = f.active ? (f.state || '活跃') : '已结束';
      const fmtAddr = (ip, port) => [
        h('button', { type: 'button', class: 'ip-link mono', title: '点击筛选 ' + ip, text: ip, onclick: () => filterByWGIP(ip) }),
        port ? h('span', { class: 'muted mono', text: ':' + port }) : null
      ];
      return h('tr', null,
        h('td', { class: 'mono', title: (firstD ? '首次 ' + clock(firstD) : '') + (lastD ? ' · 最后 ' + clock(lastD) : ''), text: lastD ? clock(lastD) : (firstD ? clock(firstD) : '—') }),
        h('td', null, h('span', { class: 'pill sm ' + (f.active ? 'ok' : 'mute') }, f.active ? h('i', { class: 'dot' }) : null, stLabel)),
        h('td', null, h('span', { class: 'tag', text: f.egress_id || '—' })),
        h('td', null, h('span', { class: 'tag', text: String(f.proto || '').toUpperCase() })),
        h('td', null, fmtAddr(f.src_ip, f.src_port)),
        h('td', null, fmtAddr(f.dst_ip, f.dst_port)),
        h('td', { class: 'num tx', text: fmtBytes(f.tx_bytes), title: fmtNum(f.tx_packets) + ' pkts' }),
        h('td', { class: 'num rx', text: fmtBytes(f.rx_bytes), title: fmtNum(f.rx_packets) + ' pkts' }),
        h('td', { class: 'num', text: fmtBytes(tot) }));
    }));
  }

  function exportWGCSV() {
    const flows = filteredWGFlows();
    if (!flows.length) { toast('info', '没有可导出的记录'); return; }
    const esc = (v) => {
      const s = String(v == null ? '' : v);
      return /[,"\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const lines = ['首次时间,最后活跃,状态,出口,设备,协议,源IP,源端口,目的IP,目的端口,上传字节,下载字节,总字节,连接状态'];
    for (const f of flows) {
      lines.push([
        f.first_seen || '', f.last_seen || '', f.active ? '活跃' : '已结束',
        f.egress_id || '', f.device || '', f.proto || '',
        f.src_ip || '', f.src_port || 0, f.dst_ip || '', f.dst_port || 0,
        f.tx_bytes || 0, f.rx_bytes || 0, (f.tx_bytes || 0) + (f.rx_bytes || 0), f.state || ''
      ].map(esc).join(','));
    }
    const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'wg-flows-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast('ok', '已导出 CSV', '共 ' + flows.length + ' 条记录');
  }

  async function clearWG(resetUsage) {
    const eg = $('#wgEgressSel').value || '';
    if (resetUsage) {
      const scope = eg ? '通道 ' + eg : '全部 WireGuard 通道';
      const ok = await confirmDlg({
        title: '重置 WireGuard 计费统计？',
        body: '将清零「' + scope + '」的今日、本月及历史总计量字节数（并写入磁盘），当前明细历史也会同步清理。活跃连接之后产生的新流量会重新开始累加。',
        ok: '确认重置',
        tone: 'bad'
      });
      if (!ok) return;
    }
    const btn = resetUsage ? $('#wgResetUsageBtn') : $('#wgClearBtn');
    await withBusy(btn, async () => {
      try {
        const data = await api('POST', '/api/v1/wg/flows/clear', { reset_usage: !!resetUsage, egress_id: eg });
        ingestWG(data);
        renderWG();
        const msg = resetUsage ? '计量计数器已重置' : '历史明细已清空（保留活跃连接）';
        toast('ok', msg);
        logOp(true, resetUsage ? '重置 WG 计量' : '清空 WG 明细', eg || '全部通道');
      } catch (e) {
        toast('bad', '操作失败', e.message);
      }
    });
  }

  // ---------------------------------------------------------------- domain rules
  function cleanDomainToken(raw) {
    let s = String(raw || '').trim();
    if (!s) return '';
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    s = s.split(/[/?#]/)[0];
    const at = s.lastIndexOf('@');
    if (at >= 0) s = s.slice(at + 1);
    const col = s.indexOf(':');
    if (col >= 0) s = s.slice(0, col);
    s = s.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').toLowerCase().trim();
    return s;
  }

  function parseDomainInputList(raw) {
    const tokens = String(raw || '').split(/[\s,;]+/).map(cleanDomainToken).filter(Boolean);
    const seen = {};
    const out = [];
    for (const d of tokens) {
      if (!seen[d]) { seen[d] = true; out.push(d); }
    }
    return out;
  }

  function markDomainDirty() { state.domDirty = true; }

  function domainGroupOptions() {
    const groups = (state.domCfg && state.domCfg.egress_groups) || [];
    if (groups.length) return groups;
    return ((state.status && state.status.groups) || []).map((g) => ({
      id: g.id, active_member: g.active_member, primary_member: g.primary_member, members: []
    }));
  }

  function formatGroupOptionLabel(g) {
    const name = GROUP_NAMES[g.id] || g.id;
    const act = g.active_member || g.primary_member || '';
    const extra = act ? (' -> ' + egName(act)) : '';
    return name + ' (' + g.id + ')' + extra;
  }

  function syncDomainAddGroups() {
    const sel = $('#domAddGroup');
    if (!sel) return;
    const prev = sel.value;
    const groups = domainGroupOptions();
    sel.replaceChildren(...groups.map((g) => h('option', { value: g.id, text: formatGroupOptionLabel(g) })));
    if (prev && groups.some((g) => g.id === prev)) sel.value = prev;
    else if (groups.some((g) => g.id === 'ct_chain')) sel.value = 'ct_chain';
    else if (groups.length) sel.value = groups[0].id;
  }

  function renderDomainBanner(cfg) {
    const dns = (state.status && state.status.dns_router) || {};
    const enabled = (cfg && cfg.dns_router_enabled) || !!dns.enabled;
    const running = !!dns.running;
    const splitOn = (cfg && cfg.cn_ip_split) || !!dns.cn_ip_split;

    const badge = $('#domDnsBadge');
    badge.className = 'pill sm ' + (!enabled ? 'bad' : running ? 'ok' : 'warn');
    badge.textContent = !enabled ? 'dns_router 未启用' : running ? 'dns_router 运行中' : 'dns_router 未运行';

    const splitBadge = $('#domSplitBadge');
    splitBadge.hidden = !enabled || !splitOn;
    splitBadge.className = 'pill sm info';
    splitBadge.textContent = '中国 IP 智能分流已开启';

    $('#domDnsWarn').hidden = enabled;
  }

  function buildDomainLiveCell(rule) {
    const ips = Array.isArray(rule.resolved_ips) ? rule.resolved_ips : [];
    const c = (state.counters && rule.id && state.counters[rule.id]) || null;
    const ipBox = ips.length
      ? h('div', { class: 'dom-ips' }, ips.slice(0, 6).map((ip) => h('span', { class: 'tag mono', text: ip })),
        ips.length > 6 ? h('span', { class: 'muted small', text: '+' + (ips.length - 6) }) : null)
      : h('div', { class: 'muted small', text: rule.enabled ? '尚未解析 / 缓存未命中' : '规则已停用' });
    const ctrText = c ? (fmtNum(c.packets) + ' 包 · ' + fmtBytes(c.bytes)) : '0 包 · 0 B';
    return h('div', { class: 'dom-live', 'data-rid': rule.id || '' }, ipBox, h('div', { class: 'muted small mono', text: ctrText }));
  }

  function updateDomainLiveCells(cfg) {
    if (cfg) {
      if (!state.domCfg) state.domCfg = cfg;
      else {
        state.domCfg.dns_router_enabled = cfg.dns_router_enabled;
        state.domCfg.cn_ip_split = cfg.cn_ip_split;
        state.domCfg.egress_groups = cfg.egress_groups || state.domCfg.egress_groups;
      }
      renderDomainBanner(state.domCfg);
    }
    const ipMap = {};
    ((cfg && cfg.rules) || []).forEach((r) => { if (r.id) ipMap[r.id] = r.resolved_ips || []; });
    const liveNodes = $$('.dom-live');
    state.domRules.forEach((r) => {
      if (r.id && ipMap[r.id]) r.resolved_ips = ipMap[r.id];
      const cell = r.id ? liveNodes.find((el) => el.dataset.rid === r.id) : null;
      if (cell && cell.parentNode) cell.replaceWith(buildDomainLiveCell(r));
    });
  }

  function renderDomainRules() {
    const body = $('#domRulesList');
    const rows = state.domRules;
    $('#domRuleCount').textContent = rows.length + ' 条' + (state.domDirty ? ' · 未保存' : '');
    if (!rows.length) {
      body.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 8, text: '暂无手动域名分流规则，可在上方快速添加' })));
      return;
    }
    const groups = domainGroupOptions();
    body.replaceChildren(...rows.map((rule, idx) => {
      const sw = h('label', { class: 'switch compact', title: rule.enabled ? '已启用' : '已停用' },
        h('input', {
          type: 'checkbox',
          checked: !!rule.enabled,
          onchange: (ev) => { rule.enabled = ev.target.checked; markDomainDirty(); $('#domRuleCount').textContent = rows.length + ' 条 · 未保存'; }
        }),
        h('span', { class: 'switch-track' }));

      const domIn = h('input', {
        class: 'mono',
        value: (rule.domains || []).join(', '),
        placeholder: 'www.10000api.net',
        spellcheck: 'false',
        oninput: (ev) => {
          rule.domainsText = ev.target.value;
          rule.domains = parseDomainInputList(ev.target.value);
          markDomainDirty();
          $('#domRuleCount').textContent = rows.length + ' 条 · 未保存';
        }
      });

      const matchSel = h('select', {
        'aria-label': '匹配方式',
        onchange: (ev) => { rule.match_type = ev.target.value; markDomainDirty(); }
      },
      h('option', { value: 'suffix', text: '后缀匹配' }),
      h('option', { value: 'exact', text: '精确匹配' }));
      matchSel.value = rule.match_type === 'exact' ? 'exact' : 'suffix';

      const dnsSel = h('select', {
        'aria-label': 'DNS 解析策略',
        onchange: (ev) => { rule.dns_upstream = ev.target.value; markDomainDirty(); }
      },
      h('option', { value: 'remote', text: '海外 DNS (防污染)' }),
      h('option', { value: 'auto', text: '自动随出口' }),
      h('option', { value: 'domestic', text: '国内 DNS' }));
      dnsSel.value = ['remote', 'domestic', 'auto'].includes(rule.dns_upstream) ? rule.dns_upstream : 'auto';

      const grpOpts = groups.map((g) => h('option', { value: g.id, text: formatGroupOptionLabel(g) }));
      if (rule.egress_group && !groups.some((g) => g.id === rule.egress_group)) {
        grpOpts.unshift(h('option', { value: rule.egress_group, text: rule.egress_group }));
      }
      const grpSel = h('select', {
        'aria-label': '实际出口线路',
        onchange: (ev) => { rule.egress_group = ev.target.value; markDomainDirty(); }
      }, grpOpts);
      grpSel.value = rule.egress_group || (groups[0] ? groups[0].id : '');

      const prioIn = h('input', {
        type: 'number',
        class: 'mono',
        min: 1,
        max: 999,
        value: rule.priority || (110 + idx),
        oninput: (ev) => { rule.priority = parseInt(ev.target.value, 10) || 0; markDomainDirty(); }
      });

      return h('tr', null,
        h('td', null, sw),
        h('td', null, domIn),
        h('td', null, matchSel),
        h('td', null, dnsSel),
        h('td', null, grpSel),
        h('td', null, prioIn),
        h('td', null, buildDomainLiveCell(rule)),
        h('td', null, h('button', {
          type: 'button',
          class: 'icon-btn sm',
          title: '删除此规则',
          'aria-label': '删除此规则',
          onclick: () => {
            state.domRules.splice(idx, 1);
            markDomainDirty();
            renderDomainRules();
          }
        }, icon('x', 'sm'))));
    }));
  }

  function applyDomainRulesConfig(cfg) {
    cfg = cfg || {};
    state.domCfg = cfg;
    state.domLoaded = true;
    state.domDirty = false;
    state.domRules = (cfg.rules || []).map((r) => ({
      id: r.id || '',
      enabled: r.enabled !== false,
      priority: r.priority || 110,
      match_type: r.match_type === 'exact' ? 'exact' : 'suffix',
      domains: Array.isArray(r.domains) ? r.domains.slice() : [],
      exclude: Array.isArray(r.exclude) ? r.exclude.slice() : [],
      dns_upstream: r.dns_upstream || 'auto',
      egress_group: r.egress_group || '',
      source_scopes: Array.isArray(r.source_scopes) ? r.source_scopes.slice() : [],
      resolved_ips: Array.isArray(r.resolved_ips) ? r.resolved_ips.slice() : []
    }));
    renderDomainBanner(cfg);
    syncDomainAddGroups();
    renderDomainRules();
  }

  async function loadDomainRules(force) {
    if (!force && state.domDirty) return;
    const run = async () => {
      try {
        const cfg = await api('GET', '/api/v1/domain-rules');
        if (!force && state.domDirty) return;
        applyDomainRulesConfig(cfg);
        if (force) toast('ok', '已加载最新域名分流规则');
      } catch (e) {
        if (force) toast('bad', '读取域名分流规则失败', e.message);
      }
    };
    if (force) return withBusy([$('#domReloadBtn'), $('#domDiscardBtn')], run);
    return run();
  }

  function addDomainRuleFromForm(ev) {
    if (ev) ev.preventDefault();
    const raw = $('#domAddInput').value;
    const domains = parseDomainInputList(raw);
    if (!domains.length) {
      toast('bad', '请输入至少一个有效域名', '例如 www.10000api.net');
      $('#domAddInput').focus();
      return;
    }
    const maxPrio = state.domRules.reduce((m, r) => Math.max(m, Number(r.priority) || 0), 109);
    const prio = parseInt($('#domAddPriority').value, 10) || (maxPrio + 1);
    const matchType = $('#domAddMatch').value === 'exact' ? 'exact' : 'suffix';
    const dnsUp = $('#domAddDNS').value || 'remote';
    const group = $('#domAddGroup').value || 'ct_chain';
    state.domRules.push({
      id: '',
      enabled: true,
      priority: prio,
      match_type: matchType,
      domains,
      exclude: [],
      dns_upstream: dnsUp,
      egress_group: group,
      source_scopes: [],
      resolved_ips: []
    });
    $('#domAddInput').value = '';
    $('#domAddPriority').value = String(Math.min(999, prio + 1));
    markDomainDirty();
    renderDomainRules();
    toast('info', '已加入规则表', '请点击“保存并立即生效”写入配置并预热解析');
  }

  function applyDomainPreset(key) {
    const map = {
      remote_ct: { dns: 'remote', group: 'ct_chain' },
      remote_cu: { dns: 'remote', group: 'cu_chain' },
      remote_foreign: { dns: 'remote', group: 'foreign_chain' }
    };
    const p = map[key];
    if (!p) return;
    $('#domAddDNS').value = p.dns;
    const grpSel = $('#domAddGroup');
    if (Array.from(grpSel.options).some((o) => o.value === p.group)) grpSel.value = p.group;
    $('#domAddInput').focus();
  }

  async function saveDomainRules(ev) {
    if (ev) ev.preventDefault();
    const payloadRules = [];
    for (let i = 0; i < state.domRules.length; i++) {
      const r = state.domRules[i];
      const domains = r.domainsText !== undefined ? parseDomainInputList(r.domainsText) : (r.domains || []).map(cleanDomainToken).filter(Boolean);
      if (!domains.length) {
        toast('bad', '第 ' + (i + 1) + ' 行域名为空', '请填写有效域名或删除该行');
        return;
      }
      if (!r.egress_group) {
        toast('bad', '第 ' + (i + 1) + ' 行未选择出口线路');
        return;
      }
      payloadRules.push({
        id: r.id || '',
        enabled: !!r.enabled,
        priority: parseInt(r.priority, 10) || (110 + i),
        match_type: r.match_type === 'exact' ? 'exact' : 'suffix',
        domains,
        exclude: Array.isArray(r.exclude) ? r.exclude : [],
        dns_upstream: r.dns_upstream || 'auto',
        egress_group: r.egress_group,
        source_scopes: Array.isArray(r.source_scopes) ? r.source_scopes : []
      });
    }
    const btns = [$('#domSaveBtn'), $('#domSaveTopBtn')];
    await withBusy(btns, async () => {
      try {
        const res = await api('PUT', '/api/v1/domain-rules', { rules: payloadRules }, 60000);
        if (res && res.config) applyDomainRulesConfig(res.config);
        if (res && res.status) { state.status = res.status; renderStatus(); }
        toast('ok', '域名分流规则已保存并生效', '共 ' + payloadRules.length + ' 条规则，已预热 DNS 注入');
        logOp(true, '保存域名分流规则', payloadRules.map((x) => x.domains.join(',') + ' -> ' + x.egress_group + ' (' + x.dns_upstream + ')').join('；') || '清空规则');
      } catch (e) {
        toast('bad', '保存域名分流规则失败', e.message);
        logOp(false, '保存域名分流规则', e.message);
      }
    });
    refresh(true);
  }

  // ---------------------------------------------------------------- auth & v6map
  function renderAuth() {
    const a = state.auth;
    const badge = $('#authBadge');
    const btn = $('#authBtn');
    if (!a.enabled) {
      badge.hidden = true;
      btn.hidden = true;
      return;
    }
    badge.hidden = false;
    btn.hidden = false;
    if (a.authenticated) {
      badge.className = 'pill sm ok auth-pill';
      badge.lastElementChild.textContent = (a.username || 'root') + ' · LuCI 会话';
      btn.textContent = '退出';
      btn.className = 'btn sm ghost';
    } else {
      badge.className = 'pill sm warn auth-pill';
      badge.lastElementChild.textContent = '未登录（只读）';
      btn.textContent = '登录';
      btn.className = 'btn sm primary';
    }
  }

  async function checkAuthStatus() {
    try {
      const r = await api('GET', '/api/v1/auth/status');
      state.auth = {
        enabled: !!r.auth_enabled,
        authenticated: !!r.authenticated,
        username: r.username || '',
        acl: Array.isArray(r.acl) ? r.acl : []
      };
    } catch (e) {
      state.auth = { enabled: false, authenticated: false, username: '', acl: [] };
    }
    renderAuth();
  }

  function openLoginDlg() {
    const dlg = $('#loginDlg');
    if (!dlg || dlg.open) return;
    $('#loginErr').hidden = true;
    $('#loginErr').textContent = '';
    if (!$('#loginUser').value) $('#loginUser').value = 'root';
    $('#loginPass').value = '';
    if (typeof dlg.showModal === 'function') dlg.showModal();
    setTimeout(() => $('#loginPass').focus(), 20);
  }

  async function submitLogin(ev) {
    ev.preventDefault();
    const user = $('#loginUser').value.trim() || 'root';
    const pass = $('#loginPass').value;
    const errEl = $('#loginErr');
    if (!pass) {
      errEl.textContent = '请输入密码';
      errEl.hidden = false;
      return;
    }
    errEl.hidden = true;
    await withBusy($('#loginSubmitBtn'), async () => {
      try {
        const r = await api('POST', '/api/v1/auth/login', { username: user, password: pass }, 10000);
        state.auth = {
          enabled: true,
          authenticated: true,
          username: r.username || user,
          acl: Array.isArray(r.acl) ? r.acl : []
        };
        renderAuth();
        $('#loginDlg').close();
        toast('ok', '登录成功', '已建立 LuCI 会话（' + state.auth.username + '）');
        logOp(true, 'LuCI 会话登录', state.auth.username);
        refresh(true);
      } catch (e) {
        errEl.textContent = e.message || '登录失败';
        errEl.hidden = false;
      }
    });
  }

  async function doLogout() {
    try {
      await api('POST', '/api/v1/auth/logout', {});
    } catch (e) { /* ignore */ }
    state.auth.authenticated = false;
    state.auth.username = '';
    state.auth.acl = [];
    renderAuth();
    toast('info', '已退出登录', '当前处于只读模式');
  }

  function isValidIPv4(ip) {
    const parts = (ip || '').trim().split('.');
    if (parts.length !== 4) return false;
    for (let i = 0; i < 4; i++) {
      if (!/^\d+$/.test(parts[i])) return false;
      const n = parseInt(parts[i], 10);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }
  function isUsableVirtualIPv4(ip) {
    if (!isValidIPv4(ip)) return false;
    const first = parseInt(ip.trim().split('.')[0], 10);
    return first !== 0 && first !== 127 && first < 224;
  }
  function isValidCIDR4(cidr) {
    const parts = (cidr || '').trim().split('/');
    if (parts.length !== 2 || !isValidIPv4(parts[0]) || !/^\d+$/.test(parts[1])) return false;
    const p = parseInt(parts[1], 10);
    return p >= 0 && p <= 32;
  }
  function isValidIPv6(ip) {
    ip = (ip || '').trim();
    if (!/^[0-9a-fA-F:]+$/.test(ip) || ip.indexOf(':') < 0 || ip.indexOf(':::') >= 0) return false;
    const dbl = ip.split('::');
    if (dbl.length > 2) return false;
    const groups = (s) => s === '' ? [] : s.split(':');
    const all = groups(dbl[0]).concat(dbl.length === 2 ? groups(dbl[1]) : []);
    for (let i = 0; i < all.length; i++) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(all[i])) return false;
    }
    return dbl.length === 1 ? all.length === 8 : all.length <= 7;
  }
  function ipv6Unusable(ip) {
    const first = ip.trim().split(':')[0];
    const n = first === '' ? 0 : parseInt(first, 16);
    if ((n & 0xffc0) === 0xfe80) return '不能使用链路本地地址 (fe80::/10)';
    if ((n & 0xff00) === 0xff00) return '不能使用组播地址 (ff00::/8)';
    if (/^[0:]+1?$/.test(ip.trim())) return '不能使用未指定或回环地址';
    return null;
  }

  function v6StatusPill(st) {
    const map = {
      running: { t: '运行中', c: 'ok' },
      pending: { t: '待应用', c: 'warn' },
      disabled: { t: '已停用', c: 'mute' },
      dep_missing: { t: '依赖缺失', c: 'bad' },
      error: { t: '配置失败', c: 'bad' }
    };
    const x = map[st] || { t: st || '未知', c: 'mute' };
    return h('span', { class: 'pill sm ' + x.c, text: x.t });
  }

  function fmtUnix(ts) {
    if (!ts) return '未检测';
    const d = new Date(ts * 1000);
    return isNaN(d) ? '未检测' : d.toLocaleString('zh-CN');
  }

  function renderV6Map() {
    const d = state.v6map;
    if (!d) return;
    const sv = d.saved_version || '1';
    const av = d.applied_version ? ('v' + d.applied_version) : '未应用';
    $('#v6mapVerBadge').textContent = '保存 v' + sv + ' / 已应用 ' + av;
    const pBadge = $('#v6mapPendingBadge');
    pBadge.hidden = false;
    if (d.pending_apply) {
      pBadge.className = 'pill sm warn';
      pBadge.textContent = '有待应用的更改';
    } else {
      pBadge.className = 'pill sm ok';
      pBadge.textContent = '已生效';
    }

    const depsOk = !!(d.deps && d.deps.ok);
    $('#v6mapDepsChip').className = 'chip ' + (depsOk ? 'ok' : 'bad');
    $('#v6mapDepsText').textContent = depsOk
      ? 'Jool SIIT 就绪'
      : ('缺失：' + ((d.deps && d.deps.missing) || []).join(', '));

    const wan6Ok = !!(d.wan6 && d.wan6.ok);
    $('#v6mapWan6Chip').className = 'chip ' + (wan6Ok ? 'ok' : 'bad');
    $('#v6mapWan6Text').textContent = wan6Ok
      ? (d.wan6.iface + ' (' + d.wan6.device + ' / ' + d.wan6.address + ') · ULA Masquerade')
      : ((d.wan6 && d.wan6.error) || '未就绪');

    const errBar = $('#v6mapErrBar');
    if (d.last_error) {
      errBar.hidden = false;
      $('#v6mapErrText').textContent = '最近错误：' + d.last_error;
    } else {
      errBar.hidden = true;
    }

    const list = d.mappings || [];
    $('#v6mapCount').textContent = list.length + ' 条';
    const tbody = $('#v6mapList');
    if (!list.length) {
      tbody.replaceChildren(h('tr', null, h('td', { class: 'empty', colspan: 10, text: '暂无地址映射记录，点击“新建映射”添加' })));
      return;
    }

    tbody.replaceChildren(...list.map((m) => {
      const cb = h('input', { type: 'checkbox' });
      cb.checked = !!m.enabled;
      cb.addEventListener('change', () => toggleV6Map(m, cb.checked, cb));

      let diagNode;
      if (m.error) {
        diagNode = h('div', { class: 'err-text' }, icon('alert', 'sm'), h('span', { text: m.error }));
      } else if (m.diag) {
        const parts = [];
        if (m.diag.ipv4_check) parts.push('IPv4: ' + m.diag.ipv4_check.note);
        if (m.diag.ipv6_check) parts.push('IPv6: ' + m.diag.ipv6_check.note);
        if (m.diag.tcp_check) parts.push('TCP/' + m.diag.tcp_check.port + ': ' + m.diag.tcp_check.note);
        diagNode = h('div', { class: 'small' },
          h('div', { text: parts.join(' | ') }),
          h('div', { class: 'muted', text: '检测于 ' + fmtUnix(m.diag.checked_at) }));
      } else {
        diagNode = h('span', { class: 'muted small', text: '未检测' });
      }

      const copyBtn = h('button', {
        type: 'button', class: 'btn sm ghost', title: '复制目标 IPv6',
        onclick: () => {
          if (navigator.clipboard) navigator.clipboard.writeText(m.ipv6);
          toast('info', '已复制目标 IPv6', m.ipv6);
        }
      }, icon('copy', 'sm'));

      return h('tr', null,
        h('td', null,
          h('label', { class: 'switch compact' }, cb, h('span', { class: 'switch-track' })),
          h('div', { class: 'muted', style: 'font-size:11px;margin-top:4px', text: m.enabled ? '期望启用' : '期望停用' })),
        h('td', null, h('strong', { text: m.name }), h('div', { class: 'mono muted', style: 'font-size:11px', text: m.id })),
        h('td', null, h('code', { text: m.ipv4 })),
        h('td', null, h('div', { class: 'v6-code-row' }, h('code', { text: m.ipv6 }), copyBtn)),
        h('td', null, h('span', { class: 'tag', text: m.ingress })),
        h('td', null, h('div', { class: 'mono small', text: (m.sources || []).join('\n') })),
        h('td', null,
          h('div', { class: 'small', text: m.all_ports ? 'TCP / UDP 全端口' : (m.protocols || 'tcp udp') }),
          h('div', { class: 'muted', style: 'font-size:11px', text: 'ICMP Echo: ' + (m.icmp_echo ? '允许' : '禁用') })),
        h('td', null, v6StatusPill(m.run_status)),
        h('td', null, diagNode),
        h('td', null, h('div', { class: 'v6map-ops' },
          h('button', { type: 'button', class: 'btn sm', text: '编辑', onclick: () => openV6MapEdit(m) }),
          h('button', { type: 'button', class: 'btn sm', text: '诊断', onclick: () => openV6MapDiag(m) }),
          h('button', { type: 'button', class: 'btn sm danger', text: '删除', onclick: (e) => deleteV6Map(m, e.currentTarget) }))));
    }));
  }

  async function loadV6Map(force) {
    const run = async () => {
      try {
        const d = await api('GET', '/api/v1/v6map/status');
        state.v6map = d;
        state.v6mapLoaded = true;
        renderV6Map();
        if (force) toast('ok', '已刷新地址映射状态');
      } catch (e) {
        if (force) toast('bad', '加载地址映射失败', e.message);
      }
    };
    if (force) return withBusy($('#v6mapReloadBtn'), run);
    return run();
  }

  function openV6MapEdit(m) {
    const isNew = !m;
    state.v6mapEditId = isNew ? null : m.id;
    $('#v6mapEditTitle').textContent = isNew ? '新建映射' : ('编辑映射：' + m.name);
    $('#v6mId').value = isNew ? ('map_' + Math.floor(Date.now() / 1000)) : m.id;
    $('#v6mId').disabled = !isNew;
    $('#v6mName').value = m ? (m.name || '') : '';
    $('#v6mIPv4').value = m ? (m.ipv4 || '') : '';
    $('#v6mIPv6').value = m ? (m.ipv6 || '') : '';
    $('#v6mSources').value = m && m.sources ? m.sources.join('\n') : '192.168.15.0/24\n192.168.159.0/24';
    $('#v6mEnabled').checked = !!(m && m.enabled);
    $('#v6mAllPorts').checked = !m || !!m.all_ports;
    $('#v6mIcmp').checked = !m || !!m.icmp_echo;

    const ifSel = $('#v6mIngress');
    const ifaces = (state.v6map && state.v6map.interfaces) || [{ interface: 'lan', l3_device: 'br-lan' }, { interface: 'core_link', l3_device: '10g-2' }];
    ifSel.replaceChildren(...ifaces.filter((x) => x.interface && x.interface !== 'loopback').map((x) =>
      h('option', { value: x.interface, text: x.interface + (x.l3_device ? ' (' + x.l3_device + ')' : '') })));
    ifSel.value = (m && m.ingress) || 'lan';

    $('#v6mErr').hidden = true;
    $('#v6mErr').textContent = '';
    $('#v6mapEditDlg').showModal();
  }

  async function submitV6MapEdit(ev) {
    ev.preventDefault();
    const errEl = $('#v6mErr');
    const showErr = (msg) => { errEl.textContent = msg; errEl.hidden = false; };
    const id = $('#v6mId').value.trim();
    const name = $('#v6mName').value.trim();
    const ipv4 = $('#v6mIPv4').value.trim();
    const ipv6 = $('#v6mIPv6').value.trim();
    const srcs = $('#v6mSources').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    const isNew = !state.v6mapEditId;

    if (!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(id)) return showErr('配置 ID 须以字母开头，仅含字母/数字/下划线');
    if (isNew && state.v6map && (state.v6map.mappings || []).some((x) => x.id === id)) return showErr('配置 ID 已存在：' + id);
    if (!name) return showErr('名称不能为空');
    if (!isUsableVirtualIPv4(ipv4)) return showErr('虚拟 IPv4 不可用：须为有效单播地址（不能为 0/8、127/8 或 224+）');
    if (!isValidIPv6(ipv6)) return showErr('目标 IPv6 格式无效');
    const v6bad = ipv6Unusable(ipv6);
    if (v6bad) return showErr('目标 IPv6 不可用：' + v6bad);
    if (!srcs.length || !srcs.every(isValidCIDR4)) return showErr('允许来源网段必须为有效的 IPv4 CIDR');

    errEl.hidden = true;
    await withBusy($('#v6mSaveBtn'), async () => {
      try {
        const res = await api('POST', '/api/v1/v6map/mappings', {
          id,
          enabled: $('#v6mEnabled').checked,
          name,
          ipv4,
          ipv6,
          ingress: $('#v6mIngress').value,
          sources: srcs,
          all_ports: $('#v6mAllPorts').checked,
          icmp_echo: $('#v6mIcmp').checked,
          expected_version: state.v6map ? state.v6map.saved_version : '1'
        });
        if (res && res.status) state.v6map = res.status;
        $('#v6mapEditDlg').close();
        renderV6Map();
        toast('info', '已保存映射配置（待应用）', '点击“应用配置”使更改生效');
        logOp(true, isNew ? '新建地址映射' : '编辑地址映射', name + ' (' + ipv4 + ' → ' + ipv6 + ')');
      } catch (e) {
        showErr(e.message);
      }
    });
  }

  async function toggleV6Map(m, want, cb) {
    if (!want) {
      const ok = await confirmDlg({
        title: '停用映射“' + m.name + '”？',
        body: '停用并应用后将移除该虚拟 IPv4 与映射规则，正在进行的会话会被断开。',
        ok: '保存为停用', tone: 'bad'
      });
      if (!ok) { cb.checked = true; return; }
    }
    cb.disabled = true;
    try {
      const res = await api('POST', '/api/v1/v6map/mappings/toggle', {
        id: m.id, enabled: want, expected_version: state.v6map ? state.v6map.saved_version : '1'
      });
      if (res && res.status) state.v6map = res.status;
      renderV6Map();
      toast('info', want ? '已标记为启用（待应用）' : '已标记为停用（待应用）');
    } catch (e) {
      cb.checked = !want;
      toast('bad', '切换状态失败', e.message);
    } finally {
      cb.disabled = false;
    }
  }

  async function deleteV6Map(m, btn) {
    const ok = await confirmDlg({
      title: '删除映射“' + m.name + '”？',
      body: '删除后需点击“应用配置”才会从系统规则中清理，现有连接将被断开。',
      ok: '删除', tone: 'bad'
    });
    if (!ok) return;
    await withBusy(btn, async () => {
      try {
        const res = await api('POST', '/api/v1/v6map/mappings/delete', {
          id: m.id, expected_version: state.v6map ? state.v6map.saved_version : '1'
        });
        if (res && res.status) state.v6map = res.status;
        renderV6Map();
        toast('ok', '已删除映射（待应用）', m.name);
        logOp(true, '删除地址映射', m.name + ' (' + m.ipv4 + ')');
      } catch (e) {
        toast('bad', '删除失败', e.message);
      }
    });
  }

  async function applyV6Map(btn) {
    await withBusy(btn, async () => {
      try {
        const res = await api('POST', '/api/v1/v6map/apply', {
          expected_version: state.v6map ? state.v6map.saved_version : '1'
        }, 30000);
        state.v6map = res;
        renderV6Map();
        if (res.last_error) {
          toast('bad', '应用失败并已回滚', res.last_error);
          logOp(false, '应用地址映射', res.last_error);
        } else {
          toast('ok', '地址映射配置已生效', '版本 v' + (res.applied_version || res.saved_version));
          logOp(true, '应用地址映射', '版本 v' + (res.applied_version || res.saved_version));
        }
      } catch (e) {
        toast('bad', '应用地址映射失败', e.message);
        logOp(false, '应用地址映射', e.message);
      }
    });
  }

  function openV6MapDiag(m) {
    state.v6mapDiagId = m.id;
    $('#v6mapDiagTitle').textContent = '诊断：' + m.name + ' (' + m.ipv4 + ')';
    $('#v6dOut').textContent = '点击“开始检测”执行 IPv4 占用线索、IPv6 路由与 TCP 端口探测（5 秒频率限制）。';
    $('#v6mapDiagDlg').showModal();
  }

  async function runV6MapDiag(ev) {
    ev.preventDefault();
    const id = state.v6mapDiagId;
    const port = $('#v6dPort').value.trim();
    const out = $('#v6dOut');
    if (port !== '' && (!/^\d+$/.test(port) || +port < 1 || +port > 65535)) {
      out.textContent = 'TCP 端口须为 1–65535 的整数，或留空。';
      return;
    }
    out.textContent = '正在检测...';
    await withBusy($('#v6dRunBtn'), async () => {
      try {
        const res = await api('POST', '/api/v1/v6map/diagnose', { id, port }, 20000);
        const lines = [
          '检测时间：' + fmtUnix(res.checked_at) + (res.rate_limited ? '（命中 5 秒缓存）' : ''),
          '依赖状态：' + (res.deps && res.deps.ok ? '就绪' : ('缺失 ' + ((res.deps && res.deps.missing) || []).join(', '))),
          'IPv4 检查：' + (res.ipv4_check ? res.ipv4_check.note : '-'),
          'IPv6 检查：' + (res.ipv6_check ? res.ipv6_check.note : '-'),
          '回程方案：' + (res.return_path || '-')
        ];
        if (res.tcp_check) lines.push('TCP ' + res.tcp_check.port + '：' + res.tcp_check.note);
        out.textContent = lines.join('\n');
        loadV6Map(false);
      } catch (e) {
        out.textContent = '检测失败：' + e.message;
      }
    });
  }

  // ---------------------------------------------------------------- explain
  const PRESETS = [
    { label: '国内 · 阿里 DNS', q: { protocol: 'udp', dest_port: 53, dest_ip: '223.5.5.5' } },
    { label: '国内 · HTTPS', q: { protocol: 'tcp', dest_port: 443, dest_ip: '114.114.114.114' } },
    { label: 'Google DNS', q: { protocol: 'udp', dest_port: 53, dest_ip: '8.8.8.8' } },
    { label: 'openai.com', q: { protocol: 'tcp', dest_port: 443, domain: 'openai.com' } },
    { label: '日本 · JP', q: { protocol: 'tcp', dest_port: 443, country: 'JP' } },
    { label: '美国 · US', q: { protocol: 'tcp', dest_port: 443, country: 'US' } },
    { label: '欧洲', q: { protocol: 'tcp', dest_port: 443, region: 'EUROPE' } }
  ];
  const NUM_FIELDS = ['source_port', 'dest_port', 'asn'];
  const ACTION_INFO = {
    route: { t: '按策略转发', ic: 'route' },
    block: { t: '阻断', ic: 'x' },
    main_fallback: { t: '回落主路由表', ic: 'info' },
    unmatched: { t: '未命中任何策略', ic: 'info' }
  };
  const TIER_NAMES = { primary: '主线', backup: '备份', airport_fallback: '机场回落', emergency: '应急' };

  function formQuery() {
    const f = $('#explainForm');
    const q = {};
    $$('input,select', f).forEach((el) => {
      const v = el.value.trim();
      if (!v) return;
      if (NUM_FIELDS.includes(el.name)) { const n = parseInt(v, 10); if (n > 0) q[el.name] = n; }
      else q[el.name] = el.name === 'country' ? v.toUpperCase() : v;
    });
    return q;
  }
  function fillForm(q, merge) {
    const f = $('#explainForm');
    $$('input,select', f).forEach((el) => {
      if (q[el.name] != null) el.value = q[el.name];
      else if (!merge || !['iifname', 'source_ip', 'source_mac'].includes(el.name)) el.value = '';
    });
  }

  async function runExplain(ev) {
    if (ev) ev.preventDefault();
    const q = formQuery();
    store('explainForm', q);
    await withBusy($('#explainBtn'), async () => {
      try {
        const r = await api('POST', '/api/v1/explain', q);
        renderExplain(r);
      } catch (e) {
        toast('bad', '诊断失败', e.message);
        $('#explainResult').replaceChildren(h('div', { class: 'card empty-state' }, icon('alert', 'xl'), h('div', { text: '诊断失败' }), h('div', { class: 'muted small', text: e.message })));
      }
    });
  }

  function renderExplain(r) {
    const a = ACTION_INFO[r.action] || { t: r.action || '未知', ic: 'info' };
    const tile = (l, v, mono) => h('div', { class: 'ms' }, h('div', { class: 'ms-l', text: l }), h('div', { class: 'ms-v' + (mono ? ' mono' : ''), style: 'font-size:14px;word-break:break-all', text: v == null || v === '' ? '—' : v }));
    const kids = [];
    let sub = r.matched_policy_id ? '命中策略 ' + r.matched_policy_id : (r.reason || '');
    if (r.selected_egress) sub += ' → ' + egName(r.selected_egress);

    const grid = h('div', { class: 'vgrid' },
      tile('命中策略', r.matched_policy_id, true),
      tile('出口组', r.egress_group, true),
      tile('选中出口', r.selected_egress ? egName(r.selected_egress) + (EGRESS_NAMES[r.selected_egress] ? ' · ' + r.selected_egress : '') : ''),
      tile('出口类型', r.selected_egress_type, true),
      tile('出口层级', r.selected_tier ? (TIER_NAMES[r.selected_tier] || r.selected_tier) : ''),
      tile('Offload', r.offload ? '可硬件/流表加速' : '否'),
      r.tproxy_port ? tile('TProxy 端口', String(r.tproxy_port), true) : null,
      r.dns_upstream_hint ? tile('DNS 上游提示', r.dns_upstream_hint, true) : null);
    kids.push(grid);

    if (r.failover_chain && r.failover_chain.length) {
      const chain = h('div', { class: 'chain' });
      r.failover_chain.forEach((id, i) => {
        if (i) chain.appendChild(h('span', { class: 'sep' }, icon('chevron')));
        chain.appendChild(h('span', { class: 'tag ' + (id === r.selected_egress ? 'ok' : ''), title: egName(id), text: id + (id === r.selected_egress ? ' ✓' : '') }));
      });
      kids.push(h('div', null, h('div', { class: 'sub-title', text: 'Failover 链路（按优先级）' }), chain));
    }
    if (r.blocked_airport_fallback) kids.push(h('div', { class: 'eg-err' }, icon('alert'), h('span', { text: '该策略组禁止回落到机场出口，因此流量被阻断' })));

    if (r.matched_dimensions && r.matched_dimensions.length) {
      kids.push(h('div', null, h('div', { class: 'sub-title', text: '命中维度' }),
        h('div', { class: 'chain' }, r.matched_dimensions.map((d) => h('span', { class: 'tag accent', text: d })))));
    }
    if (r.resolved_geo && (r.resolved_geo.country || r.resolved_geo.region || r.resolved_geo.asn || r.resolved_geo.carrier)) {
      const g = r.resolved_geo;
      kids.push(h('div', null, h('div', { class: 'sub-title', text: '目的地址解析' }),
        h('div', { class: 'chain' },
          g.country ? h('span', { class: 'tag', text: '国家 ' + g.country }) : null,
          g.region ? h('span', { class: 'tag', text: '大洲 ' + g.region }) : null,
          g.asn ? h('span', { class: 'tag', text: 'AS' + g.asn }) : null,
          g.carrier ? h('span', { class: 'tag', text: '运营商集合 ' + g.carrier }) : null)));
    }
    if (r.reason) kids.push(h('div', { class: 'reason', text: r.reason }));

    if (r.evaluated_policies && r.evaluated_policies.length) {
      kids.push(h('div', null, h('div', { class: 'sub-title', text: '策略评估过程（' + r.evaluated_policies.length + ' 条）' }),
        h('div', { class: 'table-wrap' }, h('table', { class: 'ptrace' }, h('tbody', null, r.evaluated_policies.map((p) =>
          h('tr', { class: p.matched ? 'hit' : '' },
            h('td', { class: 'pri', text: '#' + p.priority }),
            h('td', { class: 'pid' }, p.matched ? icon('check', 'sm') : null, ' ', p.policy_id),
            h('td', { class: 'why', text: p.reason || '' }))))))));
    }

    const raw = JSON.stringify(r, null, 2);
    const copyBtn = h('button', { class: 'btn sm', type: 'button', onclick: (e) => {
      e.preventDefault();
      (navigator.clipboard ? navigator.clipboard.writeText(raw) : Promise.reject(new Error('浏览器不支持（需 HTTPS）')))
        .then(() => toast('ok', '已复制 JSON'), (err) => toast('bad', '复制失败', err.message));
    } }, icon('copy', 'sm'), '复制');

    $('#explainResult').replaceChildren(h('div', { class: 'card verdict v-' + (r.action || 'unmatched') },
      h('div', { class: 'verdict-top' },
        h('div', { class: 'verdict-ic' }, icon(a.ic)),
        h('div', { style: 'min-width:0' }, h('div', { class: 'verdict-title', text: a.t }), h('div', { class: 'verdict-sub', text: sub }))),
      h('div', { class: 'verdict-body' }, kids),
      h('details', { class: 'raw' }, h('summary', null, icon('chevron', 'sm'), '原始 JSON'), h('div', { class: 'json-wrap' }, h('pre', { class: 'json', text: raw }), copyBtn))));
  }

  // ---------------------------------------------------------------- maint: import / yaml
  async function doImport() {
    const file = $('#importFile').files[0];
    const kind = $('#importKind').value;
    if (!file) return;
    const ok = await confirmDlg({ title: '导入清单？', body: '将用文件「' + file.name + '」覆盖' + (kind === 'backup' ? '备份包中包含的全部清单' : '清单 ' + kind) + '。数据会先经过严格校验。', ok: '导入' });
    if (!ok) return;
    await withBusy($('#importBtn'), async () => {
      try {
        const buf = await file.arrayBuffer();
        const r = await api('POST', '/api/v1/lists/import?kind=' + encodeURIComponent(kind), buf, 120000);
        const d = summarizeCounts(r.counts) || '完成';
        toast('ok', '导入成功', d); logOp(true, '导入清单 ' + kind, d);
        $('#importFile').value = ''; $('#importFileName').textContent = '选择文件…'; $('#importBtn').disabled = true;
      } catch (e) {
        toast('bad', '导入失败', e.message); logOp(false, '导入清单 ' + kind, e.message);
      }
    });
    $('#importBtn').disabled = !$('#importFile').files[0];
    refresh(true);
  }

  async function loadCurrentYaml(silent) {
    const run = async () => {
      try {
        const res = await fetch('/api/v1/config', { cache: 'no-store' });
        const text = await res.text();
        if (!res.ok) throw new Error(text || ('HTTP ' + res.status));
        $('#yamlEditor').value = text;
        if (!silent) toast('ok', '已读取当前配置', '共 ' + text.split('\n').length + ' 行');
      } catch (e) {
        if (!silent) toast('bad', '读取配置失败', e.message);
      }
    };
    if (silent) return run();
    return withBusy($('#loadYamlBtn'), run);
  }

  async function saveYaml() {
    const text = $('#yamlEditor').value;
    if (!text.trim()) { toast('info', '编辑器为空', '请先点击“读取当前配置”或粘贴 YAML'); return; }
    const ok = await confirmDlg({ title: '校验、保存并生效？', body: '将先严格校验 YAML；校验通过后原子写入 /etc/sdwan-unified/policy.yaml 并立即热重载（重启路由器后依然保留）。', ok: '保存并生效' });
    if (!ok) return;
    await withBusy($('#saveYamlBtn'), async () => {
      try {
        const r = await api('PUT', '/api/v1/config', text, 60000);
        toast('ok', '配置已保存并生效', r && r.message); logOp(true, '保存并应用 policy.yaml', r && r.message);
      } catch (e) {
        toast('bad', '配置校验/保存失败', e.message); logOp(false, '保存 policy.yaml', e.message);
      }
    });
    refresh(true);
  }

  async function applyYaml() {
    const text = $('#yamlEditor').value;
    if (!text.trim()) { toast('info', '编辑器为空', '如需从磁盘重载，请点击“从磁盘重载”'); return; }
    const ok = await confirmDlg({ title: '校验并应用 YAML？', body: '配置将先经过校验，校验通过后立即热应用到运行中的引擎（不会写回磁盘，重启后失效）。', ok: '应用' });
    if (!ok) return;
    await withBusy($('#applyYamlBtn'), async () => {
      try {
        const r = await api('POST', '/api/v1/reload', text, 60000);
        toast('ok', '配置已应用', r && r.message); logOp(true, '应用 YAML 配置', r && r.message);
      } catch (e) {
        toast('bad', '配置校验/应用失败', e.message); logOp(false, '应用 YAML 配置', e.message);
      }
    });
    refresh(true);
  }

  // ---------------------------------------------------------------- realtime bandwidth chart & app monitor
  const BW_PALETTE = {
    wan_ct: '#3b82f6',
    wan_cu: '#10b981',
    wg_us: '#a855f7',
    wan_cmcc: '#f59e0b',
    _total: '#94a3b8'
  };
  const BW_FALLBACK_COLORS = ['#ec4899', '#06b6d4', '#f97316', '#84cc16', '#6366f1'];
  function bwColor(id, idx) {
    return BW_PALETTE[id] || BW_FALLBACK_COLORS[idx % BW_FALLBACK_COLORS.length];
  }
  function bwVal(ep, mode) {
    if (!ep) return 0;
    const rx = Number(ep.rx_bps) || 0;
    const tx = Number(ep.tx_bps) || 0;
    if (mode === 'tx') return tx;
    if (mode === 'both') return rx + tx;
    return rx;
  }
  function bwPointTotal(pt, mode) {
    const rx = Number(pt.total_rx_bps) || 0;
    const tx = Number(pt.total_tx_bps) || 0;
    if (mode === 'tx') return tx;
    if (mode === 'both') return rx + tx;
    return rx;
  }
  function svgEl(tag, attrs) {
    const el = document.createElementNS(SVGNS, tag);
    if (attrs) {
      for (const k in attrs) {
        if (attrs[k] != null) el.setAttribute(k, String(attrs[k]));
      }
    }
    return el;
  }

  async function refreshBandwidth() {
    try {
      state.bwData = await api('GET', '/api/v1/monitor/bandwidth');
      renderBandwidth();
    } catch (e) { /* keep last snapshot */ }
  }

  function renderBandwidth() {
    const d = state.bwData;
    const legEl = $('#bwLegend');
    const svg = $('#bwChartSvg');
    const meta = $('#bwMeta');
    if (!legEl || !svg) return;
    if (!d || !Array.isArray(d.points) || d.points.length === 0) {
      if (meta) meta.textContent = '等待网卡采样…';
      legEl.replaceChildren(h('span', { class: 'muted small', text: '正在采集 /proc/net/dev 速率（零 NSS 加速影响）…' }));
      svg.replaceChildren();
      return;
    }

    const mode = state.bwMode || 'rx';
    const modeLabel = mode === 'tx' ? '上行' : mode === 'both' ? '双向合计' : '下行';
    const pts = d.points;
    const egs = Array.isArray(d.egresses) ? d.egresses : [];
    const spanSec = Math.max(0, Math.round((pts[pts.length - 1].ts - pts[0].ts) / 1000));
    if (meta) meta.textContent = modeLabel + ' · ' + (d.interval_sec || 2) + 's 采样 · 近 ' + Math.max(1, Math.round(spanSec / 60)) + ' 分钟（/proc/net/dev）';

    // Legend buttons
    const legItems = egs.map((eg, idx) => {
      const color = bwColor(eg.id, idx);
      const hidden = !!state.bwHidden[eg.id];
      const cur = bwVal(eg, mode);
      const peak = mode === 'tx' ? (eg.peak_tx_bps || 0) : mode === 'both' ? ((eg.peak_rx_bps || 0) + (eg.peak_tx_bps || 0)) : (eg.peak_rx_bps || 0);
      return h('button', {
        type: 'button',
        class: 'bw-leg-btn' + (hidden ? ' off' : ''),
        onclick: () => { state.bwHidden[eg.id] = !state.bwHidden[eg.id]; renderBandwidth(); }
      },
        h('i', { class: 'bw-leg-dot', style: 'background:' + color }),
        h('span', { class: 'bw-leg-name', text: egName(eg.id) }),
        h('span', { class: 'bw-leg-val', text: fmtRate(cur) }),
        h('span', { class: 'bw-leg-peak', text: '峰 ' + fmtRate(peak) })
      );
    });
    const totCur = mode === 'tx' ? (d.total_tx_bps || 0) : mode === 'both' ? ((d.total_rx_bps || 0) + (d.total_tx_bps || 0)) : (d.total_rx_bps || 0);
    legItems.push(h('button', {
      type: 'button',
      class: 'bw-leg-btn' + (state.bwHidden._total ? ' off' : ''),
      onclick: () => { state.bwHidden._total = !state.bwHidden._total; renderBandwidth(); }
    },
      h('i', { class: 'bw-leg-dot dash', style: 'background:' + BW_PALETTE._total }),
      h('span', { class: 'bw-leg-name', text: '合计' }),
      h('span', { class: 'bw-leg-val', text: fmtRate(totCur) })
    ));
    legEl.replaceChildren(...legItems);

    // Chart geometry
    const W = 760, H = 220, padL = 70, padR = 14, padT = 14, padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    let maxVal = 10240; // min 10 KB/s scale
    for (const p of pts) {
      if (!state.bwHidden._total) {
        const tv = bwPointTotal(p, mode);
        if (tv > maxVal) maxVal = tv;
      }
      for (const eg of egs) {
        if (state.bwHidden[eg.id]) continue;
        const v = bwVal(p.egresses && p.egresses[eg.id], mode);
        if (v > maxVal) maxVal = v;
      }
    }
    maxVal *= 1.15;

    const xOf = (i) => padL + (pts.length <= 1 ? plotW : (i / (pts.length - 1)) * plotW);
    const yOf = (v) => padT + plotH - Math.min(1, Math.max(0, v / maxVal)) * plotH;

    const nodes = [];
    // Horizontal gridlines & Y labels
    const ticks = 4;
    for (let t = 0; t <= ticks; t++) {
      const frac = t / ticks;
      const y = padT + plotH - frac * plotH;
      nodes.push(svgEl('line', { class: 'bw-grid-line', x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1) }));
      const lbl = svgEl('text', { class: 'bw-axis-txt', x: padL - 8, y: (y + 3.5).toFixed(1), 'text-anchor': 'end' });
      lbl.textContent = fmtRate(maxVal * frac);
      nodes.push(lbl);
    }
    // X axis time ticks
    const xMarks = pts.length > 4 ? [0, Math.floor(pts.length / 3), Math.floor((pts.length * 2) / 3), pts.length - 1] : [0, pts.length - 1];
    const seenX = new Set();
    for (const idx of xMarks) {
      if (idx < 0 || idx >= pts.length || seenX.has(idx)) continue;
      seenX.add(idx);
      const lbl = svgEl('text', { class: 'bw-axis-txt', x: xOf(idx).toFixed(1), y: H - 6, 'text-anchor': idx === 0 ? 'start' : idx === pts.length - 1 ? 'end' : 'middle' });
      lbl.textContent = clock(new Date(pts[idx].ts));
      nodes.push(lbl);
    }

    // Total dashed line
    if (!state.bwHidden._total) {
      const dStr = pts.map((p, i) => (i === 0 ? 'M' : 'L') + xOf(i).toFixed(1) + ',' + yOf(bwPointTotal(p, mode)).toFixed(1)).join(' ');
      nodes.push(svgEl('path', { class: 'bw-line total', d: dStr, stroke: BW_PALETTE._total }));
    }

    // Per-egress lines
    egs.forEach((eg, idx) => {
      if (state.bwHidden[eg.id]) return;
      const color = bwColor(eg.id, idx);
      const dStr = pts.map((p, i) => (i === 0 ? 'M' : 'L') + xOf(i).toFixed(1) + ',' + yOf(bwVal(p.egresses && p.egresses[eg.id], mode)).toFixed(1)).join(' ');
      nodes.push(svgEl('path', { class: 'bw-line', d: dStr, stroke: color }));
    });

    // Hover crosshair & dots
    const hi = state.bwHoverIdx;
    const tt = $('#bwTooltip');
    if (hi >= 0 && hi < pts.length) {
      const cx = xOf(hi);
      nodes.push(svgEl('line', { class: 'bw-crosshair', x1: cx.toFixed(1), y1: padT, x2: cx.toFixed(1), y2: padT + plotH }));
      const p = pts[hi];
      const rows = [h('div', { class: 'bw-tt-time', text: clock(new Date(p.ts)) + ' · ' + modeLabel })];
      egs.forEach((eg, idx) => {
        if (state.bwHidden[eg.id]) return;
        const color = bwColor(eg.id, idx);
        const v = bwVal(p.egresses && p.egresses[eg.id], mode);
        nodes.push(svgEl('circle', { cx: cx.toFixed(1), cy: yOf(v).toFixed(1), r: 3.8, fill: color }));
        rows.push(h('div', { class: 'bw-tt-row' },
          h('span', { class: 'bw-tt-lbl' }, h('i', { class: 'bw-leg-dot', style: 'background:' + color }), egName(eg.id)),
          h('span', { class: 'bw-tt-val', text: fmtRate(v) })
        ));
      });
      if (!state.bwHidden._total) {
        rows.push(h('div', { class: 'bw-tt-row' },
          h('span', { class: 'bw-tt-lbl' }, h('i', { class: 'bw-leg-dot dash', style: 'background:' + BW_PALETTE._total }), '合计'),
          h('span', { class: 'bw-tt-val', text: fmtRate(bwPointTotal(p, mode)) })
        ));
      }
      if (tt) {
        tt.replaceChildren(...rows);
        tt.hidden = false;
        const rightSide = hi > pts.length * 0.62;
        tt.style.left = rightSide ? 'auto' : Math.min(82, Math.max(8, (cx / W) * 100 + 2)) + '%';
        tt.style.right = rightSide ? Math.min(82, Math.max(8, ((W - cx) / W) * 100 + 2)) + '%' : 'auto';
      }
    } else if (tt) {
      tt.hidden = true;
    }

    svg.replaceChildren(...nodes);
  }

  function appMonitorURL() {
    const p = new URLSearchParams();
    p.set('limit', '150');
    if (state.appFilterApp) p.set('app', state.appFilterApp);
    if (state.appFilterClient) p.set('client', state.appFilterClient);
    if (state.appFilterEgress) p.set('egress', state.appFilterEgress);
    if (state.appQuery) p.set('q', state.appQuery);
    return '/api/v1/monitor/apps?' + p.toString();
  }

  async function refreshApps() {
    try {
      state.appData = await api('GET', appMonitorURL());
      renderApps();
    } catch (e) { /* ignore transient error */ }
  }

  function renderApps() {
    const d = state.appData;
    const statsEl = $('#appStatTiles');
    const topAppsEl = $('#appTopApps');
    const topClientsEl = $('#appTopClients');
    const tbody = $('#appFlowsTbody');
    if (!statsEl || !topAppsEl || !topClientsEl || !tbody) return;
    if (!d) {
      statsEl.replaceChildren();
      tbody.replaceChildren(h('tr', null, h('td', { colspan: 7, class: 'muted', text: '正在加载应用监控数据…' })));
      return;
    }

    const sm = d.summary || {};
    const ratioPct = Math.round((Number(sm.identified_ratio) || 0) * 100) + '%';
    statsEl.replaceChildren(
      h('div', { class: 'stat' }, h('div', { class: 'stat-k', text: '在线活跃设备' }), h('div', { class: 'stat-v', text: fmtNum(sm.client_count || 0) + ' 台' }), h('div', { class: 'stat-s', text: '按内网源 IP 聚合' })),
      h('div', { class: 'stat' }, h('div', { class: 'stat-k', text: '识别活跃应用' }), h('div', { class: 'stat-v', text: fmtNum(sm.app_count || 0) + ' 个' }), h('div', { class: 'stat-s', text: 'DNS 反查 + 端口归类' })),
      h('div', { class: 'stat' }, h('div', { class: 'stat-k', text: '活跃外网连接' }), h('div', { class: 'stat-v', text: fmtNum(sm.active_flows || 0) }), h('div', { class: 'stat-s', text: '总流量 ' + fmtBytes(sm.total_bytes || 0) })),
      h('div', { class: 'stat' }, h('div', { class: 'stat-k', text: 'DNS 域名识别率' }), h('div', { class: 'stat-v', text: ratioPct }), h('div', { class: 'stat-s', text: fmtNum(sm.identified_flows || 0) + ' / ' + fmtNum(sm.active_flows || 0) + ' 条命中域名' }))
    );

    const topApps = Array.isArray(d.top_apps) ? d.top_apps : [];
    const topClients = Array.isArray(d.top_clients) ? d.top_clients : [];
    const flows = Array.isArray(d.flows) ? d.flows : [];
    $('#appTopCount').textContent = topApps.length + ' 个';
    $('#appClientCount').textContent = topClients.length + ' 台';

    // Sync egress dropdown options without clobbering selection
    const egSel = $('#appEgressSel');
    if (egSel) {
      const egSet = new Set();
      if (state.status && Array.isArray(state.status.egresses)) state.status.egresses.forEach((x) => egSet.add(x.id));
      flows.forEach((f) => { if (f.egress_id) egSet.add(f.egress_id); });
      const curVal = state.appFilterEgress;
      const opts = [h('option', { value: '', text: '全部出口' })];
      Array.from(egSet).sort().forEach((id) => opts.push(h('option', { value: id, text: egName(id) + ' (' + id + ')' })));
      egSel.replaceChildren(...opts);
      egSel.value = curVal;
    }

    // Filter badge & reset button
    const badge = $('#appFilterBadge');
    const resetBtn = $('#appResetBtn');
    const activeFilters = [];
    if (state.appFilterApp) activeFilters.push('应用: ' + state.appFilterApp);
    if (state.appFilterClient) activeFilters.push('设备: ' + state.appFilterClient);
    if (state.appFilterEgress) activeFilters.push('出口: ' + egName(state.appFilterEgress));
    if (badge) {
      badge.hidden = activeFilters.length === 0;
      badge.textContent = activeFilters.join(' · ');
    }
    if (resetBtn) resetBtn.hidden = activeFilters.length === 0 && !state.appQuery;

    // Top Apps list
    const maxAppBytes = Math.max(1, ...topApps.map((x) => x.total_bytes || 0));
    if (topApps.length === 0) {
      topAppsEl.replaceChildren(h('div', { class: 'muted small', text: '暂无活跃外网连接' }));
    } else {
      topAppsEl.replaceChildren(...topApps.slice(0, 10).map((a) => {
        const active = state.appFilterApp === a.app;
        const pct = Math.max(3, Math.round(((a.total_bytes || 0) / maxAppBytes) * 100));
        return h('div', {
          class: 'app-rank-item' + (active ? ' active' : ''),
          onclick: () => {
            state.appFilterApp = active ? '' : a.app;
            refreshApps();
          }
        },
          h('div', { class: 'app-rank-top' },
            h('span', { class: 'app-rank-name' }, a.app, h('span', { class: 'pill sm mute', text: a.category || '其他' })),
            h('span', { class: 'mono', text: fmtBytes(a.total_bytes || 0) })
          ),
          h('div', { class: 'app-rank-meta' },
            h('span', { text: a.clients + ' 台设备 · ' + a.flows + ' 连接' }),
            h('span', { text: '主出口 ' + egName(a.main_egress) }),
            a.top_domains && a.top_domains.length ? h('span', { class: 'app-dom', text: a.top_domains[0] }) : null
          ),
          h('div', { class: 'app-rank-bar' }, h('div', { class: 'app-rank-fill', style: 'width:' + pct + '%' }))
        );
      }));
    }

    // Top Clients list
    const maxCliBytes = Math.max(1, ...topClients.map((x) => x.total_bytes || 0));
    if (topClients.length === 0) {
      topClientsEl.replaceChildren(h('div', { class: 'muted small', text: '暂无活跃内网设备' }));
    } else {
      topClientsEl.replaceChildren(...topClients.slice(0, 10).map((c) => {
        const active = state.appFilterClient === c.client_ip;
        const pct = Math.max(3, Math.round(((c.total_bytes || 0) / maxCliBytes) * 100));
        return h('div', {
          class: 'app-rank-item' + (active ? ' active' : ''),
          onclick: () => {
            state.appFilterClient = active ? '' : c.client_ip;
            refreshApps();
          }
        },
          h('div', { class: 'app-rank-top' },
            h('span', { class: 'app-rank-name mono', text: c.client_ip }),
            h('span', { class: 'mono', text: fmtBytes(c.total_bytes || 0) })
          ),
          h('div', { class: 'app-rank-meta' },
            h('span', { text: c.flows + ' 条活跃连接' }),
            h('div', { class: 'app-tags' }, ...(c.top_apps || []).map((t) => h('span', { class: 'app-tag', text: t })))
          ),
          h('div', { class: 'app-rank-bar' }, h('div', { class: 'app-rank-fill', style: 'width:' + pct + '%' }))
        );
      }));
    }

    // Flows table
    if (flows.length === 0) {
      tbody.replaceChildren(h('tr', null, h('td', { colspan: 7, class: 'muted', text: '当前筛选条件下无匹配活跃连接' })));
    } else {
      tbody.replaceChildren(...flows.map((f) => h('tr', null,
        h('td', { class: 'mono', text: f.client_ip }),
        h('td', null,
          h('div', { class: 'app-rank-name' }, f.app, h('span', { class: 'pill sm mute', text: f.category || '其他' })),
          f.domain ? h('div', { class: 'app-dom', title: f.domain, text: f.domain }) : h('div', { class: 'app-dom', text: '未命中 DNS 缓存' })
        ),
        h('td', { class: 'mono', text: f.dst_ip + (f.dst_port ? ':' + f.dst_port : '') }),
        h('td', null, h('span', { class: 'pill sm info', text: egName(f.egress_id) })),
        h('td', { class: 'num mono', text: fmtBytes(f.rx_bytes || 0) }),
        h('td', { class: 'num mono', text: fmtBytes(f.tx_bytes || 0) }),
        h('td', { class: 'mono small', text: (f.proto || '').toUpperCase() + (f.state ? ' · ' + f.state : '') })
      )));
    }
  }

  // ---------------------------------------------------------------- routing / theme
  const VIEWS = { overview: '总览', traffic: '规则命中', apps: '应用监控', wg: 'WG 流量', explain: '路径诊断', domains: '域名分流', v6map: '地址映射', ddns: '智能 DDNS', maint: '维护与配置' };
  function route() {
    let v = (location.hash.match(/^#\/(\w+)/) || [])[1];
    if (!VIEWS[v]) v = 'overview';
    state.curView = v;
    $$('.view').forEach((s) => { s.hidden = s.dataset.view !== v; });
    $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === v));
    $('#viewTitle').textContent = VIEWS[v];
    document.title = VIEWS[v] + ' · SD-WAN 统一引擎';
    $('#sidebar').classList.remove('open');
    if (v === 'overview') refreshBandwidth();
    if (v === 'apps') refreshApps();
    if (v === 'wg') refreshWG();
    if (v === 'domains' && (!state.domLoaded || !state.domDirty)) loadDomainRules(false);
    if (v === 'v6map' && !state.v6mapLoaded) loadV6Map(false);
    if (v === 'ddns' && (!state.ddnsLoaded || !state.ddnsDirty)) loadDDNSConfig(false);
  }
  function curTheme() {
    const t = document.documentElement.dataset.theme;
    if (t) return t;
    return window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  function syncThemeIcon() { setIcon($('#themeBtn svg'), curTheme() === 'dark' ? 'sun' : 'moon'); }

  // ---------------------------------------------------------------- init
  function init() {
    route();
    window.addEventListener('hashchange', route);
    $('#menuBtn').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
    $('#scrim').addEventListener('click', () => $('#sidebar').classList.remove('open'));

    syncThemeIcon();
    $('#themeBtn').addEventListener('click', () => {
      const next = curTheme() === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem('sdwan.theme', next); } catch (e) { /* ignore */ }
      syncThemeIcon();
    });

    $$('#intervalSeg button').forEach((b) => b.addEventListener('click', () => setIntervalMs(Number(b.dataset.iv))));
    setIntervalMs(Number(state.interval));
    $('#refreshBtn').addEventListener('click', () => refresh(true));
    document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(true); schedule(); });

    $('#toggleBtn').addEventListener('click', toggleEngine);
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-action]');
      if (b) { e.preventDefault(); runAction(b.dataset.action, b); }
    });

    $('#ctrFilter').addEventListener('input', renderCounters);
    $('#ctrSort').value = store('ctrSort') || 'bytes';
    $('#ctrSort').addEventListener('change', () => { store('ctrSort', $('#ctrSort').value); renderCounters(); });

    $$('#wgTabSeg button').forEach((b) => b.addEventListener('click', () => setWGTab(b.dataset.wgtab)));
    $('#wgEgressSel').addEventListener('change', refreshWG);
    $('#wgStateSel').addEventListener('change', renderWG);
    $('#wgProtoSel').addEventListener('change', renderWG);
    $('#wgSearch').addEventListener('input', renderWG);
    $('#wgSortSel').addEventListener('change', renderWG);
    $('#wgExportBtn').addEventListener('click', exportWGCSV);
    $('#wgClearBtn').addEventListener('click', () => clearWG(false));
    $('#wgResetUsageBtn').addEventListener('click', () => clearWG(true));

    $('#presetRow').replaceChildren(...PRESETS.map((p) => h('button', { type: 'button', class: 'preset', text: p.label, onclick: () => { fillForm(p.q, true); runExplain(); } })));
    $('#explainForm').addEventListener('submit', runExplain);
    $('#explainReset').addEventListener('click', () => { fillForm({}); store('explainForm', {}); });
    const saved = store('explainForm');
    if (saved) fillForm(saved);

    $('#importFile').addEventListener('change', () => {
      const f = $('#importFile').files[0];
      $('#importFileName').textContent = f ? f.name + ' (' + fmtBytes(f.size) + ')' : '选择文件…';
      $('#importBtn').disabled = !f;
      if (f && /\.(tar\.gz|tgz)$/i.test(f.name)) $('#importKind').value = 'backup';
    });
    $('#importBtn').addEventListener('click', doImport);
    $('#domAddForm').addEventListener('submit', addDomainRuleFromForm);
    $('#domRulesForm').addEventListener('submit', saveDomainRules);
    $('#domReloadBtn').addEventListener('click', () => loadDomainRules(true));
    $('#domDiscardBtn').addEventListener('click', () => loadDomainRules(true));
    $$('[data-dom-preset]').forEach((b) => b.addEventListener('click', () => applyDomainPreset(b.dataset.domPreset)));
    $('#ddnsReloadBtn').addEventListener('click', () => loadDDNSConfig(true));
    $('#ddnsAddRecBtn').addEventListener('click', addDDNSRecord);
    $('#ddnsAutoFillBtn').addEventListener('click', autoFillDDNSRecords);
    $('#ddnsSaveOnlyBtn').addEventListener('click', () => saveDDNSConfig(false));
    $('#ddnsForm').addEventListener('submit', (e) => { e.preventDefault(); saveDDNSConfig(true); });
    $('#ddnsForm').addEventListener('input', markDDNSDirty);
    $('#ddnsForm').addEventListener('change', markDDNSDirty);
    $('#ddnsSKToggle').addEventListener('click', () => {
      const el = $('#ddnsSK');
      const show = el.type === 'password';
      el.type = show ? 'text' : 'password';
      setIcon($('#ddnsSKToggle svg'), show ? 'eye-off' : 'eye');
    });
    $('#loadYamlBtn').addEventListener('click', () => loadCurrentYaml(false));
    $('#saveYamlBtn').addEventListener('click', saveYaml);
    $('#applyYamlBtn').addEventListener('click', applyYaml);
    $('#yamlFile').addEventListener('change', async () => {
      const f = $('#yamlFile').files[0];
      if (!f) return;
      $('#yamlEditor').value = await f.text();
      $('#yamlFile').value = '';
      toast('info', '已载入 ' + f.name, '确认无误后点击“校验并应用 YAML”');
    });
    $('#clearLog').addEventListener('click', () => { opLog = []; store('oplog', opLog); renderLog(); });
    renderLog();

    $('#authBtn').addEventListener('click', () => { state.auth.authenticated ? doLogout() : openLoginDlg(); });
    $('#loginForm').addEventListener('submit', submitLogin);
    $('#loginCancelBtn').addEventListener('click', () => $('#loginDlg').close());
    $('#v6mapAddBtn').addEventListener('click', () => openV6MapEdit(null));
    $('#v6mapReloadBtn').addEventListener('click', () => loadV6Map(true));
    $('#v6mapApplyBtn').addEventListener('click', (e) => applyV6Map(e.currentTarget));
    $('#v6mapEditForm').addEventListener('submit', submitV6MapEdit);
    $('#v6mCancelBtn').addEventListener('click', () => $('#v6mapEditDlg').close());
    $('#v6mapDiagForm').addEventListener('submit', runV6MapDiag);
    $('#v6dCloseBtn').addEventListener('click', () => $('#v6mapDiagDlg').close());

    $$('#bwModeSeg button').forEach((b) => b.addEventListener('click', () => {
      state.bwMode = b.dataset.bwMode || 'rx';
      $$('#bwModeSeg button').forEach((x) => x.classList.toggle('active', x === b));
      renderBandwidth();
    }));
    const bwWrap = $('#bwChartWrap');
    if (bwWrap) {
      bwWrap.addEventListener('mousemove', (ev) => {
        const pts = state.bwData && state.bwData.points;
        if (!pts || !pts.length) return;
        const rect = bwWrap.getBoundingClientRect();
        const relX = (ev.clientX - rect.left) / Math.max(1, rect.width);
        const padLFrac = 70 / 760, padRFrac = 14 / 760;
        const norm = (relX - padLFrac) / Math.max(0.01, 1 - padLFrac - padRFrac);
        const idx = Math.round(Math.min(1, Math.max(0, norm)) * (pts.length - 1));
        if (idx !== state.bwHoverIdx) { state.bwHoverIdx = idx; renderBandwidth(); }
      });
      bwWrap.addEventListener('mouseleave', () => {
        if (state.bwHoverIdx !== -1) { state.bwHoverIdx = -1; renderBandwidth(); }
      });
    }
    let appSearchTm = null;
    if ($('#appSearch')) {
      $('#appSearch').addEventListener('input', (ev) => {
        state.appQuery = ev.target.value.trim();
        clearTimeout(appSearchTm);
        appSearchTm = setTimeout(refreshApps, 180);
      });
    }
    if ($('#appEgressSel')) {
      $('#appEgressSel').addEventListener('change', (ev) => {
        state.appFilterEgress = ev.target.value;
        refreshApps();
      });
    }
    if ($('#appResetBtn')) {
      $('#appResetBtn').addEventListener('click', () => {
        state.appFilterApp = '';
        state.appFilterClient = '';
        state.appFilterEgress = '';
        state.appQuery = '';
        if ($('#appSearch')) $('#appSearch').value = '';
        if ($('#appEgressSel')) $('#appEgressSel').value = '';
        refreshApps();
      });
    }

    checkAuthStatus();

    $('#egressCards').replaceChildren(h('div', { class: 'skeleton' }), h('div', { class: 'skeleton' }), h('div', { class: 'skeleton' }));
    refresh(true).then(schedule);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
