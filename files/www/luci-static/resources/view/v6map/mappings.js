'use strict';
'require view';
'require rpc';
'require ui';

var callStatus = rpc.declare({
	object: 'luci.v6map',
	method: 'status',
	expect: {}
});

var callApply = rpc.declare({
	object: 'luci.v6map',
	method: 'apply',
	params: [ 'expected_version' ],
	expect: {}
});

var callDiagnose = rpc.declare({
	object: 'luci.v6map',
	method: 'diagnose',
	params: [ 'id', 'port' ],
	expect: {}
});

var callSaveMapping = rpc.declare({
	object: 'luci.v6map',
	method: 'save_mapping',
	params: [ 'id', 'enabled', 'name', 'ipv4', 'ipv6', 'ingress', 'sources', 'all_ports', 'icmp_echo', 'expected_version' ],
	expect: {}
});

var callToggleMapping = rpc.declare({
	object: 'luci.v6map',
	method: 'toggle_mapping',
	params: [ 'id', 'enabled', 'expected_version' ],
	expect: {}
});

var callDeleteMapping = rpc.declare({
	object: 'luci.v6map',
	method: 'delete_mapping',
	params: [ 'id', 'expected_version' ],
	expect: {}
});

var callIfaces = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { interface: [] }
});

function fmtTime(ts) {
	if (!ts) return '未检测';
	var d = new Date(ts * 1000);
	return d.toLocaleString();
}

function statusBadge(st) {
	var map = {
		running: { text: '运行中', color: '#1a7f37' },
		pending: { text: '待应用', color: '#9a6700' },
		disabled: { text: '已停用', color: '#57606a' },
		dep_missing: { text: '依赖缺失', color: '#cf222e' },
		error: { text: '配置失败', color: '#cf222e' }
	};
	var info = map[st] || { text: st || '未知', color: '#57606a' };
	return E('span', {
		'style': 'display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;background:' + info.color
	}, info.text);
}

function rpcFail(err) {
	ui.hideModal();
	ui.addNotification(null, E('p', '请求失败：' + ((err && err.message) || err)), 'error');
}

function withBusy(btn, fn) {
	if (btn.disabled) return;
	btn.disabled = true;
	var done = function() { btn.disabled = false; };
	var p;
	try { p = fn(); } catch (e) { done(); throw e; }
	Promise.resolve(p).then(done, done);
}

function isValidIPv4(ip) {
	var parts = (ip || '').trim().split('.');
	if (parts.length !== 4) return false;
	for (var i = 0; i < 4; i++) {
		if (!/^\d+$/.test(parts[i])) return false;
		var n = parseInt(parts[i], 10);
		if (n < 0 || n > 255) return false;
	}
	return true;
}

// 与后端一致：拒绝 0/8、127/8 回环、224+ 组播/保留地址
function isUsableVirtualIPv4(ip) {
	if (!isValidIPv4(ip)) return false;
	var first = parseInt(ip.trim().split('.')[0], 10);
	return first !== 0 && first !== 127 && first < 224;
}

function isValidCIDR4(cidr) {
	var parts = (cidr || '').trim().split('/');
	if (parts.length !== 2 || !isValidIPv4(parts[0]) || !/^\d+$/.test(parts[1])) return false;
	var p = parseInt(parts[1], 10);
	return p >= 0 && p <= 32;
}

function isValidIPv6(ip) {
	ip = (ip || '').trim();
	if (!/^[0-9a-fA-F:]+$/.test(ip) || ip.indexOf(':') < 0) return false;
	if (ip.indexOf(':::') >= 0) return false;
	var dbl = ip.split('::');
	if (dbl.length > 2) return false;
	var groups = function(s) { return s === '' ? [] : s.split(':'); };
	var head = groups(dbl[0]);
	var tail = dbl.length === 2 ? groups(dbl[1]) : [];
	var all = head.concat(tail);
	for (var i = 0; i < all.length; i++) {
		if (!/^[0-9a-fA-F]{1,4}$/.test(all[i])) return false;
	}
	if (dbl.length === 1) return all.length === 8;
	return all.length <= 7;
}

// 返回 null 表示可用，否则为不可用原因（链路本地 fe80::/10、组播 ff00::/8、未指定/回环）
function ipv6Unusable(ip) {
	var first = ip.trim().split(':')[0];
	var n = first === '' ? 0 : parseInt(first, 16);
	if ((n & 0xffc0) === 0xfe80) return '不能使用链路本地地址 (fe80::/10)';
	if ((n & 0xff00) === 0xff00) return '不能使用组播地址 (ff00::/8)';
	if (/^[0:]+1?$/.test(ip.trim())) return '不能使用未指定或回环地址';
	return null;
}

return view.extend({
	load: function() {
		return Promise.all([ callStatus(), callIfaces() ]);
	},

	renderBody: function(data, ifaces) {
		var self = this;
		var container = this.rootEl;
		if (!container) return;
		container.innerHTML = '';

		var depsOk = data.deps && data.deps.ok;
		var wan6Ok = data.wan6 && data.wan6.ok;

		var banner = E('div', { 'class': 'cbi-section', 'style': 'padding:12px;margin-bottom:12px;border-left:4px solid ' + (depsOk && wan6Ok ? '#1a7f37' : '#cf222e') }, [
			E('div', { 'style': 'display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;align-items:center;' }, [
				E('div', {}, [
					E('strong', {}, '运行概览：'),
					'保存版本 v' + (data.saved_version || '1') + ' / 已应用版本 ' + (data.applied_version ? ('v' + data.applied_version) : '未应用'),
					data.pending_apply ? E('span', { 'style': 'margin-left:8px;color:#9a6700;font-weight:bold;' }, '（有待应用的更改，尚未生效）') : ''
				]),
				E('div', { 'style': 'display:flex;gap:8px;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-add',
						'click': function() { self.openEditModal(null, data, ifaces); }
					}, '新建映射'),
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function(ev) {
							withBusy(ev.currentTarget, function() {
								ui.showModal('应用配置', [ E('p', { 'class': 'spinning' }, '正在检查依赖并事务化应用规则...') ]);
								return callApply(data.saved_version).then(function(res) {
									ui.hideModal();
									if (res.ok === false && res.error) {
										ui.addNotification(null, E('p', res.error), 'error');
									} else if (res.last_error) {
										ui.addNotification(null, E('p', res.last_error), 'error');
									} else {
										ui.addNotification(null, E('p', '配置已成功应用。'), 'info');
									}
									return callStatus().then(function(fresh) { self.renderBody(fresh, ifaces); });
								}).catch(rpcFail);
							});
						}
					}, '应用配置')
				])
			]),
			E('div', { 'style': 'margin-top:8px;font-size:13px;color:#555;' }, [
				E('div', {}, '后端依赖 (Jool SIIT)：' + (depsOk ? '就绪' : ('缺失 [' + ((data.deps && data.deps.missing) || []).join(', ') + ']'))),
				E('div', {}, 'IPv6 出口与回程：' + (wan6Ok ? (data.wan6.iface + ' (' + data.wan6.device + ' / ' + data.wan6.address + ') · ULA Masquerade') : ((data.wan6 && data.wan6.error) || '未就绪'))),
				data.last_error ? E('div', { 'style': 'color:#cf222e;margin-top:4px;' }, '最近错误：' + data.last_error) : ''
			])
		]);
		container.appendChild(banner);

		var table = E('table', { 'class': 'table cbi-section-table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, '启用'),
				E('th', { 'class': 'th' }, '名称'),
				E('th', { 'class': 'th' }, '虚拟 IPv4'),
				E('th', { 'class': 'th' }, '目标 IPv6'),
				E('th', { 'class': 'th' }, '接入接口'),
				E('th', { 'class': 'th' }, '允许来源'),
				E('th', { 'class': 'th' }, '协议范围'),
				E('th', { 'class': 'th' }, '运行状态'),
				E('th', { 'class': 'th' }, '诊断信息'),
				E('th', { 'class': 'th' }, '操作')
			])
		]);

		var mappings = data.mappings || [];
		if (mappings.length === 0) {
			table.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'colspan': '10', 'style': 'text-align:center;color:#666;' }, '暂无映射记录，点击“新建映射”添加。')
			]));
		}

		mappings.forEach(function(m) {
			var diagText = '未检测';
			var diagStyle = 'max-width:260px;font-size:12px;color:#8c959f;';
			if (m.error) {
				diagText = m.error;
				diagStyle = 'max-width:260px;font-size:12px;color:#cf222e;';
			} else if (m.diag) {
				diagStyle = 'max-width:260px;font-size:12px;';
				var parts = [];
				if (m.diag.ipv4_check) parts.push('IPv4: ' + m.diag.ipv4_check.note);
				if (m.diag.ipv6_check) parts.push('IPv6: ' + m.diag.ipv6_check.note);
				if (m.diag.tcp_check) parts.push('TCP/' + m.diag.tcp_check.port + ': ' + m.diag.tcp_check.note);
				diagText = parts.join(' | ') + ' (' + fmtTime(m.diag.checked_at) + ')';
			}

			var row = E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [
					E('input', {
						'type': 'checkbox',
						'checked': m.enabled ? 'checked' : null,
						'change': function(ev) {
							var want = ev.target.checked;
							if (!want && !confirm('停用该映射将中断正在进行的会话，确定保存为停用状态吗？（需点击“应用配置”生效）')) {
								ev.target.checked = true;
								return;
							}
							ev.target.disabled = true;
							callToggleMapping(m.id, want, data.saved_version).then(function(res) {
								if (!res.ok) {
									ui.addNotification(null, E('p', res.error || '操作失败'), 'error');
								}
								return callStatus().then(function(fresh) { self.renderBody(fresh, ifaces); });
							}).catch(function(err) { ev.target.disabled = false; ev.target.checked = !want; rpcFail(err); });
						}
					}),
					E('div', { 'style': 'font-size:11px;color:#666;' }, m.enabled ? '期望启用' : '期望停用')
				]),
				E('td', { 'class': 'td' }, m.name),
				E('td', { 'class': 'td' }, E('code', {}, m.ipv4)),
				E('td', { 'class': 'td' }, [
					E('code', { 'style': 'word-break:break-all;' }, m.ipv6),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-neutral',
						'style': 'padding:1px 6px;font-size:11px;',
						'click': function() {
							if (navigator.clipboard) navigator.clipboard.writeText(m.ipv6);
							ui.addNotification(null, E('p', '已复制 IPv6 地址：' + m.ipv6), 'info');
						}
					}, '复制')
				]),
				E('td', { 'class': 'td' }, m.ingress),
				E('td', { 'class': 'td' }, (m.sources || []).join(', ')),
				E('td', { 'class': 'td' }, [
					E('div', {}, m.all_ports ? 'TCP / UDP 全端口' : (m.protocols || 'tcp udp')),
					E('div', { 'style': 'font-size:11px;color:#666;' }, 'ICMP Echo: ' + (m.icmp_echo ? '允许' : '禁用'))
				]),
				E('td', { 'class': 'td' }, statusBadge(m.run_status)),
				E('td', { 'class': 'td', 'style': diagStyle }, diagText),
				E('td', { 'class': 'td', 'style': 'white-space:nowrap;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-edit',
						'click': function() { self.openEditModal(m, data, ifaces); }
					}, '编辑'),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': function() { self.openDiagModal(m, ifaces); }
					}, '诊断'),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function() {
							if (!confirm('删除映射“' + m.name + '”？若当前正在运行，应用后将立即断开现有连接。')) return;
							callDeleteMapping(m.id, data.saved_version).then(function(res) {
								if (!res.ok) ui.addNotification(null, E('p', res.error || '删除失败'), 'error');
								return callStatus().then(function(fresh) { self.renderBody(fresh, ifaces); });
							}).catch(rpcFail);
						}
					}, '删除')
				])
			]);
			table.appendChild(row);
		});

		container.appendChild(table);
	},

	openDiagModal: function(m, ifaces) {
		var self = this;
		var portInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '可选，如 22 或 443', 'value': '22' });
		var outBox = E('pre', { 'style': 'background:#f6f8fa;padding:10px;border-radius:4px;white-space:pre-wrap;' }, '点击“开始检测”执行 IPv4 占用线索、IPv6 路由与 TCP 端口探测（5 秒频率限制）。');

		ui.showModal('诊断：' + m.name, [
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, 'TCP 探测端口'),
				E('div', { 'class': 'cbi-value-field' }, portInput)
			]),
			outBox,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, '关闭'),
				' ',
				E('button', {
					'class': 'cbi-button cbi-button-positive',
					'click': function(ev) {
						var port = portInput.value.trim();
						if (port !== '' && (!/^\d+$/.test(port) || +port < 1 || +port > 65535)) {
							outBox.textContent = 'TCP 端口须为 1-65535 的整数，或留空。';
							return;
						}
						withBusy(ev.currentTarget, function() {
						outBox.textContent = '正在检测...';
						return callDiagnose(m.id, port).then(function(res) {
							if (!res.ok) {
								outBox.textContent = '检测失败：' + (res.error || '未知错误');
							} else {
								var lines = [
									'检测时间：' + fmtTime(res.checked_at) + (res.rate_limited ? '（命中 5 秒缓存）' : ''),
									'依赖状态：' + (res.deps && res.deps.ok ? '就绪' : ('缺失 ' + ((res.deps && res.deps.missing) || []).join(', '))),
									'IPv4 检查：' + (res.ipv4_check ? res.ipv4_check.note : '-'),
									'IPv6 检查：' + (res.ipv6_check ? res.ipv6_check.note : '-'),
									'回程方案：' + (res.return_path || '-')
								];
								if (res.tcp_check) {
									lines.push('TCP ' + res.tcp_check.port + '：' + res.tcp_check.note);
								}
								outBox.textContent = lines.join('\n');
							}
							return callStatus().then(function(fresh) { self.renderBody(fresh, ifaces); });
						}).catch(function(err) {
							outBox.textContent = '请求失败：' + ((err && err.message) || err);
						});
						});
					}
				}, '开始检测')
			])
		]);
	},

	openEditModal: function(m, data, ifaces) {
		var self = this;
		var isNew = !m;
		var idVal = isNew ? ('map_' + Math.floor(Date.now() / 1000)) : m.id;

		var fId = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': idVal, 'disabled': isNew ? null : 'disabled' });
		var fEnabled = E('input', { 'type': 'checkbox', 'checked': (m && m.enabled) ? 'checked' : null });
		var fName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': (m && m.name) || '', 'placeholder': '例如：服务器 E2' });
		var fIPv4 = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': (m && m.ipv4) || '', 'placeholder': '例如：192.168.15.250' });
		var fIPv6 = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': (m && m.ipv6) || '', 'placeholder': '例如：240e:96c:7100:1fe:1c8:c8aa:4ecc:e2' });

		var fIngress = E('select', { 'class': 'cbi-input-select' });
		var seenIf = {};
		(ifaces || []).forEach(function(iface) {
			if (iface.interface && iface.interface !== 'loopback') {
				seenIf[iface.interface] = true;
				fIngress.appendChild(E('option', {
					'value': iface.interface,
					'selected': ((m && m.ingress) || 'lan') === iface.interface ? 'selected' : null
				}, iface.interface + (iface.l3_device ? (' (' + iface.l3_device + ')') : '')));
			}
		});
		if (!seenIf['lan']) fIngress.appendChild(E('option', { 'value': 'lan' }, 'lan'));

		var fSources = E('textarea', { 'class': 'cbi-input-textarea', 'rows': '3', 'placeholder': '每行一个 CIDR，例如：\n192.168.15.0/24\n192.168.159.0/24' }, (m && m.sources ? m.sources.join('\n') : '192.168.15.0/24\n192.168.159.0/24'));
		var fAllPorts = E('input', { 'type': 'checkbox', 'checked': (!m || m.all_ports) ? 'checked' : null });
		var fIcmp = E('input', { 'type': 'checkbox', 'checked': (!m || m.icmp_echo) ? 'checked' : null });
		var errBox = E('div', { 'style': 'color:#cf222e;margin-top:8px;' });

		ui.showModal(isNew ? '新建映射' : ('编辑映射：' + m.name), [
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '配置 ID'), E('div', { 'class': 'cbi-value-field' }, fId) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '启用'), E('div', { 'class': 'cbi-value-field' }, fEnabled) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '名称'), E('div', { 'class': 'cbi-value-field' }, fName) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '虚拟 IPv4'), E('div', { 'class': 'cbi-value-field' }, fIPv4) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '目标 IPv6'), E('div', { 'class': 'cbi-value-field' }, fIPv6) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '接入接口'), E('div', { 'class': 'cbi-value-field' }, fIngress) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '允许来源网段'), E('div', { 'class': 'cbi-value-field' }, fSources) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '全部 TCP/UDP 端口'), E('div', { 'class': 'cbi-value-field' }, fAllPorts) ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, '允许 ICMP Echo (Ping)'), E('div', { 'class': 'cbi-value-field' }, fIcmp) ]),
			errBox,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, '取消'),
				' ',
				E('button', {
					'class': 'cbi-button cbi-button-save',
					'click': function(ev) {
						var saveBtn = ev.currentTarget;
						var id = fId.value.trim();
						var name = fName.value.trim();
						var ipv4 = fIPv4.value.trim();
						var ipv6 = fIPv6.value.trim();
						var srcs = fSources.value.split(/[\n,]+/).map(function(s) { return s.trim(); }).filter(Boolean);

						if (!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(id)) {
							errBox.textContent = '配置 ID 须以字母开头，仅含字母/数字/下划线';
							return;
						}
						if (isNew && (data.mappings || []).some(function(x) { return x.id === id; })) {
							errBox.textContent = '配置 ID 已存在：' + id;
							return;
						}
						if (!name) { errBox.textContent = '名称不能为空'; return; }
						if (!isValidIPv4(ipv4)) { errBox.textContent = '虚拟 IPv4 格式无效'; return; }
						if (!isUsableVirtualIPv4(ipv4)) { errBox.textContent = '虚拟 IPv4 不可用：不能是 0.0.0.0/8、127.0.0.0/8 或组播/保留地址 (224.0.0.0 及以上)'; return; }
						if (!isValidIPv6(ipv6)) { errBox.textContent = '目标 IPv6 格式无效'; return; }
						var v6bad = ipv6Unusable(ipv6);
						if (v6bad) { errBox.textContent = '目标 IPv6 不可用：' + v6bad; return; }
						if (srcs.length === 0 || !srcs.every(isValidCIDR4)) {
							errBox.textContent = '允许来源网段必须为有效的 IPv4 CIDR（每行一个）';
							return;
						}

						errBox.textContent = '';
						withBusy(saveBtn, function() {
							return callSaveMapping(id, fEnabled.checked, name, ipv4, ipv6, fIngress.value, srcs, fAllPorts.checked, fIcmp.checked, data.saved_version).then(function(res) {
								if (!res.ok) {
									errBox.textContent = res.error || '保存失败';
									return;
								}
								ui.hideModal();
								ui.addNotification(null, E('p', '已保存配置（尚未生效，请点击“应用配置”）。'), 'info');
								return callStatus().then(function(fresh) { self.renderBody(fresh, ifaces); });
							}).catch(function(err) {
								errBox.textContent = '请求失败：' + ((err && err.message) || err);
							});
						});
					}
				}, '保存（待应用）')
			])
		]);
	},

	render: function(results) {
		var data = results[0] || {};
		var ifaces = results[1] || [];
		this.rootEl = E('div', { 'id': 'v6map-root' });
		this.renderBody(data, ifaces);
		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'IPv4 → IPv6 整地址映射'),
			E('div', { 'class': 'cbi-map-descr' }, '通过 Jool SIIT (EAMT) 为局域网分配虚拟 IPv4 并映射至远端 IPv6 全端口服务。保存后需点击“应用配置”生效。'),
			this.rootEl
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
