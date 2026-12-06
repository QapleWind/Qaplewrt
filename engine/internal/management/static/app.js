/* Local-only management UI; SDWAN catalog reuse under docs/licenses/sdwan-MIT.txt. */
(() => {'use strict';
const M=HPCModel,$=id=>document.getElementById(id);
let config,revision=0,token='',dirty=false,page='overview';
const pages={overview:'概览',sources:'来源范围',applications:'应用目录',egresses:'出口与线路',groups:'线路组',policies:'业务规则',dns:'DNS 规划',preview:'编译预览',explain:'策略解释',transfer:'导入与导出',advanced:'高级全文编辑'};
const fields={
 sources:[['id','来源 ID'],['ipv4_cidrs','IPv4 网段（每行一个）','list'],['ipv6_cidrs','IPv6 网段','list'],['vlan_ids','VLAN ID','ints'],['includes','包含的来源 ID','list']],
 applications:[['id','应用 ID'],['category','分类'],['domains.exact','精确域名','list'],['domains.suffix','后缀域名（含域名自身）','list'],['domains.exclude','排除域名','list'],['ipv4_cidrs','IPv4 目标网段','list'],['ipv6_cidrs','IPv6 目标网段','list'],['asns','ASN','ints'],['source','资料来源'],['coverage','覆盖范围 / 限制']],
 egresses:[['id','出口 ID'],['type','类型','select',['wireguard','software','delegated','legacy_default','block']],['node','部署节点 ID'],['enabled','启用意图','bool'],['ownership','资源所有者'],['underlay','物理承载 ID'],['interface','接口规划（未知留空）'],['software_node','软件节点 ID'],['adapter','委派适配器'],['endpoint_secret_ref','端点引用（不读取）'],['region_label','地区标签（未验证）'],['address_families','地址族','list']],
 underlays:[['id','承载 ID'],['interface','接口规划（未知留空）'],['route_owner','路由所有者']],
 software:[['id','软件节点 ID'],['name','名称'],['protocol','协议','select',['direct','socks','shadowsocks','trojan','vless','wireguard']],['server','服务器 IP / 域名'],['port','端口（direct 填 0）','number'],['method','SS 加密方法'],['flow','VLESS flow'],['tls_server_name','TLS 服务名称'],['secret_refs','凭据引用（每行 字段=secret://引用）','refs'],['wireguard.addresses','WireGuard 本地地址（每行 CIDR）','list'],['wireguard.allowed_ips','WireGuard AllowedIPs','list'],['wireguard.dns','WireGuard DNS（仅作展示）','list'],['wireguard.mtu','WireGuard MTU（默认 1380）','nullableNumber'],['wireguard.listen_port','WireGuard 监听端口（默认 0）','nullableNumber'],['wireguard.keepalive','WireGuard Keepalive（默认 0）','nullableNumber']],
 groups:[['id','线路组 ID'],['selector','选择方式','select',['fixed','manual','priority_failover','delegate_dwsplit']],['members','成员（每行 出口ID=优先级）','members'],['selected','手动选中出口 ID'],['fail_action','失败动作','select',['block','preserve_existing_behavior','legacy_default']],['allow_direct_fallback','明确允许直连回退','bool']],
 policies:[['id','规则 ID'],['enabled','启用','bool'],['priority','优先级（200–999，数值小的先匹配）','number'],['match.source_scope','来源 ID'],['match.address_families','地址族','list'],['match.applications','应用 ID','list'],['match.ipv4_cidrs','目标 IPv4 网段','list'],['match.ipv6_cidrs','目标 IPv6 网段','list'],['match.asns','目标 ASN','ints'],['match.regions','目标地区','list'],['match.carriers','目标运营商','list'],['match.any_destination','匹配任意目标','bool'],['action.egress_group','出口组 ID'],['terminal','首次命中终止','bool']],
 dnsroutes:[['id','DNS 路由 ID'],['domains.exact','精确域名','list'],['domains.suffix','后缀域名','list'],['domains.exclude','排除域名','list'],['source_scope_ids','来源 ID（普通 AGH 无法等价投影）','list'],['resolver_ref','解析端点 ID'],['business_rule_refs','关联业务规则 ID','list'],['business_priority','业务优先级（规划，留空表示未指定）','zeroNumber']],
 dnsrecords:[['id','记录 ID'],['name','本地名称 / 反向名称'],['type','记录类型','select',['A','PTR']],['value','记录值']]
};
const paths={sources:'source_scopes',applications:'applications',egresses:'egresses',underlays:'underlays',software:'management.software_nodes',groups:'egress_groups',policies:'policies',dnsroutes:'management.dns_preview.managed_routes',dnsrecords:'management.dns_preview.local_records'};
const defaults={sources:{ipv4_cidrs:[],ipv6_cidrs:[],vlan_ids:[],includes:[]},applications:{domains:{exact:[],suffix:[],exclude:[]},ipv4_cidrs:[],ipv6_cidrs:[],asns:[],source:'user_local',coverage:'partial'},egresses:{type:'software',enabled:false,ownership:'planning_only',address_families:['ipv4']},software:{protocol:'socks',port:1080,secret_refs:{}},groups:{selector:'priority_failover',members:[],fail_action:'block',allow_direct_fallback:false},policies:{enabled:true,priority:400,match:{address_families:['ipv4'],applications:[],ipv4_cidrs:[],ipv6_cidrs:[],asns:[],regions:[],carriers:[],any_destination:false},action:{egress_group:''},terminal:true},dnsroutes:{domains:{exact:[],suffix:[],exclude:[]},source_scope_ids:[],business_rule_refs:[],query_conditions:{destination_cidrs:[],asns:[],regions:[]},business_priority:0},dnsrecords:{type:'A'}};
function el(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n}
function button(label,fn,cls){const b=el('button',label,cls);b.type='button';b.addEventListener('click',()=>run(fn));return b}
function message(s,error=false){$('message').textContent=s;$('message').className=error?'error':''}
function result(v,note){
  $('result-wrap').hidden=false;
  $('result').textContent=JSON.stringify(v,null,2);
  $('result-details').open=false;
  $('result-note').textContent=note||'离线结果；未发布、未执行、未验证设备。';
  const root=$('result-summary');root.replaceChildren();
  const report=v.validation||(typeof v.valid==='boolean'?v:null);
  if(report)root.append(card(report.valid?'草稿结构与引用校验通过':'草稿存在需要修正的配置','校验通过仍需完成后端适配和实际验证。'));
  if(v.dns&&v.sing_box&&v.carrier){
    const states={rendered:'已生成离线片段',symbolic_only:'端点或规划待补充',unsupported:'当前适配器不支持',invalid:'配置需要修正',intent_only:'仅生成规划'};
    const grid=el('div',undefined,'grid');
    for(const [title,artifact]of [['DNS',v.dns],['软件转发核心',v.sing_box],['网络选路',v.carrier]])grid.append(card(title,states[artifact.projection_status]||'未知'));
    root.append(grid);
    const names={dns_exact_projection_unsupported:'精确域名不能改成范围更大的后缀规则。',dns_exclusion_projection_unsupported:'当前 DNS 适配器不能保留排除条件。',dns_source_domain_projection_unsupported:'普通 AGH 转发不能保留指定来源与域名的组合条件。',dns_endpoint_unresolved:'解析端点尚未填写完整。',dns_local_record_conflict:'同名同类型的本地记录存在冲突。',dns_local_record_invalid:'本地 A 或反向记录格式不正确。',dns_strict_fallback_conflict:'严格失败模式与备用解析配置冲突。',dns_order_projection_unsupported:'父子域的业务顺序不能直接转换为解析器规则。'};
    for(const diagnostic of v.dns.diagnostics||[]){if(names[diagnostic.code])root.append(el('p',names[diagnostic.code],'notice'))}
  }
  if(v.decision){
    const d=v.decision,actions={block:'阻断',select_egress:'选择出口',delegate_dwsplit:'交给既有运营商选路',preserve_existing_behavior:'保留既有行为',legacy_default_fallback:'使用明确允许的默认回退',indeterminate:'证据不足，无法确定'};
    root.append(card('模拟动作：'+(actions[d.outcome]||'未知'),'命中规则：'+(d.policy||'无')+' · 线路组：'+(d.egress_group||'无')));
    if(d.egress)root.append(el('p','模拟出口：'+d.egress+(d.underlay?' · 承载：'+d.underlay:'')));
    root.append(el('p','实际出口与实际健康：未知。以上只使用当前草稿和你提供的模拟条件。','notice'));
  }
  if(v.config)root.append(card('导入检查完成','可采用为当前草稿；仍需点击保存才会写入本机。'));
  if(v.disposition){const labels={retained_only:'已保留旧配置供核对，尚不能等价转换为统一草稿。',software_profile_only:'已解析软件节点规划；凭据引用未读取，尚未验证连接。',rejected:'导入被拒绝，当前草稿未改变。'};root.append(card('导入结果',labels[v.disposition]||'需要进一步核对。'))}
  if(report&&!report.valid)root.append(el('p','请展开完整诊断定位无效字段、引用或冲突。','notice'));
}
async function run(fn){try{await fn()}catch(e){message(e.message,true)}}
async function api(path,method='GET',body){const r=await fetch('/api/v1/'+path,{method,headers:method==='GET'?{}:{'Content-Type':'application/json','X-HPC-Session':token},body:body===undefined?undefined:JSON.stringify(body)});const d=await r.json();if(!r.ok)throw Error(d.error||'操作失败');return d}
function changed(){dirty=true;message('已更新当前草稿；保存后才会写入本机。');render()}
function card(title,text){const c=el('div',undefined,'card');c.append(el('h2',title));if(text)c.append(el('p',text,'muted'));return c}
function listView(kind,title){const c=card(title);c.append(button('添加'+title,()=>edit(kind,-1),'primary'));const items=M.get(config,paths[kind])||[];if(!items.length)c.append(el('div','尚无配置。','empty'));items.forEach((item,index)=>{const row=el('div',undefined,'row'),info=el('div');info.append(el('h3',item.id||'未命名'),el('p',summary(kind,item)));const actions=el('div',undefined,'actions');actions.append(button('编辑',()=>edit(kind,index)),button('删除',()=>{if(confirm('从当前草稿删除 '+item.id+'？引用它的配置可能需要调整。')){items.splice(index,1);changed()}},'danger'));row.append(info,actions);c.append(row)});return c}
function summary(kind,x){if(kind==='sources')return [...(x.ipv4_cidrs||[]),...(x.ipv6_cidrs||[])].join(' · ');if(kind==='applications')return [...(x.domains?.exact||[]),...(x.domains?.suffix||[])].join(' · ')+' | '+x.coverage;if(kind==='policies'){const m=x.match||{},targets=m.any_destination?'任意目标':[...(m.applications||[]),...(m.ipv4_cidrs||[]),...(m.ipv6_cidrs||[]),...(m.asns||[]).map(v=>'ASN '+v),...(m.regions||[]),...(m.carriers||[])].join(' OR ')||'未设置目标';return '优先级 '+x.priority+' · '+m.source_scope+' AND ('+targets+') → '+x.action?.egress_group;}if(kind==='groups')return x.selector+' · '+(x.members||[]).map(m=>m.egress).join(' → ')+' | 失败 '+x.fail_action;return x.protocol||x.type||x.interface||x.resolver_ref||'配置态 / 未验证'}
function edit(kind,index){const arr=M.get(config,paths[kind])||[];openForm(index<0?'新增':'编辑 '+(arr[index]?.id||''),fields[kind],index<0?(defaults[kind]||{}):arr[index],v=>{if(index<0){arr.push(v);M.set(config,paths[kind],arr)}else arr[index]=v;changed()})}
function openForm(title,spec,obj,onSubmit){$('editor-title').textContent=title;const container=$('fields');container.replaceChildren();const controls={};spec.forEach(([path,label,type,options])=>{const id='field-'+path.replaceAll('.','-');const l=el('label',label);l.htmlFor=id;let input;if(type==='select'){input=el('select');for(const o of options){const n=el('option',o);n.value=o;input.append(n)}}else if(['list','ints','members','refs'].includes(type)){input=el('textarea')}else{input=el('input');input.type=type==='bool'?'checkbox':type?.includes('umber')?'number':'text'}input.id=id;input.name=path;input.value=M.format(M.get(obj,path),type);if(type==='bool')input.checked=Boolean(M.get(obj,path));controls[path]=input;container.append(l,input)});container.append(el('p','更新当前草稿后可校验和预览；点击页面上方保存才会写入本地。','field-help'));$('editor-form').onsubmit=e=>{e.preventDefault();run(()=>{const values={};for(const [path,,type]of spec)values[path]=type==='bool'?controls[path].checked:controls[path].value;const updated=M.update(obj,spec,values);if(spec===fields.software){if(updated.protocol!=='wireguard')delete updated.wireguard;else{updated.wireguard.mtu??=1380;updated.wireguard.listen_port??=0;updated.wireguard.keepalive??=0}}onSubmit(updated);$('editor').close()})};$('editor').showModal()}
function overview(root){root.append(el('div','这是一份离线配置草稿。实际运行状态均未知，页面没有发布或设备控制入口。','notice'));const grid=el('div',undefined,'grid');for(const [label,n]of [['来源范围',config.source_scopes.length],['应用',config.applications.length],['逻辑出口',config.egresses.length],['业务规则',config.policies.length]]){const c=card(label);c.append(el('div',String(n),'metric'));grid.append(c)}root.append(grid);const c=card(config.metadata.name,'配置版本 '+config.metadata.version+' · 示例 '+config.metadata.illustrative_only);c.append(el('p','规则按优先级首次命中。来源 AND 地址族 AND（应用 OR 目标网段 OR ASN OR 地区 OR 运营商）。应用与目标地区同时填写表示 OR。'),el('p','软件节点、物理承载与部署节点分别管理。组名和地区标签不证明真实出口位置。'));root.append(c)}
function dns(root){if(!config.management?.dns_preview){const c=card('DNS 规划未设置','可导入附带的 management.yaml 示例，或在高级全文编辑中添加明确的 DNS 规划。');root.append(c);return}const d=config.management.dns_preview;const c=card('统一 DNS 规划','仅生成受限 AGH 配置片段。来源身份、动态绑定、TTL、重启恢复和生效确认尚未实现。');c.append(el('p','默认：'+d.default_action+' · 端点：'+(d.service_endpoint.address||'未知')+' · '+d.upstream_mode),button('编辑 DNS 基本规划',()=>openForm('DNS 基本规划',[
['profile_id','规划 ID'],['scope','作用范围（uniform）'],['address_family','地址族'],['default_action','默认动作'],['upstream_mode','上游模式','select',['load_balance','parallel']],['service_endpoint.id','软件解析端点 ID'],['service_endpoint.address','软件解析 IP（未知留空）','nullable'],['service_endpoint.port','端口（未知留空）','nullableNumber'],['service_endpoint.transport','传输','select',['tcp','udp']],['service_endpoint.provenance','端点资料来源'],['local_namespaces','受保护本地域名','list'],['cache.enabled','启用缓存','bool'],['cache.size_bytes','缓存字节数','number'],['cache.ttl_policy','TTL 规划'],['cache.serve_stale','返回过期缓存（预览不支持）','bool'],['strict_managed_failure','受管 DNS 严格失败','bool'],['requirements.original_client_identity','要求原客户端身份','bool'],['requirements.response_ack','要求应答确认','bool'],['requirements.restart_restore','要求重启恢复','bool'],['requirements.dhcp_lease_binding','要求租约关联','bool'],['requirements.dynamic_ip_bindings','要求动态 IP 关联','bool'],['requirements.shared_ip_distinct_actions','要求共享 IP 区分动作','bool']
],d,v=>{config.management.dns_preview=v;changed()})));root.append(c,listView('dnsroutes','DNS 路由'),listView('dnsrecords','本地记录'));const upstream=card('国内默认上游','每条上游使用明确 IP、端口和资料来源；不进行解析或连接。');d.domestic_upstreams.forEach((x,i)=>{const row=el('div',undefined,'row');row.append(el('p',x.id+' · '+(x.address||'未知')),button('编辑',()=>openForm('国内默认上游',[['id','上游 ID'],['address','IP（未知留空）','nullable'],['port','端口','nullableNumber'],['transport','传输','select',['udp','tcp']],['provenance','资料来源']],x,v=>{d.domestic_upstreams[i]=v;changed()})));upstream.append(row)});upstream.append(button('添加上游',()=>openForm('新增上游',[['id','上游 ID'],['address','IP','nullable'],['port','端口','nullableNumber'],['transport','传输','select',['udp','tcp']],['provenance','资料来源']],{port:53,transport:'udp'},v=>{d.domestic_upstreams.push(v);changed()})));root.append(upstream)}
function presets(root){const c=card('复用 SDWAN 应用预设','仅加入应用目录，不自动创建规则或选择出口。目录覆盖有限，检查日期 2026-10-12。');const catalog=globalThis.SDWAN_POLICY_PRESETS;for(const p of catalog?.items||[]){const row=el('div',undefined,'row');row.append(el('p',p.name+' · '+(p.summary||p.coverage||p.description||'')),button('加入应用目录',()=>{config=M.addPreset(config,p);changed()}));c.append(row)}root.append(c)}
function explain(root) {
  const c = card('离线策略解释', '域名由你提供；不会查询 DNS。健康选项仅生成模拟快照。');
  const f = el('form');
  f.onsubmit = event => event.preventDefault();
  for (const [id, label, value] of [
    ['source_ip', '来源 IP', '192.0.2.20'],
    ['destination_ip', '目标 IP', '198.51.100.10'],
    ['domain', '域名（可留空）', 'ai.example']
  ]) {
    const labelNode = el('label', label);
    labelNode.htmlFor = id;
    const input = el('input');
    input.id = id;
    input.value = value;
    f.append(labelNode, input);
  }
  const labelNode = el('label', '模拟健康');
  labelNode.htmlFor = 'health';
  const select = el('select');
  select.id = 'health';
  for (const [value, label] of [
    ['unknown', '未知（不提供健康）'], ['healthy', '合成：全部健康'],
    ['down', '合成：全部失败'], ['expired', '合成：健康但已过期']
  ]) {
    const option = el('option', label);
    option.value = value;
    select.append(option);
  }
  f.append(labelNode, select, button('解释当前草稿', async () => {
    let health = null;
    if (select.value !== 'unknown') {
      const at = new Date();
      health = {
        schema_version: 1, evaluated_at: at.toISOString(), max_age_seconds: 30,
        members: config.egresses.filter(e => ['wireguard', 'software'].includes(e.type)).map(e => ({
          egress: e.id, state: select.value === 'down' ? 'down' : 'healthy',
          observed_at: new Date(at.getTime() - (select.value === 'expired' ? 120000 : 1000)).toISOString(),
          reason: 'synthetic_fixture'
        }))
      };
    }
    const response = await api('explain', 'POST', {
      config, query: {
        source_ip: $('source_ip').value, destination_ip: $('destination_ip').value,
        domain: $('domain').value, address_family: 'ipv4'
      }, health
    });
    result(response, '模拟结果，不代表任何真实连接或健康状态。');
  }));
  c.append(f);
  root.append(c);
}
function transfer(root){const c=card('导入预览','PolicyBundle YAML/JSON 可以往返；旧 SDWAN 仅保留并诊断，不自动转换；WireGuard 仅接受 secret:// 引用模式。禁止粘贴真实密码、认证链接或私钥。');const s=el('select');s.id='import-format';for(const [value,label]of [['yaml','PolicyBundle YAML'],['json','PolicyBundle JSON'],['sdwan','旧 SDWAN：保守迁移检查'],['wireguard','WG：仅凭据引用模式']]){const o=el('option',label);o.value=value;s.append(o)}const t=el('textarea');t.id='import-text';t.className='code';t.setAttribute('aria-label','本地配置导入内容');t.spellcheck=false;const file=el('input');file.type='file';file.accept='.yaml,.yml,.json,.conf';file.setAttribute('aria-label','选择本地配置文件');file.onchange=()=>run(async()=>{if(file.files[0]){if(file.files[0].size>4*1024*1024)throw Error('文件超过 4 MiB');t.value=await file.files[0].text()}});let pending=null;const adopt=button('采用导入预览为当前草稿',()=>{if(pending?.config){config=pending.config;changed()}else if(pending?.software_node){config.management??={software_nodes:[],default_group:''};config.management.software_nodes??=[];if(config.management.software_nodes.some(n=>n.id===pending.software_node.id))throw Error('软件节点 ID 已存在，请先在草稿中重命名');config.management.software_nodes.push(pending.software_node);changed()}else throw Error('该输入只能保留检查，不能等价转换为当前草稿')});adopt.disabled=true;c.append(s,file,t,button('检查并预览导入',async()=>{pending=null;adopt.disabled=true;$('result-wrap').hidden=true;pending=await api('import','POST',{format:s.value,text:t.value});t.value='';adopt.disabled=!(pending.config||pending.software_node);result(pending,'导入检查未保存；旧 SDWAN 需要显式迁移上下文，当前只保留已知字段。')}),adopt);root.append(c);const out=card('导出已保存的本地草稿','当前未保存修改不包含在导出中。');for(const type of ['yaml','json']){const a=el('a','下载 '+type.toUpperCase(),'button');a.href='/api/v1/export?format='+type;a.download='policy-bundle.'+type;out.append(a)}root.append(out)}
function advanced(root){const c=card('高级全文编辑','保留模型中的所有字段。仅接受 PolicyBundle JSON；YAML 请使用导入。修改后仍需保存本地草稿。');const t=el('textarea');t.id='advanced-json';t.className='code';t.value=JSON.stringify(config,null,2);t.setAttribute('aria-label','完整配置 JSON');c.append(t,button('检查并采用全文修改',async()=>{const d=await api('import','POST',{format:'json',text:t.value});config=d.config;dirty=true;render();result(d.validation)}));root.append(c)}
function render(){if(!config)return;$('title').textContent=pages[page];$('revision').textContent='版本 '+revision+(dirty?' · 未保存':' · 本地已保存');$('save').disabled=!dirty;for(const b of $('nav').children)b.classList.toggle('active',b.dataset.page===page);const root=$('content');root.replaceChildren();$('result-wrap').hidden=true;switch(page){case'overview':overview(root);break;case'egresses':root.append(listView('egresses','逻辑出口'),listView('underlays','物理承载'),listView('software','软件节点'));break;case'dns':dns(root);break;case'preview':{const c=card('编译当前草稿','三类结果共享同一配置与业务计划摘要。DNS 可生成受限片段，sing-box 和网络侧保留未降级策略意图，均不可执行。');c.append(button('生成离线预览',async()=>result(await api('preview','POST',{config})),'primary'));root.append(c);break}case'explain':explain(root);break;case'transfer':transfer(root);break;case'advanced':advanced(root);break;default:root.append(listView(page,pages[page]));if(page==='applications')presets(root)}}
async function load(){const d=await api('draft');config=d.config;revision=d.revision;dirty=false;render();message('已载入本地草稿；实际运行状态未知。')}
for(const [key,label]of Object.entries(pages)){const b=button(label,()=>{page=key;message('');render()});b.dataset.page=key;$('nav').append(b)}
$('close-editor').onclick=()=>$('editor').close();$('reload').onclick=()=>run(async()=>{if(!dirty||confirm('放弃当前未保存修改并重新载入？'))await load()});$('validate').onclick=()=>run(async()=>result(await api('validate','POST',{config}),'校验当前草稿；校验通过不代表可以部署。'));$('save').onclick=()=>run(async()=>{const d=await api('draft','PUT',{config,expected_revision:revision});config=d.config;revision=d.revision;dirty=false;render();message('已保存到本机专用草稿目录；未发布。');result(d.validation)});window.addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue=''}});
run(async()=>{token=(await api('session')).token;await load()});
})();
