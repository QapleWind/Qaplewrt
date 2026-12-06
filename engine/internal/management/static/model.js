(function(root){
  'use strict';
  const clone=v=>JSON.parse(JSON.stringify(v));
  const get=(obj,path)=>path.split('.').reduce((a,k)=>a?.[k],obj);
  function set(obj,path,value){const keys=path.split('.');let target=obj;for(const k of keys.slice(0,-1)){if(target[k]==null)target[k]={};target=target[k]}target[keys.at(-1)]=value}
  const list=v=>v.split(/[\n,]/).map(s=>s.trim()).filter(Boolean);
  function parse(value,type){
    if(type==='list')return list(value);
    if(type==='ints'){return list(value).map(s=>{if(!/^\d+$/.test(s))throw Error('请输入非负整数列表');return Number(s)})}
    if(type==='zeroNumber'&&value.trim()==='')return 0;
    if(type==='number'||type==='nullableNumber'||type==='zeroNumber'){if(value.trim()===''&&type==='nullableNumber')return null;if(!/^-?\d+$/.test(value)||!Number.isSafeInteger(Number(value)))throw Error('请输入有效整数');return Number(value)}
    if(type==='nullable')return value.trim()||null;
    if(type==='members')return list(value).map((s,i)=>{const [egress,priority,...rest]=s.split('=');if(rest.length||!egress||priority!==undefined&&!/^\d+$/.test(priority))throw Error('成员格式：出口ID=优先级');return {egress:egress.trim(),priority:priority===undefined?(i+1)*10:Number(priority)}});
    if(type==='refs'){const refs={};for(const line of list(value)){const [key,v,...rest]=line.split('=');if(!key||!v||rest.length||!/^secret:\/\/[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/.test(v)||v.includes('..'))throw Error('凭据仅接受 字段=secret://引用，禁止粘贴密码或私钥');refs[key]=v}return refs}
    return value;
  }
  function format(value,type){if(type==='members')return (value||[]).map(m=>m.egress+'='+m.priority).join('\n');if(type==='refs')return Object.entries(value||{}).map(([k,v])=>k+'='+v).join('\n');if(Array.isArray(value))return value.join('\n');return value??''}
  function update(existing,fields,values){const out=clone(existing);for(const [path,,type]of fields)set(out,path,type==='bool'?Boolean(values[path]):parse(values[path]??'',type));return out}
  function addPreset(config,preset){if(config.applications.some(a=>a.id===preset.id))throw Error('目录中已有此应用 ID');const next=clone(config);next.applications.push({id:preset.id,category:preset.category||'imported',domains:{exact:clone(preset.domain||[]),suffix:clone(preset.domain_suffix||preset.domains||[]),exclude:[]},ipv4_cidrs:clone(preset.ip_cidr||[]),ipv6_cidrs:[],asns:[],source:'SDWAN preset; checked 2026-10-12; '+(preset.sources||[]).map(s=>s.url).join(' '),coverage:preset.coverage||preset.description||'partial'});return next}
  const api={clone,get,set,list,parse,format,update,addPreset};root.HPCModel=api;if(typeof module!=='undefined')module.exports=api;
})(typeof globalThis!=='undefined'?globalThis:this);
