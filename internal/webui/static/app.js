"use strict";
const $ = id => document.getElementById(id);
function node(tag, value, cls) {
  const el = document.createElement(tag);
  if (value != null) el.textContent = value;
  if (cls) el.className = cls;
  return el;
}
const text = (id, value) => { $(id).textContent = value; };
const pageSize = 20;
let page = 1, paused = false, busy = false, queued = false, selected, closing, last, data;
let logs = [], cursor = 0, limit = 100, samples = [], lost = 0;
const isLogs = () => location.hash === '#logs';
const isTopology = () => location.hash === '#topology';
const expanded = new Set();
const directions = [
  ['outbound_tx', '目标侧发送', '#435d75', []],
  ['outbound_rx', '目标侧接收', '#08765e', []],
  ['inbound_rx', '客户端侧接收', '#648cb6', [4, 4]],
  ['inbound_tx', '客户端侧发送', '#28ae90', [4, 4]]
];
const pathNames = {mixed: 'Mixed · 直接接入', 'mixed-proxy': 'Mixed · 前置代理', tun: 'TUN · 透明接入'};
const stageNames = {client: '客户端', 'front-proxy': '可信前置代理', mixed: 'Mixed', tc: 'TC', tun: 'TUN', direct: 'Direct', target: '目标服务'};
const pathViews = new Map();
let topologySample;
const fmt = n => String(n).padStart(2, '0');
function duration(ms) {
  const sec = Math.max(0, Math.floor(ms / 1000));
  return [Math.floor(sec / 3600), Math.floor(sec / 60) % 60, sec % 60].map(fmt).join(':');
}
function bytes(n) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let u = 0;
  while (n >= 1024 && u < units.length - 1) { n /= 1024; u++; }
  return n.toFixed(u && n < 100 ? 1 : 0) + ' ' + units[u];
}
function rate(id, n) {
  const [num, unit] = bytes(n).split(' ');
  $(id).replaceChildren(num, node('span', ' ' + unit + '/s'));
}
function trafficRates(current, previous, seconds) {
  return Object.fromEntries(directions.map(([key]) => [key, previous ? Math.max(0, current[key] - previous[key]) / seconds : 0]));
}
function draw() {
  const canvas = $('chart');
  const w = canvas.clientWidth, h = canvas.clientHeight, ratio = window.devicePixelRatio || 1;
  if (!w || !h) return;
  canvas.width = w * ratio;
  canvas.height = h * ratio;
  const ctx = canvas.getContext('2d');
  ctx.scale(ratio, ratio);
  const base = h - 20;
  ctx.font = '11px system-ui';
  ctx.fillStyle = '#728389';
  ctx.strokeStyle = '#e3ebeb';
  ctx.lineWidth = 1;
  for (let i = 0; i < 4; i++) {
    const y = base - (base - 6) * i / 3;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    ctx.textAlign = i === 0 ? 'left' : i === 3 ? 'right' : 'center';
    ctx.fillText(i === 3 ? '现在' : '−' + (60 - i * 20) + 's', w * i / 3, h - 2);
  }
  if (!samples.length) return;
  const max = Math.max(1, ...samples.flatMap(s => Object.values(s.rates))) * 1.08;
  const x = s => w - (samples.at(-1).time - s.time) / 60000 * w;
  for (const [key, , color, dash] of directions) {
    const y = s => base - s.rates[key] / max * (base - 6);
    ctx.beginPath();
    samples.forEach(s => ctx.lineTo(x(s), y(s)));
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.setLineDash(dash); ctx.stroke();
    ctx.fillStyle = color;
    ctx.fillRect(w - 3, y(samples.at(-1)) - 1, 3, 2);
  }
}
new ResizeObserver(draw).observe($('chart'));
function update(snapshot) {
  const time = Date.now();
  if (last && snapshot.started !== last.started) {
    samples=[]; logs=[]; cursor=0; lost=0; last=null; expanded.clear();
    topologySample = null;
    $('details').close(); $('confirm').close();
  }
  const dt = last ? Math.max((time-last.time)/1000, .01) : 1;
  const rates = trafficRates(snapshot.traffic, last ? data.traffic : null, dt);
  const previous = new Map(last ? data.connections.map(c => [c.id, c]) : []);
  for (const c of snapshot.connections) {
    const old = previous.get(c.id);
    if (old && !c.closed) {
      c.rates = trafficRates(c.traffic, old.traffic, dt);
    }
  }
  last={time,started:snapshot.started};
  samples.push({time,rates}); samples=samples.filter(s => time-s.time <= 60000);
  data=snapshot;
  text('uptime','运行时间  '+duration(time-Date.parse(data.started)));
  const active=data.connections.filter(c => !c.closed);
  const tcp=active.filter(c => c.network==='tcp').length;
  text('active',active.length); text('types','TCP '+tcp+'  ·  UDP '+(active.length-tcp));
  $('disconnectAll').disabled=!active.length;
  for (const [key] of directions) {
    rate(key, rates[key]);
    text(key+'_total', '累计 '+bytes(data.traffic[key]));
  }
  draw();
  if (!isLogs() && !isTopology()) renderConnections();
  if ($('details').open) {
    const current=data.connections.find(c=>c.id===selected.id);
    if (current) detail(current);
    else $('details').close();
  }
}
function renderConnections() {
  if (!data) return;
  const q=$('query').value.trim().toLowerCase();
  const entry=$('entry').value;
  const list=data.connections.filter(c =>
    ($('history').checked || !c.closed) &&
    (!$('network').value || c.network.toUpperCase()===$('network').value) &&
    (!entry || (entry==='mixed-all' ? c.entry==='mixed' : c.path===entry)) &&
    [c.id,c.source,c.destination,c.remote,c.proxy_peer,c.protocol,c.association_id].some(v => String(v??'').toLowerCase().includes(q))
  ).sort((a,b) => Number(!!a.closed)-Number(!!b.closed));
  const pages=Math.max(1,Math.ceil(list.length/pageSize));
  page=Math.min(page,pages);
  $('prev').disabled=page===1; $('next').disabled=page===pages;
  text('pages',page+' / '+pages); text('count','共 '+list.length+' 条连接');
  text('noConnections',data.connections.length?'没有匹配的连接':'暂无连接，等待网络请求');
  $('noConnections').hidden=!!list.length;
  const rows=list.slice((page-1)*pageSize,page*pageSize).map(c=>{
    const tr=node('tr');
    const state=node('td',c.closed?'已关闭':'活跃',c.closed?'closed':'');
    state.prepend(node('i'));
    const target=node('td');
    const btn=node('button',c.destination,'target');
    btn.title=c.destination; btn.onclick=()=>detail(c);
    target.append(btn,node('small','#'+c.id+' · '+(c.entry==='tun'?'TUN':'Mixed')));
    const protocol=node('td',c.network.toUpperCase());
    protocol.append(node('small',c.protocol.toUpperCase()));
    const actions=node('td');
    const action=node('button',c.closed?'详情':'断开',c.closed?'plain':'plain danger');
    action.onclick=()=>c.closed?detail(c):confirmClose(c);
    actions.append(action);
    const upload=node('td',bytes(c.upload)), download=node('td',bytes(c.download));
    if (!c.closed) {
      upload.append(node('small',bytes(c.rates?.outbound_tx||0)+'/s'));
      download.append(node('small',bytes(c.rates?.outbound_rx||0)+'/s'));
    }
    tr.append(state,target,node('td',c.source),protocol,upload,download,
      node('td',duration((c.closed?Date.parse(c.closed):last.time)-Date.parse(c.started))),actions);
    return tr;
  });
  $('connections').replaceChildren(...rows);
}
function detail(c) {
  selected=c;
  $('fields').replaceChildren(...[
    ['会话 ID',c.id],['状态',c.closed?'已关闭':'活跃'],['协议',c.protocol.toUpperCase()+' / '+c.network.toUpperCase()],
    ['入口',pathNames[c.path]],['客户端',c.source],
    ...(c.proxy_peer ? [['前置代理',c.proxy_peer]] : []),
    ...(c.association_id ? [['UDP 关联 ID',c.association_id]] : []),
    ['请求目标',c.destination],['实际目标',c.remote||'—'],
    ...directions.map(([key, label]) => [label, bytes(c.traffic[key])]),
    ['开始时间',new Date(c.started).toLocaleString()],['关闭时间',c.closed?new Date(c.closed).toLocaleString():'—']
  ].flatMap(([k,v])=>[node('dt',k),node('dd',v)]));
  $('disconnect').hidden=!!c.closed;
  if (!$('details').open) $('details').showModal();
}
function showPath(id) {
  $('entry').value = id;
  $('history').checked = false;
  $('network').value = '';
  $('query').value = '';
  page = 1;
  location.hash = 'connections';
}
function addPath(path) {
  const article = node('article', null, 'topology-path');
  const title = node('div', null, 'path-heading');
  const active = node('small');
  const open = node('button', '查看连接');
  open.setAttribute('aria-label', '查看 '+pathNames[path.id]+' 的连接');
  open.onclick = () => showPath(path.id);
  title.append(node('h3', pathNames[path.id]), active, open);

  const stages = node('ol', null, 'path-stages');
  stages.append(...path.via.map(stage => node('li', stageNames[stage] ?? stage)));
  const traffic = node('dl', null, 'path-traffic');
  const values = Object.fromEntries(directions.map(([key, label]) => {
    const metric = node('div');
    const value = node('dd', '—');
    metric.append(node('dt', label, 'swatch '+key), value);
    traffic.append(metric);
    return [key, value];
  }));
  article.append(title, stages, traffic);
  $('topologyPaths').append(article);
  const view = {active, open, values};
  pathViews.set(path.id, view);
  return view;
}
function updateTopology(topology) {
  const time = Date.now();
  const seconds = topologySample ? Math.max((time-topologySample.time)/1000, .01) : 1;
  const paths = new Map();
  for (const path of topology.paths) {
    const view = pathViews.get(path.id) ?? addPath(path);
    const previous = topologySample?.paths.get(path.id);
    const rates = trafficRates(path.traffic, previous, seconds);
    view.active.textContent = path.active+' 条活跃连接';
    view.open.disabled = path.active === 0;
    for (const [key] of directions) {
      view.values[key].textContent = previous ? bytes(rates[key])+'/s' : '—';
      view.values[key].title = '累计 '+bytes(path.traffic[key]);
    }
    paths.set(path.id, path.traffic);
  }
  topologySample = {time, paths};
  $('noTopology').hidden = topology.paths.length > 0;
  text('noTopology', '暂无代理路径');
  text('mixedAddress', 'Mixed 监听 '+topology.mixed_address);

  const network = topology.network;
  if (!network) {
    text('networkStatus', '等待 TC 同步');
    $('topologyNetwork').replaceChildren();
    return;
  }
  text('networkStatus', '更新于 '+new Date(network.updated).toLocaleTimeString());
  const links = [['TUN', network.tun], ['WAN', network.wan], ...network.lan.map(link => ['LAN', link])];
  $('topologyNetwork').replaceChildren(...links.map(([role, link]) => {
    const item = node('li');
    item.append(node('span', role), node('b', link.name || '#'+link.index));
    if (link.tc) item.append(node('small', link.tc.join(' · ')));
    return item;
  }));
}
function confirmClose(c) {
  closing=c;
  text('warning',c?'将断开连接 #'+c.id+'，目标为 '+c.destination+'。':'将断开所有活跃连接，包括当前筛选条件之外的连接。');
  $('confirm').showModal();
}
async function api(path,method='GET') {
  const res=await fetch('/api/'+path,{method,cache:'no-store',signal:AbortSignal.timeout(6000)});
  if (!res.ok) throw new Error(res.status===404?'连接已关闭':'请求失败 ('+res.status+')');
  return res.json();
}
let timer;
function notify(message) {
  clearTimeout(timer); text('notice',message); $('notice').hidden=false;
  timer=setTimeout(()=>$('notice').hidden=true,3000);
}
$('proceed').onclick=async()=>{
  $('proceed').disabled=true;
  try {
    const result=await api('connections'+(closing?'/'+closing.id:''),'DELETE');
    notify('已请求断开 '+result.closed+' 条连接');
  } catch(err) { notify(err.message); }
  finally {
    $('confirm').close(); $('details').close(); $('proceed').disabled=false;
    setTimeout(()=>refresh(true),150);
  }
};
$('cancel').onclick=()=>$('confirm').close();
$('dismiss').onclick=()=>$('details').close();
$('disconnect').onclick=()=>confirmClose(selected);
$('disconnectAll').onclick=()=>confirmClose(null);
$('related').onclick=()=>{
  $('details').close(); $('level').value=''; $('filter').value='trace_id='+selected.id;
  location.hash='logs';
};
$('prev').onclick=()=>{page--;renderConnections()};
$('next').onclick=()=>{page++;renderConnections()};
for (const id of ['query','network','entry','history']) $(id).oninput=()=>{page=1;renderConnections()};

function matchingLogs() {
  const query=$('filter').value.trim().toLowerCase(), level=$('level').value;
  const trace=query.match(/^trace_id=(\d+)$/)?.[1];
  const flows=new Set(trace?logs.filter(l=>String(l.trace_id)===trace&&l.flow_id).map(l=>l.flow_id):[]);
  return logs.filter(l=>(!level||l.level===level) && (trace?
    (l.trace_id!=null?String(l.trace_id)===trace:flows.has(l.flow_id)):
    (!query || l.search.includes(query))));
}
function renderLogs() {
  const list=matchingLogs();
  text('logCount',list.length+' 条记录'+(lost?' · 已跳过 '+lost+' 条':''));
  $('noLogs').hidden=!!list.length;
  text('noLogs',logs.length?'没有匹配的日志':'暂无日志');
  $('more').hidden=list.length<=limit;
  const rows=list.slice(0,limit).map(l=>{
    const row=node('details'),head=node('summary');
    const d=new Date(l.time);
    const time=l.time?d.toTimeString().slice(0,8)+'.'+String(d.getMilliseconds()).padStart(3,'0'):'—';
    head.append(node('time',time),node('b',l.level,l.level),node('strong',l.msg),node('span',l.info));
    row.append(head,node('pre',JSON.stringify(l.raw,null,2)));
    row.open=expanded.has(l.seq);
    row.ontoggle=()=>{if(row.isConnected){if(row.open)expanded.add(l.seq);else expanded.delete(l.seq)}};
    return row;
  });
  $('logs').replaceChildren(...rows);
}
async function readLogs() {
  const result=await api('logs?after='+cursor);
  if (cursor && result.lost) lost+=result.lost;
  cursor=result.cursor;
  const incoming=result.records.map((raw,i)=>{
    const {time,level,msg,...fields}=raw;
    const info=Object.entries(fields).map(([key,v])=>key+'='+v).join('   ');
    return {...raw,raw,seq:cursor-result.records.length+i+1,info,search:(msg+' '+info).toLowerCase()};
  });
  logs=incoming.reverse().concat(logs).slice(0,1024);
  for (const seq of expanded) if(seq<=cursor-1024) expanded.delete(seq);
  if(incoming.length||!logs.length) renderLogs();
}
$('level').oninput=$('filter').oninput=()=>{limit=100;renderLogs()};
$('clear').onclick=()=>{logs=[];lost=0;expanded.clear();renderLogs()};
$('more').onclick=()=>{limit+=100;renderLogs()};
$('export').onclick=()=>{
  const link=node('a');
  link.href=URL.createObjectURL(new Blob([matchingLogs().map(l=>JSON.stringify(l.raw)).join('\n')],{type:'application/x-ndjson'}));
  link.download='xtun-'+Date.now()+'.jsonl'; link.click(); setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
function setState(value,wait) {
  text('state',value); document.body.classList.toggle('wait',wait);
}
async function refresh(force=false) {
  if (busy) {
    if (force) queued=true;
    return;
  }
  if(!force && (paused || document.hidden)) return;
  busy=true;
  try {
    update(await api('connections?history=1'));
    if(isLogs()) await readLogs();
    if(isTopology()) {
      const topology = await api('topology');
      if (isTopology()) updateTopology(topology);
    }
    $('error').hidden=true; setState(paused?'已暂停':'实时更新',paused);
  } catch(err) {
    setState('连接中断',true); $('error').hidden=false;
    text('error','无法更新控制台，正在重试。'+err.message);
  } finally {
    busy=false;
    if (queued) {
      queued=false;
      refresh(true);
    }
  }
}
function route() {
  const log=isLogs(), topology=isTopology(), connections=!log && !topology;
  $('connectionPanel').hidden=$('overview').hidden=!connections;
  $('topologyPanel').hidden=!topology;
  $('logPanel').hidden=!log;
  $('connLink').toggleAttribute('aria-current',connections);
  $('topologyLink').toggleAttribute('aria-current',topology);
  $('logLink').toggleAttribute('aria-current',log);
  text('heading',log?'运行日志':topology?'代理拓扑':'连接管理');
  if (!topology) topologySample = null;
  limit=100;
  if (log) renderLogs();
  if (connections) renderConnections();
  refresh(true);
}
$('pause').onclick=()=>{
  paused=!paused; text('pause',paused?'继续刷新':'暂停刷新');
  if (paused) setState('已暂停',true); else refresh();
};
window.onhashchange=route;
route(); setInterval(()=>refresh(),1000);
