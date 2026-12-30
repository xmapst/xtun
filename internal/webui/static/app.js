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
let view = 'overview', sessionState = 'all', logEvent = '';
const routingPages = {'#routing':'rules','#upstreams':'upstreams','#dns':'dns','#settings':'settings'};
const pageNames = {overview:'网关总览', connections:'连接管理', topology:'代理拓扑', logs:'运行日志', rules:'路由规则', upstreams:'上游代理', dns:'DNS', settings:'通用设置'};
const expanded = new Set();
const directions = [
  ['outbound_tx', '网关 → 出站', []],
  ['outbound_rx', '出站 → 网关', []],
  ['inbound_rx', '客户端 → 网关', [5, 4]],
  ['inbound_tx', '网关 → 客户端', [5, 4]]
];
const theme = getComputedStyle(document.documentElement);
const seriesColors = Object.fromEntries(directions.map(([key]) => [key, theme.getPropertyValue('--'+key.replace('_','-')).trim()]));
const visibleSeries = new Set(directions.map(([key]) => key));
const seriesButtons = document.querySelectorAll('[data-series]');
const pathNames = {mixed: 'Mixed · 直接接入', 'mixed-proxy': 'Mixed · 前置代理', tun: 'TUN · 透明接入'};
const stageNames = {client: '客户端', 'front-proxy': '可信前置代理', mixed: 'Mixed', tc: 'TC', tun: 'TUN', direct: '直连', http: 'HTTP CONNECT', socks5: 'SOCKS5', dns: 'DNS', target: '目标服务'};
const ruleName = rule => ({default:'默认直连','dns-hijack':'DNS 接管'})[rule] || rule || '—';
function outboundName(outbound, address = true) {
  const type = stageNames[outbound.type] ?? outbound.type;
  return [outbound.name===outbound.type ? '' : outbound.name, type, address && outbound.address].filter(Boolean).join(' · ');
}
const pathViews = new Map();
const entryViews = new Map();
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
  const left = 67, top = 9, right = w-9, base = h-23;
  const recent = samples.at(-1)?.time;
  const keys = directions.filter(([key]) => visibleSeries.has(key));
  const peak = Math.max(1024, ...samples.map(sample => Math.max(...keys.map(([key]) => sample.rates[key]))));
  const max = 2 ** Math.ceil(Math.log2(peak));
  ctx.font = '11px '+theme.getPropertyValue('--mono');
  ctx.fillStyle = '#afc2d6';
  ctx.strokeStyle = '#35495f';
  ctx.lineWidth = 1;
  ctx.textAlign = 'right';
  for (let i = 0; i <= 4; i++) {
    const y = base - (base-top)*i/4;
    ctx.beginPath(); ctx.moveTo(left, y); ctx.lineTo(right, y); ctx.stroke();
    ctx.fillText(i ? bytes(max*i/4)+'/s' : '0', left-8, y+4);
  }
  const ticks = w < 480 ? 2 : 4;
  for (let i = 0; i <= ticks; i++) {
    const x = left+(right-left)*i/ticks;
    ctx.beginPath(); ctx.moveTo(x, top); ctx.lineTo(x, base); ctx.stroke();
    ctx.textAlign = i === 0 ? 'left' : i === ticks ? 'right' : 'center';
    ctx.fillText(i === ticks ? '现在' : '−'+(60-60*i/ticks)+'s', x, h-5);
  }
  if (!recent) return;
  const x = sample => right-(recent-sample.time)/60000*(right-left);
  for (const [key, , dash] of keys) {
    const y = sample => base-sample.rates[key]/max*(base-top);
    ctx.beginPath();
    samples.forEach(sample => ctx.lineTo(x(sample), y(sample)));
    ctx.strokeStyle = seriesColors[key]; ctx.lineWidth = 2; ctx.setLineDash(dash); ctx.stroke();
    ctx.fillStyle = seriesColors[key];
    ctx.beginPath(); ctx.arc(right, y(samples.at(-1)), 2.5, 0, 2*Math.PI); ctx.fill();
  }
}
new ResizeObserver(draw).observe($('chart'));
for (const button of seriesButtons) {
  button.onclick = () => {
    const key = button.dataset.series;
    if (visibleSeries.has(key)) {
      if (visibleSeries.size === 1) return;
      visibleSeries.delete(key);
    } else visibleSeries.add(key);
    button.setAttribute('aria-pressed', String(visibleSeries.has(key)));
    draw();
  };
}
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
  text('uptime',duration(time-Date.parse(data.started)));
  const active=data.connections.filter(c => !c.closed);
  const tcp=active.filter(c => c.network==='tcp').length;
  text('active',active.length); text('types','TCP '+tcp+'  ·  UDP '+(active.length-tcp));
  $('disconnectAll').disabled=!active.length;
  for (const key of ['outbound_tx','outbound_rx']) {
    rate(key, rates[key]);
    text(key+'_total', '累计 '+bytes(data.traffic[key]));
  }
  for (const series of seriesButtons) {
    const key = series.dataset.series;
    series.querySelector('small b').textContent = bytes(rates[key])+'/s';
    series.querySelector('small span').textContent = '累计 '+bytes(data.traffic[key]);
  }
  if (view==='overview') { draw(); renderRecent(); }
  if (view==='connections') renderConnections();
  if ($('details').open) {
    const current=data.connections.find(c=>c.id===selected.id);
    if (current) detail(current);
    else $('details').close();
  }
}
function statusCell(c) {
  const cell = node('td',null,'session-state');
  cell.append(node('span', c.closed?'已关闭':'活跃', 'status-chip'+(c.closed?' closed':'')));
  return cell;
}
function targetCell(c) {
  const cell = node('td',null,'session-target');
  const button = node('button', c.destination, 'target');
  button.dataset.session = c.id;
  button.title = c.destination;
  button.onclick = () => detail(c);
  cell.append(button, node('small', '#'+c.id+' · '+c.network.toUpperCase()+' / '+c.protocol.toUpperCase()));
  return cell;
}
function routeCell(c) {
  const cell = node('td', outboundName(c.outbound, false), 'session-route');
  cell.title = outboundName(c.outbound);
  cell.append(node('small', ruleName(c.rule_id)));
  return cell;
}
function replaceSessionRows(id, rows) {
  const body = $(id);
  const focused = body.contains(document.activeElement) ? document.activeElement.dataset : null;
  body.replaceChildren(...rows);
  if (focused) {
    const key = focused.session ? 'session' : 'disconnect';
    [...body.querySelectorAll('[data-'+key+']')].find(button => button.dataset[key] === focused[key])?.focus({preventScroll:true});
  }
}
function renderRecent() {
  if (!data) return;
  const recent = data.connections.slice(0,5);
  $('noRecent').classList.remove('loading');
  text('noRecent', '暂无会话，等待网络流量。');
  $('noRecent').hidden = recent.length > 0;
  replaceSessionRows('recentConnections', recent.map(c => {
    const row = node('tr');
    row.append(statusCell(c), node('td',c.source,'data-text session-source'), targetCell(c), routeCell(c), node('td',pathNames[c.path] || c.entry,'session-ingress'));
    return row;
  }));
}
function renderConnections() {
  if (!data) return;
  const q=$('query').value.trim().toLowerCase();
  const entry=$('entry').value;
  const routePath=$('connectionPath').value;
  const list=data.connections.filter(c =>
    (sessionState==='all' || !!c.closed===(sessionState==='closed')) &&
    (!$('network').value || c.network.toUpperCase()===$('network').value) &&
    (!entry || (entry==='mixed-all' ? c.entry==='mixed' : c.path===entry)) &&
    (!routePath || c.topology_path===routePath) &&
    [c.id,c.source,c.destination,c.remote,c.proxy_peer,c.protocol,c.association_id,c.outbound.name,c.outbound.type,c.outbound.address,c.upstream_peer,c.rule_id].some(v => String(v??'').toLowerCase().includes(q))
  ).sort((a,b) => Number(!!a.closed)-Number(!!b.closed));
  const pages=Math.max(1,Math.ceil(list.length/pageSize));
  page=Math.min(page,pages);
  $('prev').disabled=page===1; $('next').disabled=page===pages;
  text('pages',page+' / '+pages); text('count','共 '+list.length+' 条连接');
  text('noConnections',data.connections.length?'没有匹配的连接':'暂无连接，等待网络请求');
  $('noConnections').classList.remove('loading');
  $('noConnections').hidden=!!list.length;
  const rows=list.slice((page-1)*pageSize,page*pageSize).map(c=>{
    const tr=node('tr');
    const source=node('td',c.source,'data-text session-source');
    source.append(node('small',pathNames[c.path] || c.entry));
    const actions=node('td',null,'session-actions');
    const action=node('button',c.closed?'详情':'断开','plain');
    action.dataset.disconnect=c.id;
    action.onclick=()=>c.closed?detail(c):confirmClose(c);
    actions.append(action);
    const traffic=node('td',null,'traffic-cell');
    const upload=node('span','↑ '+bytes(c.upload));
    const download=node('span','↓ '+bytes(c.download));
    if (!c.closed) {
      upload.append(node('em',' · '+bytes(c.rates?.outbound_tx||0)+'/s'));
      download.append(node('em',' · '+bytes(c.rates?.outbound_rx||0)+'/s'));
    }
    traffic.append(upload,download);
    tr.append(statusCell(c),source,targetCell(c),routeCell(c),traffic,
      node('td',duration((c.closed?Date.parse(c.closed):last.time)-Date.parse(c.started)),'data-text session-duration'),actions);
    return tr;
  });
  replaceSessionRows('connectionRows', rows);
}
function detail(c) {
  selected=c;
  $('fields').replaceChildren(...[
    ['会话 ID',c.id],['状态',c.closed?'已关闭':'活跃'],['协议',c.protocol.toUpperCase()+' / '+c.network.toUpperCase()],
    ['入口',pathNames[c.path]],['客户端',c.source],
    ...(c.proxy_peer ? [['前置代理',c.proxy_peer]] : []),
    ...(c.association_id ? [['UDP 关联 ID',c.association_id]] : []),
    ['请求目标',c.destination],['出站',outboundName(c.outbound)],
    ['命中规则',ruleName(c.rule_id)],['路由版本',c.route_revision],
    ...(c.upstream_peer ? [['上游对端',c.upstream_peer]] : []),
    ...(c.remote ? [['实际目标',c.remote]] : []),
    ...directions.map(([key, label]) => [label, bytes(c.traffic[key])]),
    ['开始时间',new Date(c.started).toLocaleString()],['关闭时间',c.closed?new Date(c.closed).toLocaleString():'—']
  ].flatMap(([k,v])=>[node('dt',k),node('dd',v)]));
  $('disconnect').hidden=!!c.closed;
  if (!$('details').open) $('details').showModal();
}
function showPath(path) {
  $('entry').value = path.entry;
  const select = $('connectionPath');
  select.replaceChildren(new Option('所有出站', ''), new Option(outboundName(path.outbound), path.id, false, true));
  select.hidden = false;
  setSessionState('active');
  $('network').value = '';
  $('query').value = '';
  page = 1;
  location.hash = 'connections';
}
function pathStage(label) {
  const item = node('li');
  item.append(node('span', label));
  return item;
}
function addEntry(path) {
  const entry = node('article', null, 'topology-entry');
  const heading = node('h3', pathNames[path.entry]);
  const stages = node('ol', null, 'path-stages entry-stages');
  stages.append(...path.via.slice(0,-2).map(stage => pathStage(stageNames[stage] ?? stage)));
  const branches = node('div', null, 'topology-branches');
  entry.append(heading, stages, branches);
  const group = {entry, branches};
  entryViews.set(path.entry, group);
  return group;
}
function addPath(path) {
  const article = node('article', null, 'topology-path');
  const title = node('div', null, 'path-heading');
  const active = node('small',null,'status-chip');
  const open = node('button', '查看连接');
  const name = outboundName(path.outbound);
  open.setAttribute('aria-label', '查看 '+pathNames[path.entry]+' 经 '+name+' 的连接');
  open.onclick = () => showPath(path);
  const stages = node('ol', null, 'path-stages branch-stages');
  const target = path.via.at(-1);
  stages.append(pathStage(name), pathStage(path.outbound.type==='dns' ? 'DNS 上游' : (stageNames[target] ?? target)));
  title.append(stages, active, open);
  const traffic = node('dl', null, 'path-traffic');
  const values = Object.fromEntries(directions.map(([key, label]) => {
    const metric = node('div');
    const value = node('dd', '—');
    metric.append(node('dt', label, 'swatch '+key), value);
    traffic.append(metric);
    return [key, value];
  }));
  article.append(title, traffic);
  const row = {article, active, open, values};
  pathViews.set(path.id, row);
  return row;
}
function updateGatewayEndpoints(topology) {
  const network = topology.network;
  const device = network?.tun.name;
  const mixed = topology.mixed_address;
  const outbound = outboundName(topology.outbound);
  text('overviewMixed', mixed);
  text('mixedAddress', mixed);
  text('overviewOutbound', outbound);
  text('outboundAddress', outbound);
  $('tcHealth').dataset.health = network ? 'ready' : 'waiting';
  text('tcHealth', network ? '已同步' : '等待同步');
  text('tcDetail', network ? (device || 'TUN')+' · '+(network.lan?.length ?? 0)+' 个 LAN 接口' : 'TC 网络接口');
  text('overviewTun', network ? (device || 'TUN')+' / '+(network.wan.name || 'WAN') : '等待 TC 同步');
}
function updateTopology(topology) {
  const time = Date.now();
  const seconds = topologySample ? Math.max((time-topologySample.time)/1000, .01) : 1;
  const paths = new Map();
  const container = $('topologyPaths');
  const ordered = [...topology.paths].sort((a,b) => Number(b.active>0)-Number(a.active>0));
  const entryPositions = new Map();
  for (const path of ordered) {
    const group = entryViews.get(path.entry) ?? addEntry(path);
    if (!entryPositions.has(path.entry)) {
      const position = entryPositions.size;
      if (container.children[position]!==group.entry) container.insertBefore(group.entry, container.children[position] ?? null);
      entryPositions.set(path.entry, 0);
    }
    const position = entryPositions.get(path.entry);
    const row = pathViews.get(path.id) ?? addPath(path);
    const previous = topologySample?.paths.get(path.id);
    const rates = trafficRates(path.traffic, previous, seconds);
    row.active.textContent = path.active+' 条活跃连接';
    row.active.classList.toggle('closed', path.active === 0);
    row.open.disabled = path.active === 0;
    for (const [key] of directions) {
      row.values[key].textContent = previous ? bytes(rates[key])+'/s' : '—';
      row.values[key].title = '累计 '+bytes(path.traffic[key]);
    }
    if (group.branches.children[position]!==row.article) group.branches.insertBefore(row.article, group.branches.children[position] ?? null);
    entryPositions.set(path.entry, position+1);
    paths.set(path.id, path.traffic);
  }
  for (const [id, row] of pathViews) {
    if (!paths.has(id)) {
      row.article.remove();
      pathViews.delete(id);
    }
  }
  for (const [name, group] of entryViews) {
    if (!entryPositions.has(name)) {
      group.entry.remove();
      entryViews.delete(name);
    }
  }
  topologySample = {time, paths};
  $('noTopology').classList.remove('loading');
  $('noTopology').hidden = topology.paths.length > 0;
  text('noTopology', '暂无代理路径，等待会话建立。');

  const network = topology.network;
  if (!network) {
    text('networkStatus', '等待 TC 同步');
    $('topologyNetwork').replaceChildren();
    return;
  }
  text('networkStatus', '更新于 '+new Date(network.updated).toLocaleTimeString());
  const links = [['TUN', network.tun], ['WAN', network.wan], ...(network.lan ?? []).map(link => ['LAN', link])];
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
  setLogEvent('');
  location.hash='logs';
};
$('prev').onclick=()=>{page--;renderConnections()};
$('next').onclick=()=>{page++;renderConnections()};
for (const id of ['query','network']) $(id).oninput=()=>{page=1;renderConnections()};
const sessionFilters = document.querySelectorAll('[data-session-state]');
function setSessionState(value) {
  sessionState = value;
  for (const button of sessionFilters) button.setAttribute('aria-pressed',String(button.dataset.sessionState===value));
}
for (const button of sessionFilters) button.onclick = () => {
  setSessionState(button.dataset.sessionState);
  page=1;
  renderConnections();
};
$('entry').oninput=()=>{
  $('connectionPath').value='';
  $('connectionPath').hidden=true;
  page=1;
  renderConnections();
};
$('connectionPath').oninput=()=>{
  $('connectionPath').hidden=!$('connectionPath').value;
  page=1;
  renderConnections();
};

function matchingLogs() {
  const query=$('filter').value.trim().toLowerCase(), level=$('level').value;
  const trace=query.match(/^trace_id=(\d+)$/)?.[1];
  const flows=new Set(trace?logs.filter(l=>String(l.trace_id)===trace&&l.flow_id).map(l=>l.flow_id):[]);
  return logs.filter(l=>(!logEvent||l.msg===logEvent) && (!level||l.level===level) && (trace?
    (l.trace_id!=null?String(l.trace_id)===trace:flows.has(l.flow_id)):
    (!query || l.search.includes(query))));
}
const logFilters = document.querySelectorAll('[data-log-event]');
function setLogEvent(value) {
  logEvent = value;
  for (const button of logFilters) button.setAttribute('aria-pressed',String(button.dataset.logEvent===value));
}
for (const button of logFilters) button.onclick = () => {
  setLogEvent(button.dataset.logEvent);
  limit=100;
  renderLogs();
};
function renderLogs() {
  const list=matchingLogs();
  text('logCount',list.length+' 条记录'+(lost?' · 已跳过 '+lost+' 条':''));
  $('noLogs').hidden=!!list.length;
  text('noLogs',logs.length?'没有匹配的日志':$('noLogs').classList.contains('loading')?'正在读取日志…':'暂无日志');
  $('more').hidden=list.length<=limit;
  const rows=list.slice(0,limit).map(l=>{
    const row=node('details',null,'log-record'),head=node('summary');
    const d=new Date(l.time);
    const time=l.time?d.toTimeString().slice(0,8)+'.'+String(d.getMilliseconds()).padStart(3,'0'):'—';
    head.append(node('time',time),node('b',l.level,'level-tag level-'+l.level),node('strong',l.msg),node('span',l.info,'log-info'));
    row.append(head,node('pre',JSON.stringify(l.raw,null,2)));
    row.open=expanded.has(l.seq);
    row.ontoggle=()=>{if(row.isConnected){if(row.open)expanded.add(l.seq);else expanded.delete(l.seq)}};
    return row;
  });
  $('logRows').replaceChildren(...rows);
}
async function readLogs() {
  const result=await api('logs?after='+cursor);
  $('noLogs').classList.remove('loading');
  if (cursor && result.lost) lost+=result.lost;
  cursor=result.cursor;
  const incoming=result.records.map((raw,i)=>{
    const {time,level,msg,...fields}=raw;
    const fieldsText=Object.entries(fields).map(([key,value])=>key+'='+(typeof value==='object'?JSON.stringify(value):value)).join('   ');
    const info=msg==='route selected' ? fields.source+' → '+fields.destination+'  ·  '+ruleName(fields.rule_id)+'  ·  '+fields.outbound_name : fieldsText;
    return {...raw,raw,seq:cursor-result.records.length+i+1,info,search:(msg+' '+info+' '+fieldsText).toLowerCase()};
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
function setState(value,state) {
  text('state',value);
  $('live').dataset.state = state;
}
let savedRouting, routingBusy=false;
const routingDraft={}, dirtyRouting=new Map();
const routingForms={rules:$('rulesForm'),upstreams:$('upstreamsForm'),dns:$('dnsForm')};
const configForms={...routingForms,settings:$('settingsForm')};
const routingEndpoints={rules:'routing',upstreams:'upstreams',dns:'dns'};
const sourceKinds = [['','任意来源'],['source_cidr','IP 或 CIDR'],['source_regex','正则表达式']];
const targetKinds = [['','任意目标'],['domain','完整域名'],['domain_suffix','域名后缀'],['cidr','目标 CIDR'],['target_regex','正则表达式']];
const rulePlaceholders = {
  source_cidr:'192.168.1.0/24', source_regex:'^192\\.168\\.1\\.',
  domain:'example.com', domain_suffix:'example.com', cidr:'203.0.113.0/24', target_regex:'(^|\\.)example\\.com$'
};
function routingField(label, input) {
  const field=node('label',null,'routing-field');
  field.append(node('span',label),input);
  return field;
}
function routingButton(label, run, cls) {
  const button=node('button',label,cls);
  button.type='button';
  button.onclick=run;
  return button;
}
function routingInput(value, placeholder, update) {
  const input=node('input');
  input.value=value||'';
  input.placeholder=placeholder;
  input.spellcheck=false;
  input.autocomplete='off';
  input.oninput=()=>update(input.value.trim());
  return input;
}
function routingSelect(value, options, update) {
  const select=node('select');
  select.replaceChildren(...options.map(([id,label])=>new Option(label,id,false,id===value)));
  select.onchange=()=>update(select.value);
  return select;
}
function ruleMatcher(rule, kinds, kindKey, label) {
  const input = routingInput('', '', value=>{
    if (select.value) rule[select.value]=value;
  });
  const configureInput = () => {
    const kind = select.value;
    input.value = rule[kind]||'';
    input.placeholder = rulePlaceholders[kind]||'不限制';
    input.disabled = !kind;
    input.required = !!kind;
  };
  const select = routingSelect(rule[kindKey], kinds, value=>{
    for (const [kind] of kinds) if (kind && kind!==value) delete rule[kind];
    rule[kindKey] = value;
    configureInput();
  });
  configureInput();
  return [routingField(label+'匹配',select),routingField(label,input)];
}
function upstreamUsage() {
  const usage=new Map();
  for (const [rules,label] of [[routingDraft.rules,'路由规则草稿中的规则'],[savedRouting.rules,'已保存的规则']]) {
    const refs=new Map();
    rules.forEach((rule,i)=>{
      if (rule.outbound==='direct') return;
      if (!refs.has(rule.outbound)) refs.set(rule.outbound,[]);
      refs.get(rule.outbound).push(i+1);
    });
    for (const [name,indices] of refs) usage.set(name,label+' '+indices.join('、'));
  }
  return usage;
}
function renderUpstreams() {
  const items=routingDraft.upstreams;
  const usage=upstreamUsage();
  $('noUpstreams').hidden=items.length>0;
  $('upstreamRows').replaceChildren(...items.map((item,i)=>{
    const row=node('div',null,'routing-row upstream-row');
    const header=node('div',null,'upstream-header');
    const fields=node('div',null,'upstream-fields');
    const name=routingInput(item.name,'例如 office',value=>{
      item.name=value;
      updateURL();
    });
    name.required=true;
    name.maxLength=48;
    name.pattern='[a-z0-9_\\-]+';
    const reference=usage.get(item.originalName);
    name.readOnly=!!reference && item.name===item.originalName;
    const nameField=routingField('名称',name);
    if (reference) nameField.append(node('small',reference+'正在使用，请先更新路由规则。'));
    const url=routingInput(item.url,'',value=>{item.url=value});
    url.inputMode='url';
    const address=routingField('上游 URL',url);
    const hint=node('small');
    address.append(hint);
    const updateURL=()=>{
      const retained=item.address && item.name===item.originalName;
      url.required=!retained;
      url.placeholder=retained ? item.address : 'socks5://host:1080';
      hint.textContent=retained ? (item.has_credentials?'已保存凭据。':'')+'留空沿用原配置。' : item.address ? '更改名称时请重新填写上游 URL。' : '';
    };
    updateURL();
    const remove=routingButton('删除',()=>{
      items.splice(i,1);
      markRoutingDirty('upstreams');
      renderUpstreams();
    },'danger');
    remove.disabled=!!reference;
    const type=item.address?.startsWith('http://') ? 'HTTP CONNECT' : item.address?.startsWith('socks5://') ? 'SOCKS5' : '新上游';
    header.append(node('span',type,'chip'),remove);
    fields.append(nameField,address);
    row.append(header,fields);
    return row;
  }));
}
function renderRules() {
  const items=routingDraft.rules;
  const options=[['direct','直连'],...savedRouting.upstreams.map(item=>[item.name,item.name])];
  $('noRules').hidden=items.length>0;
  $('ruleRows').replaceChildren(...items.map((rule,i)=>{
    const row=node('section',null,'routing-row rule-row');
    const head=node('div',null,'rule-header');
    const actions=node('div',null,'routing-actions');
    const move=offset=>{
      const neighbor=i+offset;
      [items[i],items[neighbor]]=[items[neighbor],items[i]];
      markRoutingDirty('rules');
      renderRules();
    };
    const up=routingButton('上移',()=>move(-1)), down=routingButton('下移',()=>move(1));
    up.disabled=i===0;
    down.disabled=i===items.length-1;
    actions.append(up,down,routingButton('删除',()=>{
      items.splice(i,1);
      markRoutingDirty('rules');
      renderRules();
    },'danger'));
    head.append(node('h3','rule-'+(i+1),'chip rule-order'),actions);
    const fields=node('div',null,'rule-fields');
    const entry=routingSelect(rule.entry||'',[['','所有入口'],['mixed','Mixed'],['tun','TUN']],value=>{rule.entry=value});
    const network=routingSelect(rule.network||'',[['','TCP 和 UDP'],['tcp','TCP'],['udp','UDP']],value=>{rule.network=value});
    const selected=options.some(([name])=>name===rule.outbound) ? options : [...options,[rule.outbound,rule.outbound+'（已删除）']];
    const outbound=routingSelect(rule.outbound,selected,value=>{rule.outbound=value});
    fields.append(routingField('入口',entry),routingField('协议',network),routingField('出站',outbound),
      ...ruleMatcher(rule,sourceKinds,'sourceKind','源地址'),...ruleMatcher(rule,targetKinds,'targetKind','目标'));
    row.append(head,fields);
    return row;
  }));
}
function renderDNS(config) {
  $('nameservers').value=config.normal.servers.join('\n');
  $('nameserverStrategy').value=config.normal.strategy;
  $('proxyNameservers').value=config.proxy.servers.join('\n');
  $('proxyNameserverStrategy').value=config.proxy.strategy;
  $('proxyNameservers').oninput();
}
function applyRouting(snapshot, section) {
  dirtyRouting.delete(section);
  savedRouting=snapshot;
  if (!dirtyRouting.has('upstreams')) {
    routingDraft.upstreams=snapshot.upstreams.map(item=>({...item,originalName:item.name}));
  }
  if (!dirtyRouting.has('rules')) {
    routingDraft.rules=snapshot.rules.map(rule=>({
      ...rule,
      sourceKind:sourceKinds.find(([key])=>rule[key])?.[0]||'',
      targetKind:targetKinds.find(([key])=>rule[key])?.[0]||''
    }));
  }
  renderUpstreams();
  renderRules();
  if (!dirtyRouting.has('dns')) renderDNS(snapshot.dns);
}
function routingRevision(section) {
  return section==='dns'?savedRouting.dns.revision:savedRouting[section+'_revision'];
}
function markRoutingDirty(section) {
  if (savedRouting && !dirtyRouting.has(section)) {
    dirtyRouting.set(section,routingRevision(section));
    routingStatus(section,'有未保存的更改');
  }
}
async function configRequest(endpoint,config) {
  const response=await fetch('/api/'+endpoint,config ? {
    method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(config),signal:AbortSignal.timeout(10000)
  } : {cache:'no-store',signal:AbortSignal.timeout(6000)});
  const result=await response.json().catch(()=>null);
  if (!response.ok || !result) throw new Error(result?.error||'请求失败 ('+response.status+')');
  return result;
}
function routingStatus(section,message,error=false) {
  const status=configForms[section].querySelector('.routing-status');
  status.textContent=message;
  status.hidden=!message;
  status.classList.toggle('routing-error',error);
}
function setRoutingBusy(busy) {
  routingBusy=busy;
  for (const form of Object.values(routingForms)) {
    form.querySelector('[data-reload]').disabled=busy;
    form.querySelector('button[type=submit]').disabled=form.querySelector('fieldset').disabled=busy||!savedRouting;
  }
}
async function loadRouting(section) {
  if (routingBusy) return;
  setRoutingBusy(true);
  routingStatus(section,'正在读取配置…');
  try {
    applyRouting(await configRequest('routing'),section);
    routingStatus(section,'已加载版本 '+routingRevision(section));
  } catch (err) {
    const visible=routingPages[location.hash];
    if (!savedRouting && visible && visible!=='settings' && visible!==section) routingStatus(visible,err.message,true);
    routingStatus(section,err.message,true);
  } finally {
    setRoutingBusy(false);
  }
}
$('proxyNameservers').oninput=()=>{$('proxyNameserverStrategy').disabled=!$('proxyNameservers').value.trim()};
$('addUpstream').onclick=()=>{
  markRoutingDirty('upstreams');
  routingDraft.upstreams.push({name:'',url:''});
  renderUpstreams();
  $('upstreamRows').lastElementChild.querySelector('input').focus();
};
$('addRule').onclick=()=>{
  markRoutingDirty('rules');
  routingDraft.rules.push({outbound:'direct',sourceKind:'',targetKind:''});
  renderRules();
  $('ruleRows').lastElementChild.querySelector('select').focus();
};
function routingPayload(section) {
  const revision=routingRevision(section);
  switch (section) {
  case 'rules':
    return {revision,rules:routingDraft.rules.map(({sourceKind,targetKind,...rule})=>rule)};
  case 'upstreams':
    return {revision,upstreams:routingDraft.upstreams.map(({name,url})=>({name,url}))};
  case 'dns': {
    const servers=id=>$(id).value.split('\n').map(value=>value.trim()).filter(Boolean);
    return {
      revision,
      normal:{servers:servers('nameservers'),strategy:$('nameserverStrategy').value},
      proxy:{servers:servers('proxyNameservers'),strategy:$('proxyNameserverStrategy').value}
    };
  }
  }
}
async function saveRouting(section) {
  if (routingBusy || !savedRouting) return;
  if (dirtyRouting.has(section) && dirtyRouting.get(section)!==routingRevision(section)) {
    routingStatus(section,'配置版本已被更新，请重新加载此页。',true);
    return;
  }
  const payload=routingPayload(section);
  if (section==='upstreams') {
    const usage=upstreamUsage();
    const names=new Set(payload.upstreams.map(item=>item.name));
    const removed=savedRouting.upstreams.find(item=>usage.has(item.name) && !names.has(item.name));
    if (removed) {
      routingStatus(section,usage.get(removed.name)+'正在使用上游 '+removed.name+'，请先更新路由规则。',true);
      return;
    }
  }
  setRoutingBusy(true);
  routingStatus(section,'正在保存…');
  try {
    applyRouting(await configRequest(routingEndpoints[section],payload),section);
    routingStatus(section,'已保存版本 '+routingRevision(section)+'，对新会话生效。');
  } catch (err) {
    routingStatus(section,err.message,true);
  } finally {
    setRoutingBusy(false);
  }
}
for (const [section,form] of Object.entries(routingForms)) {
  form.querySelector('[data-reload]').onclick=()=>loadRouting(section);
  form.addEventListener('input',()=>markRoutingDirty(section));
  form.addEventListener('change',()=>markRoutingDirty(section));
  form.onsubmit=event=>{
    event.preventDefault();
    saveRouting(section);
  };
}
let savedSettings, settingsBusy=false;
async function editSettings(config) {
  if (settingsBusy) return;
  const form=configForms.settings, reload=form.querySelector('[data-reload]'), fields=form.querySelector('fieldset'), save=form.querySelector('button[type=submit]');
  settingsBusy=reload.disabled=fields.disabled=save.disabled=true;
  routingStatus('settings',config?'正在保存…':'正在读取配置…');
  try {
    savedSettings=await configRequest('settings',config);
    $('trustedProxies').value=savedSettings.trusted_proxies.join('\n');
    $('bypassMark').value='0x'+savedSettings.bypass_mark.toString(16);
    text('activeBypassMark','当前生效 0x'+savedSettings.active_bypass_mark.toString(16));
    const pending=savedSettings.bypass_mark!==savedSettings.active_bypass_mark;
    const version=(config?'已保存版本 ':'已加载版本 ')+savedSettings.revision;
    routingStatus('settings',pending?version+'。防环路标记将在重启后生效。':version);
  } catch (err) {
    routingStatus('settings',err.message,true);
  } finally {
    settingsBusy=reload.disabled=false;
    fields.disabled=save.disabled=!savedSettings;
  }
}
configForms.settings.querySelector('[data-reload]').onclick=()=>editSettings();
configForms.settings.onsubmit=event=>{
  event.preventDefault();
  if (!savedSettings) return;
  const mark=Number($('bypassMark').value);
  if (!Number.isInteger(mark) || mark<1 || mark>0xffffffff) {
    routingStatus('settings','防环路标记必须为 1 到 4294967295。',true);
    return;
  }
  const trusted=$('trustedProxies').value.split('\n').map(line=>line.trim()).filter(Boolean);
  editSettings({revision:savedSettings.revision,bypass_mark:mark,trusted_proxies:trusted});
};
async function refresh(force=false) {
  if (busy) {
    if (force) queued=true;
    return;
  }
  if(!force && (paused || document.hidden)) return;
  busy=true;
  try {
    update(await api('connections?history=1'));
    if (view==='logs') await readLogs();
    if (view==='overview' || view==='topology') {
      const topology = await api('topology');
      updateGatewayEndpoints(topology);
      if (view==='topology') updateTopology(topology);
    }
    $('error').hidden=true;
    setState(paused?'已暂停':'实时更新',paused?'paused':'ready');
  } catch(err) {
    setState('连接中断','error');
    $('error').hidden=false;
    text('errorMessage','无法更新控制台。'+err.message);
  } finally {
    busy=false;
    if (queued) {
      queued=false;
      refresh(true);
    }
  }
}
const mobile = matchMedia('(max-width: 760px)');
const sidebarPreference = 'xtun.sidebarCollapsed';
const sidebarToggle = $('sidebarToggle');
function setSidebarCollapsed(collapsed) {
  document.body.classList.toggle('sidebar-collapsed',collapsed);
  const label = collapsed ? '展开侧栏' : '折叠侧栏';
  sidebarToggle.setAttribute('aria-expanded',String(!collapsed));
  sidebarToggle.setAttribute('aria-label',label);
  sidebarToggle.title = label;
  for (const link of document.querySelectorAll('.side-nav a')) {
    if (collapsed && !mobile.matches) link.title = link.textContent.trim();
    else link.removeAttribute('title');
  }
}
try { setSidebarCollapsed(localStorage.getItem(sidebarPreference)==='true'); } catch {}
sidebarToggle.onclick = () => {
  const collapsed = sidebarToggle.getAttribute('aria-expanded')==='true';
  setSidebarCollapsed(collapsed);
  try { localStorage.setItem(sidebarPreference,String(collapsed)); } catch {}
};
function showNavigation(open) {
  $('sidebar').dataset.open = String(open);
  $('navBackdrop').hidden = !open;
  $('menu').setAttribute('aria-expanded',String(open));
  $('workspace').inert = open;
  document.body.classList.toggle('nav-open',open);
  if (open) $('sidebar').querySelector('[aria-current="page"]').focus();
}
$('menu').onclick = () => showNavigation(true);
function closeNavigation() {
  showNavigation(false);
  $('menu').focus();
}
$('navBackdrop').onclick = closeNavigation;
mobile.onchange = () => {
  showNavigation(false);
  setSidebarCollapsed(document.body.classList.contains('sidebar-collapsed'));
};
document.addEventListener('keydown', event => {
  if (event.key==='Escape' && !$('navBackdrop').hidden) closeNavigation();
});
function route(focusContent=false) {
  const section=Object.hasOwn(routingPages,location.hash) ? routingPages[location.hash] : '';
  const hash=location.hash.slice(1);
  const nextView=section || (['connections','topology','logs'].includes(hash) ? hash : 'overview');
  const newPage=view!==nextView;
  view=nextView;
  $('overviewPanel').hidden=view!=='overview';
  $('connectionPanel').hidden=view!=='connections';
  $('topologyPanel').hidden=view!=='topology';
  $('routingPanel').hidden=!section;
  for (const [name,form] of Object.entries(configForms)) form.hidden=name!==section;
  $('logPanel').hidden=view!=='logs';
  const current=section ? document.querySelector('[data-config="'+section+'"]') : {overview:$('overviewLink'),connections:$('connLink'),topology:$('topologyLink'),logs:$('logLink')}[view];
  for (const link of document.querySelectorAll('.side-nav a')) {
    if (link===current) link.setAttribute('aria-current','page');
    else link.removeAttribute('aria-current');
  }
  text('pageName',pageNames[view]);
  text('area',section?'配置':'监控');
  document.title=pageNames[view]+' · xtun';
  if (view!=='topology') topologySample = null;
  if (newPage) {
    window.scrollTo(0,0);
    $('details').close();
    $('confirm').close();
  }
  if (view==='logs') { limit=100; renderLogs(); }
  if (view==='connections') renderConnections();
  if (view==='overview') { draw(); renderRecent(); }
  if (section==='settings') {
    if (!savedSettings) editSettings();
  } else if (section && !savedRouting) loadRouting(section);
  else if (section==='upstreams') renderUpstreams();
  if (focusContent) $('content').focus({preventScroll:true});
  refresh(true);
}
$('sidebar').onclick=event=>{
  if (event.target.closest('a') && !$('navBackdrop').hidden) {
    showNavigation(false);
    $('content').focus({preventScroll:true});
  }
};
document.querySelector('.skip').onclick=event=>{
  event.preventDefault();
  $('content').focus();
};
$('retry').onclick=()=>refresh(true);
$('pause').onclick=()=>{
  paused=!paused;
  text('pauseLabel',paused?'继续刷新':'暂停刷新');
  $('pause').setAttribute('aria-pressed',String(paused));
  if (paused) setState('已暂停','paused'); else refresh();
};
window.onhashchange=()=>route(true);
history.scrollRestoration='manual';
route(); setInterval(()=>refresh(),1000);
