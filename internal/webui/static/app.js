"use strict";
const $ = id => document.getElementById(id);
function node(tag, value, cls) {
  const el = document.createElement(tag);
  if (value != null) el.textContent = value;
  if (cls) el.className = cls;
  return el;
}
const text = (id, value) => { $(id).textContent = value; };
const listCollator = new Intl.Collator('zh-CN',{numeric:true,sensitivity:'base'});

class DataList {
  constructor({toolbar,footer,search,searchLabel,sorts,render,size=20,defaultLabel='默认顺序'}) {
    this.page=1;
    this.size=size;
    this.sorts=new Map(sorts.map(([key,,value])=>[key,value]));
    this.render=render;
    this.direction=1;
    if (!search) {
      search=node('input');
      search.type='search';
      search.placeholder=searchLabel;
      search.setAttribute('aria-label',searchLabel);
      const label=node('label',null,'search-field');
      const icon=node('span',null,'search-icon');
      icon.setAttribute('aria-hidden','true');
      label.append(icon,search);
      toolbar.prepend(label);
    }
    this.search=search;
    search.addEventListener('input',()=>this.reset());
    search.addEventListener('keydown',event=>{
      if (event.key==='Enter') event.preventDefault();
    });

    this.sort=node('select');
    this.sort.setAttribute('aria-label','排序字段');
    this.sort.append(new Option(defaultLabel,''),...sorts.map(([key,label])=>new Option(label,key)));
    this.order=node('button',null,'list-direction');
    this.order.type='button';
    this.sort.onchange=()=>{
      this.direction=1;
      this.reset();
    };
    this.order.onclick=()=>{
      this.direction*=-1;
      this.reset();
    };
    toolbar.append(this.sort,this.order);

    this.count=node('span',null,'list-count');
    const pageSize=node('select');
    pageSize.setAttribute('aria-label','每页条数');
    pageSize.append(...[5,10,20,50,100].map(value=>new Option(value+' 条/页',String(value),false,value===size)));
    pageSize.onchange=()=>{
      this.size=Number(pageSize.value);
      this.reset();
    };
    this.position=node('span');
    this.previous=this.pageButton('上一页',-1);
    this.next=this.pageButton('下一页',1);
    const pagination=node('div',null,'pagination');
    pagination.append(pageSize,this.previous,this.position,this.next);
    footer.replaceChildren(this.count,pagination);
    this.updateControls(0);
  }

  get defaultOrder() { return this.sort.value===''; }
  get filtered() { return !!this.query; }
  get query() { return this.search.value.trim().toLowerCase(); }

  reset() {
    this.page=1;
    this.render();
  }

  items(rows,searchText,reveal) {
    const query=this.query;
    const matches=query && searchText ? rows.filter(row=>String(searchText(row)??'').toLowerCase().includes(query)) : rows;
    const ordered=this.sorted(matches);
    const index=reveal==null?-1:ordered.indexOf(reveal);
    if (index>=0) this.page=Math.floor(index/this.size)+1;
    this.total=ordered.length;
    this.updateControls(this.total);
    return ordered.slice((this.page-1)*this.size,this.page*this.size);
  }

  sorted(rows) {
    const value=this.sorts.get(this.sort.value);
    if (!value) return rows;
    return rows.map(row=>({row,key:value(row)})).sort(({key:left},{key:right})=>{
      const order=typeof left==='number' && typeof right==='number' ? left-right : listCollator.compare(left??'',right??'');
      return this.direction*order;
    }).map(({row})=>row);
  }

  bindHeaders(table) {
    this.headers=[...table.querySelectorAll('th[data-sort]')];
    for (const header of this.headers) {
      const button=node('button',header.textContent,'sort-header');
      button.type='button';
      button.onclick=()=>{
        const key=header.dataset.sort;
        this.direction=this.sort.value===key?-this.direction:1;
        this.sort.value=key;
        this.reset();
      };
      header.replaceChildren(button);
    }
  }

  pageButton(label,offset) {
    const button=node('button',label);
    button.type='button';
    button.onclick=()=>{
      this.page+=offset;
      this.render();
      if (button.disabled) (offset<0?this.next:this.previous).focus({preventScroll:true});
    };
    return button;
  }

  updateControls(length) {
    const pages=Math.max(1,Math.ceil(length/this.size));
    this.page=Math.max(1,Math.min(this.page,pages));
    this.order.hidden=this.defaultOrder;
    this.order.textContent=this.direction===1?'升序':'降序';
    this.order.setAttribute('aria-label','当前'+this.order.textContent+'，切换排序方向');
    this.count.textContent='共 '+length+' 条';
    this.position.textContent=this.page+' / '+pages;
    this.previous.disabled=this.page===1;
    this.next.disabled=this.page===pages;
    for (const header of this.headers??[]) {
      if (header.dataset.sort===this.sort.value) header.setAttribute('aria-sort',this.direction===1?'ascending':'descending');
      else header.removeAttribute('aria-sort');
    }
  }
}

let paused = false, busy = false, queued = false, selected, detailAnchor, closing, last, data;
let logs = [], cursor = 0, samples = [], lost = 0;
let view = 'overview', sessionState = 'all', logEvent = '';
const routingPages = {'#routing':'rules','#upstreams':'upstreams','#dns':'dns','#settings':'settings'};
const pageNames = {overview:'网关总览', connections:'连接管理', topology:'代理拓扑', logs:'运行日志', rules:'路由规则', upstreams:'上游代理', dns:'DNS', settings:'通用设置'};
const expanded = new Set();
const directions = [
  ['outbound_tx', '网关 → 出站', []],
  ['outbound_rx', '出站 → 网关', [8, 3, 2, 3]],
  ['inbound_rx', '客户端 → 网关', [6, 4]],
  ['inbound_tx', '网关 → 客户端', [2, 4]]
];
const theme = getComputedStyle(document.documentElement);
const seriesColors = Object.fromEntries(directions.map(([key]) => [key, theme.getPropertyValue('--'+key.replace('_','-')).trim()]));
const visibleSeries = new Set(directions.map(([key]) => key));
const seriesButtons = document.querySelectorAll('[data-series]');
const pathNames = {mixed: 'Mixed · 直接接入', 'mixed-proxy': 'Mixed · 前置代理', tun: 'TUN · 透明接入'};
const builtInOutbounds = {DIRECT: '直连', REJECT: 'REJECT（拒绝）'};
const stageNames = {client: '客户端', 'front-proxy': '可信前置代理', mixed: 'Mixed', tc: 'TC', tun: 'TUN', direct: builtInOutbounds.DIRECT, reject: builtInOutbounds.REJECT, http: 'HTTP CONNECT', socks5: 'SOCKS5', dns: 'DNS', target: '目标服务'};
const ruleName = rule => ({default:'兜底','dns-hijack':'DNS 接管'})[rule] || rule || '—';
function outboundName(outbound, address = true) {
  const type = stageNames[outbound.type] ?? outbound.type;
  const name = outbound.name===outbound.type || outbound.name===outbound.type.toUpperCase() ? '' : outbound.name;
  return [name, type, address && outbound.address].filter(Boolean).join(' · ');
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
  ctx.fillStyle = theme.getPropertyValue('--muted').trim();
  ctx.strokeStyle = theme.getPropertyValue('--chart-grid').trim();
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
    logList.reset();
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
  button.onclick = () => detail(c, button);
  cell.append(button, node('small', '#'+c.id+' · '+c.network.toUpperCase()+' / '+c.protocol.toUpperCase()));
  return cell;
}
function routeCell(c) {
  const cell=node('td',outboundName(c.outbound,false),'session-route');
  cell.title=outboundName(c.outbound);
  cell.append(node('small', ruleName(c.rule_id)));
  return cell;
}
function replaceSessionRows(id, rows) {
  const body = $(id);
  const focused = body.contains(document.activeElement) ? document.activeElement.dataset : null;
  body.replaceChildren(...rows);
  const key = ['session','sessionAction','disconnect'].find(key => focused?.[key]);
  if (key) {
    [...body.querySelectorAll('button')].find(button => button.dataset[key]===focused[key])?.focus({preventScroll:true});
  }
}
const describeSession = c => [
  c.id, c.closed ? '已关闭' : '活跃', c.source, c.destination, c.target_domain, c.remote,
  c.proxy_peer, c.network, c.protocol, c.association_id, outboundName(c.outbound), c.outbound.name, c.outbound.type,
  c.upstream_peer, c.rule_id, ruleName(c.rule_id), pathNames[c.path] || c.entry
].join('\n');
const sessionDuration = c => (c.closed ? Date.parse(c.closed) : last.time) - Date.parse(c.started);
const sessionColumns = [
  ['state', '按状态', c => Number(!!c.closed)],
  ['source', '按客户端', c => c.source],
  ['destination', '按目标地址', c => c.destination],
  ['outbound', '按出站', c => outboundName(c.outbound, false)]
];
const recentTable = new DataList({
  toolbar: $('recentFilters'), footer: $('recentPagination'), searchLabel: '搜索最近会话',
  sorts: [...sessionColumns, ['ingress', '按入口', c => pathNames[c.path] || c.entry]],
  size: 5, defaultLabel: '最近会话', render: renderRecent
});
const connectionTable = new DataList({
  search: $('query'), toolbar: $('connectionFilters'), footer: $('connectionPagination'),
  sorts: [
    ...sessionColumns,
    ['traffic', '按总流量', c => c.upload + c.download],
    ['duration', '按时长', sessionDuration]
  ],
  size: 20, defaultLabel: '活跃优先', render: renderConnections
});
recentTable.bindHeaders($('recentConnections').closest('table'));
connectionTable.bindHeaders($('connectionRows').closest('table'));
function renderRecent() {
  if (!data) return;
  const recent = recentTable.items(data.connections, describeSession);
  text('noRecent', data.connections.length ? '没有匹配的会话' : '暂无会话，等待网络流量。');
  $('noRecent').hidden = recentTable.total > 0;
  replaceSessionRows('recentConnections', recent.map(c => {
    const row = node('tr');
    row.append(statusCell(c), node('td',c.source,'data-text session-source'), targetCell(c), routeCell(c), node('td',pathNames[c.path] || c.entry,'session-ingress'));
    return row;
  }));
}
function renderConnections() {
  if (!data) return;
  const entry=$('entry').value;
  const network=$('network').value;
  const routePath=$('connectionPath').value;
  const list=data.connections.filter(c =>
    (sessionState==='all' || !!c.closed===(sessionState==='closed')) &&
    (!network || c.network.toUpperCase()===network) &&
    (!entry || (entry==='mixed-all' ? c.entry==='mixed' : c.path===entry)) &&
    (!routePath || c.topology_path===routePath)
  ).sort((a,b) => Number(!!a.closed)-Number(!!b.closed));
  const connections=connectionTable.items(list, describeSession);
  text('noConnections',data.connections.length?'没有匹配的连接':'暂无连接，等待网络请求');
  $('noConnections').hidden=connectionTable.total > 0;
  const rows=connections.map(c=>{
    const tr=node('tr');
    const source=node('td',c.source,'data-text session-source');
    source.append(node('small',pathNames[c.path] || c.entry));
    const actions=node('td',null,'session-actions');
    const action=node('button','详情','plain');
    action.dataset.sessionAction=c.id;
    action.onclick=()=>detail(c, action);
    actions.append(action);
    if (!c.closed) {
      const disconnect=node('button','断开','plain danger');
      disconnect.dataset.disconnect=c.id;
      disconnect.onclick=()=>confirmClose(c);
      actions.append(disconnect);
    }
    const traffic=node('td',null,'traffic-cell');
    const upload=node('span','↑ '+bytes(c.upload));
    const download=node('span','↓ '+bytes(c.download));
    if (!c.closed) {
      upload.append(node('em',' · '+bytes(c.rates?.outbound_tx||0)+'/s'));
      download.append(node('em',' · '+bytes(c.rates?.outbound_rx||0)+'/s'));
    }
    traffic.append(upload,download);
    tr.append(statusCell(c),source,targetCell(c),routeCell(c),traffic,
      node('td',duration(sessionDuration(c)),'data-text session-duration'),actions);
    return tr;
  });
  replaceSessionRows('connectionRows', rows);
}
function detailSection(list, fields) {
  $(list).replaceChildren(...fields.flatMap(([key,value])=>[node('dt',key),node('dd',value??'—')]));
}
function detail(c, trigger) {
  const drawer=$('details');
  selected=c;
  text('detailDestination',c.destination);
  text('detailSummary','#'+c.id+' · '+c.network.toUpperCase()+' / '+c.protocol.toUpperCase());
  const state=$('detailState');
  state.textContent=c.closed?'已关闭':'活跃';
  state.classList.toggle('closed',!!c.closed);
  detailSection('detailConnection',[
    ['请求目标',c.destination],['入口',pathNames[c.path] || c.entry],['客户端',c.source],
    ...(c.proxy_peer ? [['前置代理',c.proxy_peer]] : []),
    ...(c.association_id ? [['UDP 关联 ID',c.association_id]] : []),
    ...(c.target_domain ? [['识别域名',c.target_domain]] : []),
    ...(c.remote ? [['实际目标',c.remote]] : []),
    ['开始时间',new Date(c.started).toLocaleString()],['关闭时间',c.closed?new Date(c.closed).toLocaleString():'—']
  ]);
  detailSection('detailRouting',[
    ['出站',outboundName(c.outbound)],
    ['命中规则',ruleName(c.rule_id)],['路由版本',c.route_revision],
    ...(c.upstream_peer ? [['上游对端',c.upstream_peer]] : [])
  ]);
  detailSection('detailTraffic',directions.map(([key,label])=>[label,bytes(c.traffic[key])]));
  $('disconnect').hidden=!!c.closed;
  if (!drawer.open) {
    if (trigger) detailAnchor={trigger,table:trigger.closest('tbody'),id:String(c.id)};
    drawer.querySelector('.drawer-body').scrollTop=0;
    drawer.showModal();
  }
}
function showPath(path) {
  $('entry').value = path.entry;
  const select = $('connectionPath');
  select.replaceChildren(new Option('所有出站', ''), new Option(outboundName(path.outbound), path.id, false, true));
  select.hidden = false;
  setSessionState('active');
  $('network').value = '';
  $('query').value = '';
  connectionTable.reset();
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
  const branchStages = path.outbound.type==='reject' ? 1 : 2;
  stages.append(...path.via.slice(0,-branchStages).map(stage => pathStage(stageNames[stage] ?? stage)));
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
  const connectionsButton = node('button', '查看连接');
  const name = outboundName(path.outbound);
  connectionsButton.setAttribute('aria-label', '查看 '+pathNames[path.entry]+' 经 '+name+' 的连接');
  connectionsButton.onclick = () => showPath(path);
  const stages = node('ol', null, 'path-stages branch-stages');
  const target = path.via.at(-1);
  stages.append(pathStage(name));
  if (path.outbound.type!=='reject') {
    stages.append(pathStage(path.outbound.type==='dns' ? 'DNS 上游' : (stageNames[target] ?? target)));
  }
  title.append(stages, active, connectionsButton);
  const traffic = node('dl', null, 'path-traffic');
  const values = Object.fromEntries(directions.map(([key, label]) => {
    const metric = node('div');
    const value = node('dd', '—');
    metric.append(node('dt', label, 'swatch '+key), value);
    traffic.append(metric);
    return [key, value];
  }));
  article.append(title, traffic);
  const row = {article, active, connectionsButton, values};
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
  const extraLANs = network?.lan?.length ?? 0;
  const uplink = network?.wan.name || 'WAN';
  text('tcDetail', network ? uplink+(extraLANs ? ' · '+extraLANs+' 个额外 LAN' : '') : 'TC 网络接口');
  text('overviewTun', network ? (device || 'TUN')+' / '+uplink : '等待 TC 同步');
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
    row.connectionsButton.disabled = path.active === 0;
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
  $('noTopology').hidden = topology.paths.length > 0;
  text('noTopology', '暂无代理路径，等待会话建立。');

  const network = topology.network;
  if (!network) {
    text('networkStatus', '等待 TC 同步');
    $('topologyNetwork').replaceChildren();
    return;
  }
  const missing = network.missing_lan?.length ? ' · 等待 LAN '+network.missing_lan.join('、') : '';
  text('networkStatus', '更新于 '+new Date(network.updated).toLocaleTimeString()+missing);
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
$('details').onclose=()=>{
  if ($('details').open) return;
  const anchor=detailAnchor;
  selected=detailAnchor=null;
  if (!anchor?.table || anchor.table.closest('[hidden]') || $('confirm').open) return;
  const action=anchor.trigger.dataset.sessionAction!==undefined;
  const target=anchor.trigger.isConnected?anchor.trigger:
    [...anchor.table.querySelectorAll(action?'[data-session-action]':'[data-session]')]
      .find(button=>(action?button.dataset.sessionAction:button.dataset.session)===anchor.id);
  (target||anchor.table.closest('.table-scroll'))?.focus({preventScroll:true});
};
$('disconnect').onclick=()=>confirmClose(selected);
$('disconnectAll').onclick=()=>confirmClose(null);
$('related').onclick=()=>{
  const id=selected.id;
  $('details').close(); $('level').value=''; $('filter').value='trace_id='+id;
  setLogEvent('');
  location.hash='logs';
};
$('network').oninput=()=>connectionTable.reset();
const sessionFilters = document.querySelectorAll('[data-session-state]');
function setSessionState(value) {
  sessionState = value;
  for (const button of sessionFilters) button.setAttribute('aria-pressed',String(button.dataset.sessionState===value));
}
for (const button of sessionFilters) button.onclick = () => {
  setSessionState(button.dataset.sessionState);
  connectionTable.reset();
};
$('entry').oninput=()=>{
  $('connectionPath').value='';
  $('connectionPath').hidden=true;
  connectionTable.reset();
};
$('connectionPath').oninput=()=>{
  $('connectionPath').hidden=!$('connectionPath').value;
  connectionTable.reset();
};

function matchingLogs() {
  const query=logList.query, level=$('level').value;
  const trace=query.match(/^trace_id=(\d+)$/)?.[1];
  const flows=new Set(trace?logs.filter(l=>String(l.trace_id)===trace&&l.flow_id).map(l=>l.flow_id):[]);
  return logs.filter(l=>(!logEvent||l.msg===logEvent) && (!level||l.level===level) && (trace?
    (l.trace_id!=null?String(l.trace_id)===trace:flows.has(l.flow_id)):
    (!query || l.search.includes(query))));
}
const logRows = $('logRows');
const logLevels = {DEBUG:0, INFO:1, WARN:2, ERROR:3};
const logList = new DataList({
  toolbar:$('logControls'), footer:$('logPagination'), search:$('filter'), defaultLabel:'最新日志优先',
  sorts:[['time','按时间',log=>Date.parse(log.time)||0], ['level','按级别',log=>logLevels[log.level]??-1], ['event','按事件',log=>log.msg]],
  render:renderLogs
});
logList.count.setAttribute('role','status');
const logFilters = document.querySelectorAll('[data-log-event]');
function setLogEvent(value) {
  logEvent = value;
  for (const button of logFilters) button.setAttribute('aria-pressed',String(button.dataset.logEvent===value));
}
for (const button of logFilters) button.onclick = () => {
  setLogEvent(button.dataset.logEvent);
  logList.reset();
};
function renderLogs() {
  const list=logList.items(matchingLogs());
  if (lost) logList.count.append(' · 已跳过 '+lost+' 条');
  $('noLogs').hidden=!!list.length;
  text('noLogs',logs.length?'没有匹配的日志':$('noLogs').classList.contains('loading')?'正在读取日志…':'暂无日志');
  const focusedRow=document.activeElement?.dataset.logSeq;
  const rows=list.map(l=>{
    const row=node('details',null,'log-record'),head=node('summary');
    const d=new Date(l.time);
    const time=l.time?d.toTimeString().slice(0,8)+'.'+String(d.getMilliseconds()).padStart(3,'0'):'—';
    head.dataset.logSeq=l.seq;
    head.append(node('time',time),node('b',l.level,'level-tag level-'+l.level),node('strong',l.msg),node('span',l.info,'log-info'));
    row.append(head,node('pre',JSON.stringify(l.raw,null,2)));
    row.open=expanded.has(l.seq);
    row.ontoggle=()=>{if(row.isConnected){if(row.open)expanded.add(l.seq);else expanded.delete(l.seq)}};
    return row;
  });
  logRows.replaceChildren(...rows);
  if (focusedRow) logRows.querySelector(`[data-log-seq="${focusedRow}"]`)?.focus({preventScroll:true});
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
  if(incoming.length||result.lost||!logs.length) renderLogs();
}
$('level').oninput=()=>logList.reset();
$('clear').onclick=()=>{logs=[];lost=0;expanded.clear();logList.reset()};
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
const dnsTabs=[...$('dnsTabs').querySelectorAll('[role=tab]')];
function selectDNSTab(selected) {
  for (const tab of dnsTabs) {
    const active=tab===selected;
    tab.setAttribute('aria-selected',String(active));
    tab.tabIndex=active?0:-1;
    $(tab.getAttribute('aria-controls')).hidden=!active;
  }
}
for (const [index,tab] of dnsTabs.entries()) {
  tab.onclick=()=>selectDNSTab(tab);
  tab.onkeydown=event=>{
    let next;
    switch (event.key) {
    case 'ArrowLeft': next=(index+dnsTabs.length-1)%dnsTabs.length; break;
    case 'ArrowRight': next=(index+1)%dnsTabs.length; break;
    case 'Home': next=0; break;
    case 'End': next=dnsTabs.length-1; break;
    default: return;
    }
    event.preventDefault();
    selectDNSTab(dnsTabs[next]);
    dnsTabs[next].focus();
  };
}
routingForms.dns.addEventListener('invalid',event=>{
  const panel=event.target.closest('[role=tabpanel][hidden]');
  if (panel) selectDNSTab($(panel.getAttribute('aria-labelledby')));
},true);
const configEditor=$('configEditor');
const editorFields=$('configEditorFields');
const editorSubmit=$('submitConfigEditor');
const editorCancel=$('cancelConfigEditor');
const editorDismiss=$('dismissConfigEditor');
const editorError=$('configEditorError');
let editor, editorBusy=false;

function openConfigEditor({title,fields,submit,action='应用到草稿',trigger=document.activeElement,restoreFocus}) {
  if (configEditor.open) return;
  editor={submit,trigger,restoreFocus};
  text('configEditorTitle',title);
  editorError.hidden=true;
  editorFields.replaceChildren(...fields);
  const first=editorFields.querySelector('input:not(:disabled):not([readonly]), select:not(:disabled), textarea:not(:disabled)');
  if (first) first.autofocus=true;
  editorSubmit.textContent=action;
  configEditor.showModal();
  configEditor.querySelector('.drawer-body').scrollTop=0;
}
function closeConfigEditor() {
  if (!editorBusy) configEditor.close();
}
for (const drawer of document.querySelectorAll('dialog.drawer')) {
  let startedOutside=false;
  const outside=event=>{
    if (event.target!==drawer) return false;
    const {left,top,right,bottom}=drawer.getBoundingClientRect();
    return event.clientX<left || event.clientX>=right || event.clientY<top || event.clientY>=bottom;
  };
  drawer.addEventListener('pointerdown',event=>{
    startedOutside=event.isPrimary && event.button===0 && outside(event);
  });
  drawer.addEventListener('pointercancel',()=>{startedOutside=false});
  drawer.addEventListener('click',event=>{
    if (startedOutside && outside(event)) {
      if (drawer===configEditor) closeConfigEditor();
      else drawer.close();
    }
    startedOutside=false;
  });
}
editorCancel.onclick=editorDismiss.onclick=closeConfigEditor;
configEditor.oncancel=event=>{
  if (editorBusy) event.preventDefault();
};
configEditor.onclose=()=>{
  if (configEditor.open) return;
  const previous=editor;
  editor=null;
  editorFields.replaceChildren();
  editorError.textContent='';
  if (!previous) return;
  const trigger=previous.trigger;
  const target=trigger?.isConnected && !trigger.matches(':disabled')?trigger:previous.restoreFocus?.();
  target?.focus({preventScroll:true});
};
$('configEditorForm').onsubmit=async event=>{
  event.preventDefault();
  if (editorBusy || !editor) return;
  const current=editor;
  const focused=document.activeElement;
  editorBusy=editorSubmit.disabled=editorCancel.disabled=editorDismiss.disabled=editorFields.disabled=true;
  editorError.hidden=true;
  try {
    await current.submit();
    configEditor.close();
  } catch (err) {
    editorError.textContent=err.message;
    editorError.hidden=false;
    editorError.scrollIntoView({block:'nearest'});
  } finally {
    editorBusy=editorSubmit.disabled=editorCancel.disabled=editorDismiss.disabled=editorFields.disabled=false;
    if (configEditor.open) focused?.focus({preventScroll:true});
  }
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
  input.oninput=()=>update?.(input.value.trim());
  return input;
}
function routingSelect(value, options, update) {
  const select=node('select');
  select.replaceChildren(...options.map(([id,label])=>new Option(label,id,false,id===value)));
  select.onchange=()=>update?.(select.value);
  return select;
}
const upstreamList=new DataList({
  toolbar:$('upstreamTools'),footer:$('upstreamPages'),searchLabel:'搜索上游',
  sorts:[['name','按名称',item=>item.name],['address','按地址',upstreamAddress]],render:renderUpstreams
});
const configRows=new WeakMap();
function configRow(item) {
  const row=node('div',null,'routing-row config-item');
  configRows.set(item,row);
  return row;
}
function configRowAction(item, selector='[data-edit]') {
  const row=configRows.get(item);
  if (row?.isConnected) return row.querySelector(selector);
}
function configListEmpty(id, rows, visible, empty, noMatches) {
  const status=$(id);
  status.hidden=visible.length>0;
  status.textContent=rows.length?noMatches:empty;
}
function upstreamAddress(item) {
  if (!item.url) return item.address||'';
  const parsed=new URL(item.url);
  return parsed.protocol+'//'+parsed.host;
}
function editUpstream(index,trigger) {
  const items=routingDraft.upstreams;
  const adding=index===items.length;
  const item={...items[index]};
  const name=routingInput(item.name,'例如 office',value=>{
    item.name=value;
    updateURLHint();
  });
  name.required=true;
  name.maxLength=48;
  name.pattern='[a-z0-9_\\-]+';
  const nameField=routingField('名称',name);
  const url=routingInput(item.url,'',value=>{item.url=value});
  url.inputMode='url';
  const address=routingField('上游 URL',url);
  const hint=node('small');
  address.append(hint);
  function updateURLHint() {
    const retained=item.address && item.name===item.originalName;
    url.required=!retained;
    url.placeholder=retained?item.address:'socks5://host:1080';
    hint.textContent=retained
      ? (item.has_credentials?'已保存凭据。':'')+'留空沿用原配置。'
      : '支持 HTTP CONNECT 和 SOCKS5。';
  }
  updateURLHint();
  openConfigEditor({
    title:adding?'添加上游':'编辑上游',
    fields:[nameField,address],trigger,
    action:adding?'加入草稿':undefined,
    restoreFocus:()=>configRowAction(item)||$('addUpstream'),
    submit:()=>{
      if (!item.name) throw new Error('请输入上游名称。');
      if (['direct','reject','dns'].includes(item.name)) throw new Error('上游名称不能使用保留名称 direct、reject 或 dns。');
      if (items.some((other,i)=>i!==index && item.name===other.name)) throw new Error('上游名称已存在。');
      if (item.url) {
        let parsed;
        try { parsed=new URL(item.url); } catch {}
        if (!parsed?.hostname || !/^(?:http|socks5):\/\//i.test(item.url)) {
          throw new Error('请输入有效的 HTTP 或 SOCKS5 上游 URL。');
        }
      } else if (url.required) {
        throw new Error('请输入上游 URL。');
      }
      items[index]=item;
      markRoutingDirty('upstreams');
      renderUpstreams(item);
    }
  });
}
function renderUpstreams(reveal) {
  const items=routingDraft.upstreams;
  const visible=upstreamList.items(items,item=>[item.name,upstreamAddress(item)].join(' '),reveal);
  configListEmpty('noUpstreams',items,visible,'暂无上游代理。','没有匹配的上游。');
  $('upstreamRows').replaceChildren(...visible.map((item,position)=>{
    const index=items.indexOf(item);
    const row=configRow(item);
    const details=node('div',null,'config-item-details');
    const address=upstreamAddress(item);
    details.append(node('h3',item.name),node('p',address,'data-text'));
    const actions=node('div',null,'routing-actions');
    const edit=routingButton('编辑',event=>editUpstream(index,event.currentTarget));
    edit.dataset.edit='';
    edit.setAttribute('aria-label','编辑上游 '+item.name);
    const remove=routingButton('删除',()=>{
      const neighbor=visible[position+1]||visible[position-1];
      items.splice(index,1);
      markRoutingDirty('upstreams');
      renderUpstreams();
      (configRowAction(neighbor)||$('addUpstream')).focus();
    },'danger');
    remove.setAttribute('aria-label','删除上游 '+item.name);
    actions.append(edit,remove);
    row.append(details,actions);
    return row;
  }));
}
const routeConditionKinds={
  domain:'目标域名',dip:'目标 IP',ip:'目标 IP（ip）',sip:'来源 IP',dport:'目标端口',port:'目标端口（port）',
  sport:'来源端口',l4proto:'传输协议',ipversion:'IP 版本',dscp:'DSCP',entry:'入口',protocol:'入站协议',inport:'Mixed 监听端口'
};
const dnsConditionKinds={qname:'查询域名',qtype:'记录类型'};
const dnsDirect='DIRECT';
const conditionExamples={
  domain:'example.com',dip:'203.0.113.0/24',ip:'203.0.113.1',sip:'192.168.1.0/24',
  dport:'443',port:'443',sport:'1024-65535',dscp:'46',inport:'7890',qname:'example.com',qtype:'AAAA'
};
const conditionChoices={
  l4proto:[['tcp','TCP'],['udp','UDP']],ipversion:[['4','IPv4'],['6','IPv6']],
  entry:[['mixed','Mixed'],['tun','TUN']],
  protocol:[['http','HTTP'],['connect','HTTP CONNECT'],['socks4','SOCKS4'],['socks4a','SOCKS4a'],['socks5','SOCKS5'],['tun','TUN']]
};
const domainModes={'':'后缀',suffix:'后缀',full:'完整',keyword:'关键字',regex:'正则'};
const dnsTransports={https:'DoH',tls:'DoT',udp:'UDP',tcp:'TCP','tcp+udp':'UDP → TCP'};

function dnsTransport(address) {
  const scheme=address.match(/^([a-z0-9+.-]+):\/\//i)?.[1]?.toLowerCase();
  if (!scheme) return address?'随请求':'';
  return Object.hasOwn(dnsTransports,scheme)?dnsTransports[scheme]:'未知协议';
}

function logicOperator(operator) {
  return node('span',operator==='and'?'且':'或','logic-operator logic-'+operator);
}

function logicSeparator(operator) {
  const separator=node('div',null,'logic-separator');
  separator.append(logicOperator(operator));
  return separator;
}

function flowConditions(conditions,kinds,results) {
  const list=node('ul',null,'flow-conditions');
  for (const [index,condition] of conditions.entries()) {
    const group=node('li');
    if (index>0) group.append(logicSeparator('and'));
    const item=node('div',null,'flow-condition');
    const heading=node('div',null,'flow-condition-heading');
    heading.append(node('strong',kinds[condition.kind]));
    if (condition.negated) heading.append(node('span','整组取反','flow-negation'));
    item.append(heading);
    item.title=ruleConditionText(condition);
    const result=results?.[index]?.result;
    if (result) {
      item.dataset.result=result;
      heading.append(node('small',result==='match'?'匹配':'不匹配'));
    }
    const choices=conditionChoices[condition.kind];
    const domain=condition.kind==='qname'||condition.kind==='domain';
    const alternatives=node('div',null,'flow-options');
    for (const [position,arg] of (condition.arguments??[]).entries()) {
      const option=node('span',null,'flow-option');
      if (position>0) option.append(logicOperator('or'));
      const value=choices?.find(([id])=>id===arg.value)?.[1]??arg.value;
      const mode=domain?domainModes[arg.key??'']:null;
      option.append(node('span',mode?mode+' '+value:value,'flow-value'));
      alternatives.append(option);
    }
    if (alternatives.childElementCount) item.append(alternatives);
    group.append(item);
    list.append(group);
  }
  return list;
}

function flowStep(id,rule,branch) {
  const step=node('li',null,'flow-step');
  step.dataset.flow=id;
  const connector=node('span',null,'flow-connector');
  connector.setAttribute('aria-hidden','true');
  step.append(rule,connector,branch);
  return step;
}

class RuleEditor {
  constructor(section,prefix,kinds,targets) {
    this.section=section;
    this.kinds=kinds;
    this.targets=targets;
    this.visual=$(prefix+'Visual');
    this.source=$(prefix+'Source');
    this.textField=$(prefix+'Text');
    this.mode=$(prefix+'Mode');
    this.add=$(prefix+'Add');
    this.source.oninput=()=>markRoutingDirty(section);
    this.mode.onclick=()=>this.switchMode();
    this.add.onclick=()=>this.edit();
  }
  load(source,model) {
    this.source.value=source;
    this.modelSource=source;
    this.model=structuredClone(model);
    this.model.rules??=[];
    this.render();
  }
  setTextMode(textMode) {
    this.visual.hidden=this.add.hidden=textMode;
    this.textField.hidden=!textMode;
    this.mode.textContent=textMode?'可视化编辑':'编辑源码';
  }
  async switchMode() {
    if (this.textField.hidden) {
      this.setTextMode(true);
      this.source.focus();
      return;
    }
    const endpoint=this.section==='dns'?'dns':'routing';
    setRoutingBusy(true);
    try {
      this.model=await configRequest(endpoint+'/preview',routingPayload(this.section),'POST');
      this.modelSource=this.source.value;
      this.model.rules??=[];
      if (dirtyRouting.has(this.section)) routingStatus(this.section,'有未保存的更改');
      this.setTextMode(false);
      this.render();
    } catch (err) {
      routingStatus(this.section,err.message,true);
    } finally {
      setRoutingBusy(false);
    }
  }
  selectLine(line,column) {
    this.setTextMode(true);
    const lines=this.source.value.split('\n');
    if (line<1 || line>lines.length) return;
    const start=lines.slice(0,line-1).reduce((sum,part)=>sum+part.length+1,0);
    const offset=column ? [...lines[line-1]].slice(0,column-1).join('').length : 0;
    this.source.focus();
    this.source.setSelectionRange(start+offset,start+lines[line-1].length);
    this.source.scrollTop=(line-1)*parseFloat(getComputedStyle(this.source).lineHeight);
  }
  targetSelect(name,update) {
    const options=this.targets();
    if (name && !options.some(([value])=>value===name)) options.push([name,name+'（未定义）']);
    return routingSelect(name,[['','请选择'],...options],update);
  }
  targetCard(name) {
    const card=node('div',null,'flow-target');
    card.append(node('strong',name||'请选择'));
    if (this.section==='dns') {
      if (name===dnsDirect) {
        card.append(node('small','系统解析器'));
      } else if (name) {
        const pool=routingDraft.dns.pools.find(item=>item.name===name);
        const transports=pool && new Set(pool.servers.map(dnsTransport));
        card.append(node('small',transports?[...transports].join(' · '):'上游池未定义'));
      }
    } else {
      const proxy=savedRouting.upstreams.find(item=>item.name===name);
      const description={DIRECT:'直连',REJECT:'拒绝',DNS:'转交 DNS 规则'}[name]
        ?? (proxy?.address.startsWith('http://')?'HTTP CONNECT':proxy?'SOCKS5':'出站未定义');
      card.append(node('small',description));
      if (name==='REJECT') card.dataset.reject='';
    }
    return card;
  }
  showTrace(result,source) {
    if (!this.trace && !result) return;
    this.trace=result;
    this.traceSource=source;
    this.render();
  }
  async revealTrace() {
    if (this.modelSource!==this.traceSource) await this.switchMode();
    const hit=this.visual.querySelector('[data-trace="hit"]');
    if (hit) {
      this.setTextMode(false);
      hit.tabIndex=-1;
      hit.focus({preventScroll:true});
      hit.scrollIntoView({block:'center'});
    }
  }
  render() {
    if (!this.model) return;
    const rules=this.model.rules;
    const trace=this.modelSource===this.traceSource?this.trace:null;
    const evaluated=new Map(trace?.rules.map(rule=>[rule.rule_id,rule]));
    const rows=rules.map((rule,index)=>{
      const id='rule-'+(index+1);
      const result=evaluated.get(id);
      const details=node('div',null,'flow-card');
      const heading=node('div',null,'flow-heading');
      heading.append(node('strong','规则 '+(index+1)));
      const actions=node('div',null,'routing-actions');
      const edit=routingButton('编辑',event=>this.edit(index,event.currentTarget));
      const move=offset=>{
        const target=index+offset;
        [rules[index],rules[target]]=[rules[target],rules[index]];
        this.change();
        this.visual.querySelectorAll('[data-edit-rule]')[target]?.focus();
      };
      edit.dataset.editRule='';
      const up=routingButton('上移',()=>move(-1));
      const down=routingButton('下移',()=>move(1));
      up.disabled=index===0;
      down.disabled=index===rules.length-1;
      const remove=routingButton('删除',()=>{
        rules.splice(index,1);
        this.change();
        (this.visual.querySelectorAll('[data-edit-rule]')[Math.min(index,rules.length-1)]||this.add).focus();
      },'danger');
      for (const action of [edit,up,down,remove]) action.setAttribute('aria-label',action.textContent+'规则 '+(index+1));
      actions.append(edit,up,down,remove);
      details.append(heading,flowConditions(rule.conditions,this.kinds,result?.conditions),actions);
      const step=flowStep(id,details,this.targetCard(rule.outbound));
      if (trace?.rule_id===id) {
        step.dataset.trace='hit';
        heading.append(node('small','试算命中','flow-status'));
      } else if (result) {
        step.dataset.trace='miss';
        heading.append(node('small','未命中，继续向下','flow-status'));
      }
      return step;
    });
    if (this.section==='rules') {
      const card=node('div',null,'flow-card flow-system');
      card.append(node('strong','透明 DNS 接管'),node('small','TUN · TCP / UDP · 目标端口 53'));
      const step=flowStep('dns-hijack',card,this.targetCard('DNS'));
      if (trace?.rule_id==='dns-hijack') {
        step.dataset.trace='hit';
        card.append(node('small','试算命中','flow-status'));
      }
      rows.unshift(step);
    } else if (routingDraft.dns.hosts.length) {
      const card=node('div',null,'flow-card flow-system');
      const edit=routingButton('查看绑定',()=>{
        selectDNSTab($('dnsHostsTab'));
        $('addDNSHost').focus();
      });
      const actions=node('div',null,'routing-actions');
      actions.append(edit);
      card.append(node('strong','Hosts 绑定'),node('small','优先按域名匹配'),actions);
      const result=node('div',null,'flow-target');
      result.append(node('strong','本地应答'),node('small','地址或域名重定向'));
      rows.unshift(flowStep('hosts',card,result));
    }
    const fallback=this.targetSelect(this.model.fallback,value=>{
      this.model.fallback=value;
      this.change(false);
      fallbackStep.lastElementChild.replaceWith(this.targetCard(value));
    });
    fallback.required=true;
    const setting=node('div',null,'flow-card flow-fallback');
    setting.append(routingField('兜底（fallback）',fallback));
    const fallbackStep=flowStep('default',setting,this.targetCard(this.model.fallback));
    if (trace?.rule_id==='default') {
      fallbackStep.dataset.trace='hit';
      setting.append(node('small','试算走兜底','flow-status'));
    }
    const start=node('div',null,'flow-start');
    start.append(node('strong',this.section==='dns'?'DNS 查询':'Mixed / TUN 会话'));
    const headings=node('div',null,'flow-labels');
    headings.append(node('span','按顺序匹配'),node('span','命中后前往'));
    const list=node('ol',null,'flow-steps');
    list.setAttribute('aria-label',this.section==='dns'?'DNS 查询流程':'路由流程');
    list.append(...rows,fallbackStep);
    this.visual.replaceChildren(start,headings,list);
  }
  change(render=true) {
    const comments=[...this.source.value.matchAll(/"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|(#.*)/g)]
      .flatMap(match=>match[1]?[match[1]]:[]);
    this.source.value=[
      ...comments,
      ...this.model.rules.map(rule=>rule.conditions.map(ruleConditionText).join(' && ')+' -> '+rule.outbound),
      'fallback: '+this.model.fallback,''
    ].join('\n');
    this.modelSource=this.source.value;
    markRoutingDirty(this.section);
    if (render) this.render();
  }
  edit(index,trigger=this.add) {
    const rule=index===undefined
      ? {outbound:'',conditions:[newCondition(Object.keys(this.kinds)[0])]}
      : structuredClone(this.model.rules[index]);
    const target=this.targetSelect(rule.outbound,value=>{rule.outbound=value});
    target.required=true;
    const conditionList=node('div',null,'visual-conditions');
    const render=()=>{
      const children=[];
      for (const [position,condition] of rule.conditions.entries()) {
        if (position>0) children.push(logicSeparator('and'));
        const group=node('fieldset',null,'visual-condition');
        group.append(node('legend','条件 '+(position+1)));
        const kind=routingSelect(condition.kind,Object.entries(this.kinds),value=>{
          rule.conditions[position]={...newCondition(value),negated:condition.negated};
          render();
          conditionList.querySelectorAll('[data-condition-kind]')[position]?.focus();
        });
        kind.dataset.conditionKind='';
        const invert=node('input');
        invert.type='checkbox';
        invert.checked=!!condition.negated;
        invert.onchange=()=>{condition.negated=invert.checked};
        const negate=node('label',null,'condition-negation');
        negate.append(invert,'整组取反');
        const heading=node('div',null,'condition-heading');
        heading.append(routingField('匹配字段',kind),negate);
        const remove=routingButton('删除条件',()=>{rule.conditions.splice(position,1);render();},'danger');
        remove.disabled=rule.conditions.length===1;
        heading.append(remove);
        group.append(heading);
        const domain=condition.kind==='domain'||condition.kind==='qname';
        const values=node('div',null,'condition-values');
        for (const [argIndex,arg] of (condition.arguments??[]).entries()) {
          if (argIndex>0) values.append(logicSeparator('or'));
          const row=node('div',null,'condition-argument');
          if (domain) {
            const mode=routingSelect(arg.key||'',[['','后缀'],['suffix','显式后缀'],['full','完整域名'],['keyword','关键字'],['regex','正则']],value=>{arg.key=value});
            row.append(routingField('方式',mode));
          }
          const choices=conditionChoices[condition.kind];
          const value=choices?routingSelect(arg.value,[['','请选择'],...choices],next=>{arg.value=next})
            :routingInput(arg.value,conditionExamples[condition.kind]||'',next=>{arg.value=next});
          value.required=true;
          row.append(routingField('匹配值 '+(argIndex+1),value));
          const removeValue=routingButton('删除值',()=>{condition.arguments.splice(argIndex,1);render();});
          removeValue.disabled=condition.arguments.length===1;
          row.append(removeValue);
          values.append(row);
        }
        group.append(values);
        group.append(routingButton('添加匹配值',()=>{
          condition.arguments.push({value:''});
          render();
          const groups=conditionList.querySelectorAll('.visual-condition');
          groups[position].querySelector('.condition-argument:last-child [required]').focus();
        }));
        children.push(group);
      }
      conditionList.replaceChildren(...children);
    };
    render();
    openConfigEditor({
      title:index===undefined?'添加规则':'编辑规则 '+(index+1),
      fields:[conditionList,routingButton('添加条件',()=>{
        rule.conditions.push(newCondition(Object.keys(this.kinds)[0]));
        render();
        conditionList.lastElementChild.querySelector('[data-condition-kind]').focus();
      }),routingField(this.section==='dns'?'选择上游池':'选择出站',target)],
      trigger,
      restoreFocus:()=>this.visual.querySelectorAll('[data-edit-rule]')[index??this.model.rules.length-1]||this.add,
      submit:()=>{
        if (rule.conditions.some(condition=>(condition.arguments??[]).some(arg=>!arg.value))) throw new Error('请填写匹配值。');
        this.model.rules[index??this.model.rules.length]=rule;
        this.change();
      }
    });
  }
}
function newCondition(kind) {
  return {kind,arguments:[{value:''}]};
}
function ruleConditionText(condition) {
  const args=(condition.arguments??[]).map(arg=>(arg.key?arg.key+': ':'')+JSON.stringify(arg.value));
  return (condition.negated?'!':'')+condition.kind+'('+args.join(', ')+')';
}
const routeEditor=new RuleEditor('rules','routing',routeConditionKinds,()=>[
  ['DIRECT','DIRECT · 直连'],['REJECT','REJECT · 拒绝'],
  ...savedRouting.upstreams.map(item=>[item.name,item.name])
]);
const dnsEditor=new RuleEditor('dns','dns',dnsConditionKinds,()=>[
  [dnsDirect,dnsDirect+' · 系统解析器'],
  ...routingDraft.dns.pools.map(pool=>[pool.name,pool.name])
]);
const dnsStrategies=[['failover','顺序故障转移'],['round-robin','轮询'],['parallel','并发择快']];
const dnsPoolLimit=18;
const dnsServerLimit=8;
const dnsPoolList=new DataList({
  toolbar:$('dnsPoolTools'),footer:$('dnsPoolPages'),searchLabel:'搜索上游池',size:5,
  sorts:[['name','按名称',pool=>pool.name],['strategy','按策略',dnsStrategyLabel]],render:renderDNSPools
});
const dnsHostList=new DataList({
  toolbar:$('dnsHostTools'),footer:$('dnsHostPages'),searchLabel:'搜索 Hosts',size:5,
  sorts:[['name','按域名',host=>host.name]],render:renderDNSHosts
});
function renderDNSHosts(reveal) {
  const {hosts}=routingDraft.dns;
  const visible=dnsHostList.items(hosts,host=>[host.name,host.target,...(host.addresses??[])].join(' '),reveal);
  configListEmpty('noDNSHosts',hosts,visible,'暂无 Hosts 绑定。','没有匹配的绑定。');
  $('dnsHostRows').replaceChildren(...visible.map((host,position)=>{
    const row=configRow(host);
    const details=node('div',null,'config-item-details');
    details.append(node('h3',host.name),node('p',host.target?'CNAME → '+host.target:host.addresses.join(' · '),'data-text'));
    const actions=node('div',null,'routing-actions');
    const edit=routingButton('编辑',event=>editDNSHost(event.currentTarget,host));
    edit.dataset.edit='';
    edit.setAttribute('aria-label','编辑绑定 '+host.name);
    const remove=routingButton('删除',()=>{
      const neighbor=visible[position+1]||visible[position-1];
      hosts.splice(hosts.indexOf(host),1);
      markRoutingDirty('dns');
      renderDNSHosts();
      dnsEditor.render();
      (configRowAction(neighbor)||$('addDNSHost')).focus();
    },'danger');
    remove.setAttribute('aria-label','删除绑定 '+host.name);
    actions.append(edit,remove);
    row.append(details,actions);
    return row;
  }));
}
function editDNSHost(trigger,host) {
  const {hosts}=routingDraft.dns;
  const name=routingInput(host?.name,'例如 app.example.com 或 *.example.com');
  name.required=true;
  const addresses=node('textarea');
  addresses.rows=4;
  addresses.spellcheck=false;
  addresses.placeholder='192.0.2.10\n2001:db8::10';
  addresses.value=host?.addresses?.join('\n')??'';
  const addressesField=routingField('IP 地址（每行一个）',addresses);
  const target=routingInput(host?.target,'例如 origin.example.com');
  const targetField=routingField('重定向目标域名',target);
  const mode=routingSelect(host?.target?'cname':'address',[['address','绑定 IP 地址'],['cname','重定向域名（CNAME）']],update);
  const modeField=routingField('绑定方式',mode);
  modeField.firstElementChild.id='dns-host-binding-mode';
  mode.setAttribute('aria-labelledby','dns-host-binding-mode');
  function update(value) {
    const redirect=value==='cname';
    targetField.hidden=!redirect;
    target.required=redirect;
    addressesField.hidden=redirect;
    addresses.required=!redirect;
  }
  update(mode.value);
  openConfigEditor({
    title:host?'编辑 Hosts 绑定':'添加 Hosts 绑定',
    fields:[routingField('域名',name),modeField,addressesField,targetField],
    action:host?undefined:'加入草稿',trigger,
    restoreFocus:()=>configRowAction(host)||$('addDNSHost'),
    submit:()=>{
      const domain=name.value.trim().toLowerCase().replace(/\.$/,'');
      if (!domain) throw new Error('请填写域名。');
      if (hosts.some(item=>item!==host && item.name===domain)) throw new Error('该域名已有绑定。');
      const values={name:domain};
      if (mode.value==='cname') {
        values.target=target.value.trim();
        if (!values.target) throw new Error('请填写重定向目标域名。');
      } else {
        values.addresses=addresses.value.split('\n').map(value=>value.trim()).filter(Boolean);
        if (!values.addresses.length) throw new Error('请填写至少一个 IP 地址。');
      }
      if (host) {
        delete host.target;
        delete host.addresses;
        Object.assign(host,values);
      } else {
        hosts.push(values);
      }
      markRoutingDirty('dns');
      renderDNSHosts(host||values);
      dnsEditor.render();
    }
  });
}
function dnsStrategyLabel(pool) {
  return dnsStrategies.find(([value])=>value===pool.strategy)?.[1]||dnsStrategies[0][1];
}
function renderDNSPools(reveal) {
  const {pools}=routingDraft.dns;
  const visible=dnsPoolList.items(pools,pool=>[pool.name,...pool.servers,dnsStrategyLabel(pool)].join(' '),reveal);
  configListEmpty('noDNSPools',pools,visible,'暂无自定义上游池。','没有匹配的上游池。');
  $('dnsPoolRows').replaceChildren(...visible.map((pool,position)=>{
    const row=configRow(pool);
    const details=node('div',null,'config-item-details');
    details.append(node('h3',pool.name),node('p',pool.servers.join(' · '),'data-text'),
      node('small',dnsStrategyLabel(pool)+' · '+(pool.cache_size?'缓存 '+pool.cache_size+' 条':'缓存关闭')));
    const actions=node('div',null,'routing-actions');
    const edit=routingButton('编辑',event=>editDNSPool(event.currentTarget,pool));
    edit.dataset.edit='';
    edit.setAttribute('aria-label','编辑上游池 '+pool.name);
    const remove=routingButton('删除',()=>{
      const neighbor=visible[position+1]||visible[position-1];
      pools.splice(pools.indexOf(pool),1);
      markRoutingDirty('dns');
      renderDNSPools();
      dnsEditor.render();
      (configRowAction(neighbor)||$('addDNSPool')).focus();
    },'danger');
    remove.setAttribute('aria-label','删除上游池 '+pool.name);
    actions.append(edit,remove);
    row.append(details,actions);
    return row;
  }));
  $('addDNSPool').disabled=pools.length>=dnsPoolLimit;
}
function editDNSPool(trigger, pool) {
  const {pools}=routingDraft.dns;
  const name=routingInput(pool?.name,'例如 office');
  name.required=true;
  name.maxLength=48;
  name.pattern='[a-z0-9_\\-]+';
  const strategy=routingSelect(pool?.strategy||dnsStrategies[0][0],dnsStrategies);
  const servers=pool?.servers.length?[...pool.servers]:[''];
  const serverField=node('fieldset',null,'dns-server-fields');
  serverField.append(node('legend','DNS 上游'));
  const serverRows=node('div',null,'dns-server-rows');
  const addServer=routingButton('添加上游 URL',()=>{
    servers.push('');
    renderServers();
    serverRows.lastElementChild.querySelector('input').focus();
  });
  function renderServers() {
    serverRows.replaceChildren(...servers.map((address,index)=>{
      const row=node('div',null,'dns-server-row');
      const protocol=node('small',dnsTransport(address),'dns-server-protocol');
      const uri=routingInput(address,index===0?'https://dns.example.com/dns-query':'tcp+udp://192.168.1.53',value=>{
        servers[index]=value;
        protocol.textContent=dnsTransport(value);
      });
      uri.required=true;
      uri.inputMode='url';
      protocol.id='dns-server-protocol-'+(index+1);
      uri.setAttribute('aria-describedby',protocol.id);
      const field=node('div',null,'routing-field');
      field.append(routingField('上游 URL '+(index+1),uri),protocol);
      const remove=routingButton('删除',()=>{
        servers.splice(index,1);
        renderServers();
        serverRows.children[Math.min(index,servers.length-1)].querySelector('input').focus();
      },'danger');
      remove.disabled=servers.length===1;
      remove.setAttribute('aria-label','删除上游 URL '+(index+1));
      row.append(field,remove);
      return row;
    }));
    addServer.disabled=servers.length>=dnsServerLimit;
  }
  renderServers();
  serverField.append(serverRows,addServer,node('small','最多 8 个。支持 DoH、DoT、UDP、TCP 和 tcp+udp。'));
  const cache=node('input');
  cache.type='number';
  cache.min=0;
  cache.max=65536;
  cache.step=1;
  cache.value=pool?.cache_size??0;
  const cacheField=routingField('缓存条目上限',cache);
  cacheField.append(node('small','0 表示关闭缓存。容量满时先淘汰最早写入的记录。'));
  const options=node('div',null,'editor-pair');
  options.append(routingField('选取策略',strategy),cacheField);
  openConfigEditor({
    title:pool?'编辑 DNS 池':'添加 DNS 池',
    fields:[routingField('池名称',name),serverField,options],
    action:pool?undefined:'加入草稿',trigger,
    restoreFocus:()=>configRowAction(pool)||$('dnsPoolTools').querySelector('input'),
    submit:()=>{
      const addresses=servers.map(address=>address.trim());
      if (addresses.some(address=>!address)) throw new Error('请填写每项上游 URL。');
      if (name.value===dnsDirect.toLowerCase()) throw new Error('DNS 池名称 direct 已保留。');
      if (pools.some(item=>item!==pool && item.name===name.value)) throw new Error('DNS 池名称已存在。');
      const values={name:name.value,servers:addresses,strategy:strategy.value,cache_size:Number(cache.value)};
      if (pool) {
        Object.assign(pool,values);
      } else {
        pools.push(values);
      }
      markRoutingDirty('dns');
      renderDNSPools(pool||values);
      dnsEditor.render();
    }
  });
}
function applyRouting(snapshot, section) {
  if (savedRouting?.revision!==snapshot.revision || section==='rules') clearRoutingTrace();
  dirtyRouting.delete(section);
  savedRouting=snapshot;
  if (!dirtyRouting.has('upstreams')) {
    routingDraft.upstreams=snapshot.upstreams.map(item=>({...item,originalName:item.name}));
  }
  if (!dirtyRouting.has('rules')) routeEditor.load(snapshot.rules,snapshot.routing_editor);
  else routeEditor.render();
  text('routingOutbounds',[...Object.keys(builtInOutbounds),...snapshot.upstreams.map(item=>item.name)].join('、'));
  renderUpstreams();
  if (!dirtyRouting.has('dns')) {
    routingDraft.dns={pools:structuredClone(snapshot.dns.pools),hosts:structuredClone(snapshot.dns.hosts??[])};
    dnsEditor.load(snapshot.dns.rules,snapshot.dns_editor);
    renderDNSHosts();
    renderDNSPools();
  }
}
function routingRevision(section) {
  return section==='dns'?savedRouting.dns.revision:savedRouting[section+'_revision'];
}
function markRoutingDirty(section) {
  if (section==='rules') clearRoutingTrace();
  if (savedRouting && !dirtyRouting.has(section)) {
    dirtyRouting.set(section,routingRevision(section));
    routingStatus(section,'有未保存的更改');
  }
}
async function configRequest(endpoint,config,method='PUT') {
  const response=await fetch('/api/'+endpoint,config ? {
    method,headers:{'Content-Type':'application/json'},body:JSON.stringify(config),signal:AbortSignal.timeout(10000)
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
  setTraceAvailability();
}
const traceForm=$('traceForm');
let traceBusy=false;
function clearRoutingTrace() {
  routeEditor.showTrace(null);
  if (!traceBusy) $('traceResult').hidden=true;
}
function setTraceAvailability() {
  const disabled=routingBusy || traceBusy || !savedRouting;
  traceForm.querySelector('fieldset').disabled=disabled;
  traceForm.querySelector('button[type=submit]').disabled=disabled;
  const destination=$('traceDestination').value.trim();
  const ipTarget=/^(?:\d+(?:\.\d+){3}|\[[^\]]+:.*\]):\d+$/.test(destination);
  $('traceDomain').disabled=!ipTarget || $('traceEntry').value!=='tun' || $('traceNetwork').value!=='tcp';
  const mixed=$('traceEntry').value==='mixed';
  $('traceDSCP').closest('label').hidden=$('traceDSCP').disabled=mixed;
  for (const id of ['traceProtocol','traceInboundPort']) {
    $(id).closest('label').hidden=!mixed;
    $(id).disabled=!mixed;
  }
  const protocol=$('traceProtocol'), udp=$('traceNetwork').value==='udp';
  for (const option of protocol.options) option.disabled=udp && option.value!=='' && option.value!=='socks5';
  if (protocol.selectedOptions[0]?.disabled) protocol.value='';
}
traceForm.oninput=()=>{
  clearRoutingTrace();
  setTraceAvailability();
};
traceForm.onsubmit=async event=>{
  event.preventDefault();
  if (routingBusy || traceBusy || !savedRouting) return;
  const request={
    entry:$('traceEntry').value,network:$('traceNetwork').value,
    source:$('traceSource').value.trim(),destination:$('traceDestination').value.trim()
  };
  if (!$('traceDomain').disabled) request.domain=$('traceDomain').value.trim();
  if (!$('traceDSCP').disabled && $('traceDSCP').value) request.dscp=$('traceDSCP').valueAsNumber;
  if (!$('traceProtocol').disabled && $('traceProtocol').value) request.protocol=$('traceProtocol').value;
  if (!$('traceInboundPort').disabled && $('traceInboundPort').value) request.in_port=$('traceInboundPort').valueAsNumber;
  if ($('traceConfig').value==='draft') request.draft=routingPayload('rules').rules;
  const source=request.draft??savedRouting.rules;
  clearRoutingTrace();
  traceBusy=true;
  setTraceAvailability();
  $('traceResult').hidden=false;
  $('traceStatus').classList.remove('routing-error');
  text('traceStatus','正在试算…');
  $('traceRules').replaceChildren();
  try {
    const result=await configRequest('routing/trace',request,'POST');
    const label=result.draft?'草稿 · 配置版本 ':'配置版本 ';
    const sameSource=source===routeEditor.source.value && result.revision===savedRouting.revision;
    text('traceStatus',label+result.revision+' · '+ruleName(result.rule_id)+' → '+outboundName(result.outbound)+
      (result.truncated?' · 显示前 256 条规则':''));
    if (result.rule_id==='default' && result.line && sameSource) {
      $('traceStatus').append(' ',routingButton('第 '+result.line+' 行',()=>routeEditor.selectLine(result.line)));
    }
    if (sameSource) {
      routeEditor.showTrace(result,source);
      $('traceStatus').append(' ',routingButton('查看流程',()=>routeEditor.revealTrace()));
    }
    $('traceRules').replaceChildren(...result.rules.map(rule=>{
      const row=node('li');
      const summary=(rule.matched?'命中':'未命中')+' · '+rule.outbound;
      const heading=node('div',null,'trace-rule-heading');
      heading.append(sameSource
        ? routingButton('第 '+rule.line+' 行',()=>routeEditor.selectLine(rule.line))
        : node('small','第 '+rule.line+' 行'),node('strong',summary));
      row.append(heading);
      for (const condition of rule.conditions) {
        row.append(node('code',condition.value+' · '+(condition.result==='match'?'匹配':'不匹配')));
      }
      return row;
    }));
  } catch (err) {
    $('traceStatus').classList.add('routing-error');
    text('traceStatus',err.message);
  } finally {
    traceBusy=false;
    setTraceAvailability();
  }
};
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
$('addDNSPool').onclick=event=>editDNSPool(event.currentTarget);
$('addDNSHost').onclick=event=>editDNSHost(event.currentTarget);
$('addUpstream').onclick=event=>editUpstream(routingDraft.upstreams.length,event.currentTarget);
function routingPayload(section) {
  const revision=routingRevision(section);
  switch (section) {
  case 'rules':
    return {revision,rules:routeEditor.source.value};
  case 'upstreams':
    return {revision,upstreams:routingDraft.upstreams.map(({name,url})=>({name,url}))};
  case 'dns':
    return {revision,pools:routingDraft.dns.pools,hosts:routingDraft.dns.hosts,rules:dnsEditor.source.value};
  }
}
async function saveRouting(section) {
  if (routingBusy || !savedRouting) return;
  if (dirtyRouting.has(section) && dirtyRouting.get(section)!==routingRevision(section)) {
    routingStatus(section,'配置版本已被更新，请重新加载此页。',true);
    return;
  }
  const payload=routingPayload(section);
  setRoutingBusy(true);
  routingStatus(section,'正在保存…');
  try {
    applyRouting(await configRequest(routingEndpoints[section],payload),section);
    routingStatus(section,'已保存版本 '+routingRevision(section)+'，对新会话生效。');
  } catch (err) {
    routingStatus(section,err.message,true);
    if (section==='rules' || section==='dns') {
      const editor=section==='dns'?dnsEditor:routeEditor;
      const sourceLocation=err.message.match(/第 (\d+) 行，第 (\d+) 列/);
      if (sourceLocation) configForms[section].querySelector('.routing-status').append(
        ' ',routingButton('定位错误',()=>{
          if (section==='dns') selectDNSTab($('dnsRulesTab'));
          editor.selectLine(Number(sourceLocation[1]),Number(sourceLocation[2]));
        }));
    }
  } finally {
    setRoutingBusy(false);
  }
}
for (const [section,form] of Object.entries(routingForms)) {
  form.querySelector('[data-reload]').onclick=()=>loadRouting(section);
  form.onsubmit=event=>{
    event.preventDefault();
    saveRouting(section);
  };
}
let savedSettings, settingsBusy=false;
const reloadSettingsButton=configForms.settings.querySelector('[data-reload]');
function renderSettings(settings, status) {
  savedSettings=settings;
  const proxies=settings.trusted_proxies;
  const list=$('trustedProxySummary');
  list.replaceChildren(...proxies.map(address=>node('li',address)));
  list.hidden=proxies.length===0;
  $('noTrustedProxies').hidden=proxies.length!==0;
  text('savedBypassMark','已保存 0x'+settings.bypass_mark.toString(16));
  text('activeBypassMark','当前生效 0x'+settings.active_bypass_mark.toString(16));
  $('settingsSummary').hidden=false;
  const pending=settings.bypass_mark!==settings.active_bypass_mark;
  const version=status+'版本 '+settings.revision;
  routingStatus('settings',pending?version+'。防环路标记将在重启后生效。':version);
}
async function loadSettings() {
  if (settingsBusy) return;
  settingsBusy=reloadSettingsButton.disabled=$('editSettings').disabled=true;
  routingStatus('settings','正在读取配置…');
  try {
    renderSettings(await configRequest('settings'),'已加载');
  } catch (err) {
    routingStatus('settings',err.message,true);
  } finally {
    settingsBusy=reloadSettingsButton.disabled=false;
    $('editSettings').disabled=!savedSettings;
  }
}
reloadSettingsButton.onclick=loadSettings;
$('editSettings').onclick=event=>{
  if (!savedSettings) return;
  const {revision,bypass_mark,trusted_proxies}=savedSettings;
  const trusted=node('textarea');
  trusted.id='trustedProxies';
  trusted.value=trusted_proxies.join('\n');
  trusted.rows=5;
  trusted.spellcheck=false;
  trusted.placeholder='留空拒绝所有 PROXY 头';
  const trustedField=routingField('可信前置代理',trusted);
  trustedField.append(node('small','每行一个 IP 或 CIDR，用于验证新连接中的 PROXY 头。'));
  const bypassMark=node('input');
  bypassMark.id='bypassMark';
  bypassMark.required=true;
  bypassMark.spellcheck=false;
  bypassMark.value='0x'+bypass_mark.toString(16);
  const bypassField=routingField('防环路标记',bypassMark);
  bypassField.append(node('small','支持十进制和十六进制。修改后在重启时生效。'));
  openConfigEditor({
    title:'编辑通用设置',
    fields:[trustedField,bypassField],
    action:'保存设置',
    trigger:event.currentTarget,
    async submit() {
      const markText=bypassMark.value.trim();
      const mark=Number(markText);
      if (!/^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(markText) || mark<1 || mark>0xffffffff) {
        throw new Error('防环路标记必须为 1 到 4294967295。');
      }
      const proxies=trusted.value.split('\n').map(line=>line.trim()).filter(Boolean);
      renderSettings(await configRequest('settings',{revision,bypass_mark:mark,trusted_proxies:proxies}),'已保存');
    }
  });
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
function showNavigation(isOpen) {
  $('sidebar').dataset.open = String(isOpen);
  $('navBackdrop').hidden = !isOpen;
  $('menu').setAttribute('aria-expanded',String(isOpen));
  $('workspace').inert = isOpen;
  document.body.classList.toggle('nav-open',isOpen);
  if (isOpen) $('sidebar').querySelector('[aria-current="page"]').focus();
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
  traceForm.hidden=section!=='rules';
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
    closeConfigEditor();
    $('details').close();
    $('confirm').close();
  }
  if (view==='logs') {
    if (newPage) logList.reset();
    else renderLogs();
  }
  if (view==='connections') renderConnections();
  if (view==='overview') { draw(); renderRecent(); }
  if (section==='settings') {
    if (!savedSettings) loadSettings();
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
