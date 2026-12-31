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

  bindHeaders(table, {cycleDefault=false}={}) {
    this.headers=[...table.querySelectorAll('th[data-sort]')];
    for (const header of this.headers) {
      const button=node('button',header.textContent,'sort-header');
      button.type='button';
      button.onclick=()=>{
        const key=header.dataset.sort;
        const same=this.sort.value===key;
        this.sort.value=cycleDefault && same && this.direction===-1?'':key;
        this.direction=same?-this.direction:1;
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
const configPages={'#config':'routing','#config/outbounds':'outbounds','#config/dns':'dns','#config/settings':'settings'};
const pageNames = {overview:'总览', connections:'连接', topology:'拓扑', logs:'日志', routing:'路由', outbounds:'出站', dns:'DNS', settings:'设置'};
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
const stageNames = {client: '客户端', 'front-proxy': '可信前置代理', mixed: 'Mixed', tc: 'TC', tun: 'TUN', direct: builtInOutbounds.DIRECT, reject: builtInOutbounds.REJECT, http: 'HTTP CONNECT', socks5: 'SOCKS5', pool: '出站池', dns: 'DNS', target: '目标服务'};
const ruleName = rule => ({default:'兜底','dns-hijack':'DNS 接管'})[rule] || rule || '—';
function outboundName(outbound, address = true) {
  const type = stageNames[outbound.type] ?? outbound.type;
  const name = outbound.name===outbound.type.toUpperCase() ? '' : outbound.name;
  const label = [name, type, address && outbound.address, outbound.interface].filter(Boolean).join(' · ');
  return outbound.pool ? outbound.pool+' → '+label : label;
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
  const icmp=active.filter(c => c.network==='icmp').length;
  text('active',active.length); text('types','TCP '+tcp+'  ·  UDP '+(active.length-tcp-icmp)+'  ·  ICMP '+icmp);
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
  const button = node('button', c.target_domain || c.destination, 'target');
  button.dataset.session = c.id;
  button.title = c.destination;
  button.onclick = () => detail(c, button);
  const path=c.target_domain ? c.destination+' · '+(c.sniffed_protocol||c.network).toUpperCase()
    : '#'+c.id+' · '+c.network.toUpperCase()+' / '+c.protocol.toUpperCase();
  cell.append(button,node('small',path));
  return cell;
}
function routeCell(c) {
  const cell=node('td',outboundName(c.outbound,false),'session-route');
  cell.title=outboundName(c.outbound);
  cell.append(node('small', ruleName(c.rule_id)));
  if (c.dial_error) {
    const failure=node('small','拨号失败','dial-error');
    failure.title=c.dial_error;
    cell.append(failure);
  }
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
  c.id, c.closed ? '已关闭' : '活跃', c.source, c.destination, c.target_domain, c.sniffed_protocol, c.remote,
  c.proxy_peer, c.network, c.protocol, c.association_id, outboundName(c.outbound), c.outbound.name, c.outbound.type,
  c.upstream_peer, c.outbound_local, c.dial_error, c.dial_error?'拨号失败':'', c.rule_id, ruleName(c.rule_id), pathNames[c.path] || c.entry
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
    ...(c.sniffed_protocol ? [['识别协议',c.sniffed_protocol.toUpperCase()]] : []),
    ...(c.remote ? [['实际目标',c.remote]] : []),
    ['开始时间',new Date(c.started).toLocaleString()],['关闭时间',c.closed?new Date(c.closed).toLocaleString():'—']
  ]);
  detailSection('detailRouting',[
    ['出站',outboundName(c.outbound)],
    ['命中规则',ruleName(c.rule_id)],['路由版本',c.route_revision],
    ...(c.outbound_local ? [['出站本地地址',c.outbound_local]] : []),
    ...(c.upstream_peer ? [['上游对端',c.upstream_peer]] : []),
    ...(c.dial_error ? [['拨号失败',c.dial_error]] : [])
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
    let info=fieldsText;
    if (msg==='route selected') info=[fields.source+' → '+fields.destination,ruleName(fields.rule_id),fields.outbound_name,fields.outbound_interface].filter(Boolean).join('  ·  ');
    if (msg==='session log summary') info='已合并路由 '+fields.skipped_routes+' 条、允许 '+fields.skipped_allowed+' 条、拒绝或失败 '+fields.skipped_denied+' 条、警告 '+fields.skipped_warnings+' 条、调试 '+fields.skipped_debug+' 条';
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
const iconPaths={
  route:'M6 15V5m0 6h8a4 4 0 0 0 4-4V3m-4 4 4-4 4 4M2 7l4-4 4 4M9 18a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
  layers:'m2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM2 12h20M12 2c-6 6-6 14 0 20 6-6 6-14 0-20Z',
  settings:'M3 6h4m4 0h10M3 12h11m4 0h3M3 18h4m4 0h10M11 6a2 2 0 1 1-4 0 2 2 0 0 1 4 0m7 6a2 2 0 1 1-4 0 2 2 0 0 1 4 0m-7 6a2 2 0 1 1-4 0 2 2 0 0 1 4 0',
  save:'M4 3h13l4 4v14H3V3zM8 3v6h8V3M7 21v-8h10v8',
  trace:'M20 12a8 8 0 1 1-16 0 8 8 0 0 1 16 0M12 2v4m0 12v4M2 12h4m12 0h4m-8 0a2 2 0 1 1-4 0 2 2 0 0 1 4 0',
  play:'M6 4v16l13-8z',
  plus:'M12 5v14M5 12h14',
  server:'M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1',
  arrow:'M4 12h16m-6-6 6 6-6 6',
  edit:'m4 15 12-12 5 5L9 20l-6 1zM13 6l5 5',
  trash:'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15m-8 4v7m4-7v7',
  up:'m6 15 6-6 6 6',
  down:'m6 9 6 6 6-6',
  grip:'M9 6h.2M9 12h.2M9 18h.2M15 6h.2M15 12h.2M15 18h.2',
  shield:'m12 2 8 3v6q0 7-8 11-8-4-8-11V5zM8 12l3 3 5-6',
  log:'M5 3h14v18H5zM9 8h6m-6 4h6m-6 4h3',
  close:'M6 6l12 12M6 18 18 6'
};
function configIcon(name) {
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('viewBox','0 0 24 24');
  svg.setAttribute('aria-hidden','true');
  svg.classList.add('config-icon');
  const path=document.createElementNS(svg.namespaceURI,'path');
  path.setAttribute('d',iconPaths[name]);
  svg.append(path);
  return svg;
}
for (const icon of document.querySelectorAll('[data-icon]')) icon.replaceWith(configIcon(icon.dataset.icon));
function iconButton(button,name) {
  button.title ||= button.getAttribute('aria-label') || button.textContent;
  button.classList.add('icon-btn');
  button.replaceChildren(configIcon(name));
  return button;
}

let savedConfig, configBusy=false;
const configDraft={}, dirtyConfig=new Set();
const configTabs=[...$('configTabs').querySelectorAll('[role=tab]')];
const configHash=section=>section==='routing'?'#config':'#config/'+section;
function showConfigSection(section) {
  for (const tab of configTabs) {
    const selected=tab.dataset.section===section;
    tab.setAttribute('aria-selected',String(selected));
    tab.tabIndex=selected?0:-1;
    $(tab.getAttribute('aria-controls')).hidden=!selected;
  }
  $('configLink').href=configHash(section);
  if (section==='outbounds') loadInterfaces();
  if (!savedConfig) {
    loadConfig();
    return;
  }
  if (section==='outbounds') renderOutbounds();
  if (section==='dns') {
    renderDNSPools();
    dnsEditor.render();
  }
  if (section==='routing') routeEditor.render();
}
function selectConfigTab(selected) {
  if (selected.dataset.section) {
    location.hash=configHash(selected.dataset.section);
    return;
  }
  for (const control of $('dnsSection').querySelectorAll('[data-dns-tab]')) {
    control.hidden=control.dataset.dnsTab!==selected.id;
  }
  if (selected.id==='dnsRulesTab') {
    $('dnsAdd').hidden=$('dnsFilters').hidden=!$('dnsText').hidden;
  }
  for (const tab of selected.parentElement.querySelectorAll('[role=tab]')) {
    const active=tab===selected;
    tab.setAttribute('aria-selected',String(active));
    tab.tabIndex=active?0:-1;
    $(tab.getAttribute('aria-controls')).hidden=!active;
  }
}
for (const list of document.querySelectorAll('#configTabs, .config-tabs')) {
  const tabs=[...list.querySelectorAll('[role=tab]')];
  for (const [index,tab] of tabs.entries()) {
    tab.onclick=()=>selectConfigTab(tab);
    tab.onkeydown=event=>{
      let next;
      switch (event.key) {
      case 'ArrowLeft': next=(index+tabs.length-1)%tabs.length; break;
      case 'ArrowRight': next=(index+1)%tabs.length; break;
      case 'Home': next=0; break;
      case 'End': next=tabs.length-1; break;
      default: return;
      }
      event.preventDefault();
      selectConfigTab(tabs[next]);
      tabs[next].focus();
    };
  }
}
$('dnsSection').addEventListener('invalid',event=>{
  const panel=event.target.closest('[role=tabpanel][hidden]');
  if (panel) selectConfigTab($(panel.getAttribute('aria-labelledby')));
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
  text('editorSection',pageNames[view]+' / 配置草稿');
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
let devices, loadingInterfaces=false;
function fillInterfaces(select, value) {
  const options=[new Option('系统默认','')];
  for (const link of devices??[]) {
    const state=!link.up?'已停用':!link.running?'未连接':link.loopback?'回环':'';
    const option=new Option(state?link.name+' · '+state:link.name,link.name);
    if (!link.up || !link.running) option.dataset.unavailable='';
    options.push(option);
  }
  // 网卡暂时消失也要保留绑定，防止保存其他字段时意外切回系统路由。
  if (value && !options.some(option=>option.value===value)) {
    const missing=new Option(value+(devices?' · 未找到':''),value);
    if (devices) missing.dataset.unavailable='';
    options.push(missing);
  }
  select.replaceChildren(...options);
  select.value=value;
}
$('refreshInterfaces').onclick=loadInterfaces;
async function loadInterfaces() {
  if (loadingInterfaces) return;
  loadingInterfaces=true;
  const button=$('refreshInterfaces');
  const status=document.querySelector('.interface-status');
  button.disabled=true;
  button.textContent='读取中…';
  status.hidden=true;
  let message='';
  try {
    devices=await configRequest('interfaces');
    devices.sort((a,b)=>Number(b.running)-Number(a.running) || Number(!!a.loopback)-Number(!!b.loopback) || listCollator.compare(a.name,b.name));
    for (const select of document.querySelectorAll('.interface-select')) fillInterfaces(select,select.value);
    if (!devices.length) message='没有可选网卡，请检查网络后刷新。';
  } catch (err) {
    message='网卡列表读取失败，已保留原选择。请刷新网卡重试。';
  } finally {
    loadingInterfaces=false;
    status.textContent=message;
    status.hidden=!message;
    button.textContent='刷新网卡';
    button.disabled=false;
  }
}
function outboundInterface(item, label, onChange) {
  const select=node('select',null,'interface-select');
  fillInterfaces(select,item.interface||'');
  select.setAttribute('aria-label',label);
  select.onchange=()=>{
    item.interface=select.value;
    onChange?.();
  };
  return routingField('出口网卡',select);
}
const memberSelection=new Set();
const maxOutboundMembers=8;
const outboundKinds=[...$('outboundKinds').querySelectorAll('button')];
let outboundKind='all';
function outboundKindOf(item) {
  if (item.members) return 'pool';
  return item.type==='direct'?'direct':'proxy';
}
function outboundType(item) {
  return stageNames[item.members?'pool':item.type];
}
function outboundDetails(item) {
  return item.members?item.members.join(' '):outboundEndpoint(item);
}
function outboundSelection(item) {
  return item.members?poolStrategyLabel(item):item.interface||'系统默认';
}
const outboundList=new DataList({
  toolbar:$('outboundTools'),footer:$('outboundPages'),searchLabel:'搜索名称、地址、网卡或成员',
  sorts:[['name','按名称',item=>item.name],['type','按类型',outboundType],['address','按地址或成员',outboundDetails],
    ['interface','按网卡或策略',outboundSelection],['count','按成员数',item=>item.members?.length||0]],
  render:renderOutbounds
});
for (const button of outboundKinds) {
  button.onclick=()=>{
    outboundKind=button.dataset.kind;
    outboundList.reset();
  };
}
function updateMemberSelection() {
  const count=memberSelection.size;
  $('addOutbound').hidden=count>0;
  $('clearMembers').hidden=!count;
  $('addOutboundPool').classList.toggle('primary',count>0);
  text('addOutboundPool',count?'创建出站池 ('+count+'/'+maxOutboundMembers+')':'添加出站池');
  const checks=[...$('nodeCards').querySelectorAll('input[type=checkbox]')];
  let checked=0;
  for (const input of checks) {
    input.checked=memberSelection.has(input.value);
    input.disabled=!input.checked && count>=maxOutboundMembers;
    if (input.checked) checked++;
  }
  const all=$('selectOutbounds');
  all.checked=checked>0 && checked===checks.length;
  all.indeterminate=checked>0 && !all.checked;
  all.disabled=!checks.length || (checked===0 && count>=maxOutboundMembers);
  all.title=checked && count>=maxOutboundMembers?'取消选择本页出站':'选择本页出站，最多 '+maxOutboundMembers+' 个';
  all.setAttribute('aria-label',all.title);
}
$('selectOutbounds').onchange=event=>{
  const select=event.target.checked && memberSelection.size<maxOutboundMembers;
  for (const input of $('nodeCards').querySelectorAll('input[type=checkbox]')) {
    if (!select) memberSelection.delete(input.value);
    else if (memberSelection.size<maxOutboundMembers) memberSelection.add(input.value);
  }
  updateMemberSelection();
};
$('clearMembers').onclick=()=>{
  memberSelection.clear();
  updateMemberSelection();
  $('addOutboundPool').focus();
};
const configRows=new WeakMap();
function configRow(item) {
  const row=node('article');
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
function outboundEndpoint(item) {
  if (item.type==='direct') return '直连';
  if (!item.url) return item.address||'';
  const parsed=new URL(item.url);
  return parsed.protocol+'//'+parsed.host;
}
function editOutbound(index,trigger) {
  const items=configDraft.outbounds.items;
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
  const type=routingSelect((adding?outboundKind:item.type)==='direct'?'direct':'proxy',[
    ['proxy','代理（HTTP / SOCKS5）'],['direct','直连（DIRECT）']
  ],updateURLHint);
  const typeField=routingField('出站类型',type);
  const directHint=node('small','直接连接目标，出口网卡独立于内置 DIRECT。');
  typeField.append(directHint);
  const url=routingInput(item.url,'',value=>{item.url=value});
  url.inputMode='url';
  const address=routingField('代理 URL',url);
  const hint=node('small');
  address.append(hint);
  function updateURLHint() {
    const direct=type.value==='direct';
    const retained=item.address && item.name===item.originalName;
    directHint.hidden=!direct;
    address.hidden=url.disabled=direct;
    url.required=!direct && !retained;
    url.placeholder=retained?item.address:'socks5://host:1080';
    hint.textContent=retained
      ? (item.has_credentials?'已保存凭据。':'')+'留空沿用原配置。'
      : '支持 HTTP CONNECT 和 SOCKS5。';
  }
  updateURLHint();
  openConfigEditor({
    title:adding?'添加出站':'编辑出站',
    fields:[nameField,typeField,address,outboundInterface(item,'出口网卡')],trigger,
    action:adding?'加入草稿':undefined,
    restoreFocus:()=>configRowAction(item)||$('addOutbound'),
    submit:()=>{
      if (!item.name) throw new Error('请输入出站名称。');
      if (['direct','reject','dns'].includes(item.name)) throw new Error('出站名称不能使用保留名称 direct、reject 或 dns。');
      if (items.some((other,i)=>i!==index && item.name===other.name) || configDraft.outbounds.pools.some(pool=>pool.name===item.name)) {
        throw new Error('出站或出站池名称已存在。');
      }
      if (type.value==='direct') {
        item.type='direct';
        item.url='';
      } else if (item.url) {
        let parsed;
        try { parsed=new URL(item.url); } catch {}
        if (!parsed?.hostname || !/^(?:http|socks5):\/\//i.test(item.url)) {
          throw new Error('请输入有效的 HTTP 或 SOCKS5 代理 URL。');
        }
        item.type=parsed.protocol.slice(0,-1);
      } else if (url.required) {
        throw new Error('请输入代理 URL。');
      } else {
        item.type=item.address.split(':',1)[0];
      }
      if (!adding && items[index].name!==item.name) {
        if (memberSelection.has(items[index].name)) {
          const renamed=[...memberSelection].map(value=>value===items[index].name?item.name:value);
          memberSelection.clear();
          for (const value of renamed) memberSelection.add(value);
        }
        for (const pool of configDraft.outbounds.pools) {
          pool.members=pool.members.map(member=>member===items[index].name?item.name:member);
        }
      }
      items[index]=item;
      markConfigDirty('outbounds');
      renderOutbounds(item);
    }
  });
}
function outboundSearch(item) {
  return [item.name,outboundType(item),outboundDetails(item),outboundSelection(item)].join(' ');
}
function describeMember(button,item) {
  button.dataset.member=item.name;
  button.title='定位出站 '+item.name+' · '+outboundSelection(item);
  button.replaceChildren(configIcon(item.type==='direct'?'arrow':'server'),item.name,
    node('small',outboundType(item)+' · '+outboundSelection(item)));
}
function renderOutbounds(reveal) {
  const {direct,items:outbounds,pools}=configDraft.outbounds;
  const all=[direct,...outbounds,...pools];
  if (reveal) {
    if (outboundKind!=='all' && outboundKindOf(reveal)!==outboundKind) outboundKind='all';
    if (!outboundSearch(reveal).toLowerCase().includes(outboundList.query)) outboundList.search.value='';
  }
  for (const button of outboundKinds) {
    const kind=button.dataset.kind;
    button.setAttribute('aria-pressed',String(outboundKind===kind));
    button.querySelector('span').textContent=kind==='all'?all.length:all.filter(item=>outboundKindOf(item)===kind).length;
  }
  const items=outboundKind==='all'?all:all.filter(item=>outboundKindOf(item)===outboundKind);
  const visible=outboundList.items(items,outboundSearch,reveal);
  const nodes=new Map([direct,...outbounds].map(item=>[item.name,item]));
  const routes=routeEditor.modelSource===routeEditor.source.value?routeEditor.model:{rules:[]};
  const ruleCounts=new Map();
  for (const rule of routes.rules) ruleCounts.set(rule.outbound,(ruleCounts.get(rule.outbound)||0)+1);
  const poolsByMember=new Map();
  for (const pool of pools) {
    for (const member of pool.members) {
      if (!poolsByMember.has(member)) poolsByMember.set(member,[]);
      poolsByMember.get(member).push(pool.name);
    }
  }
  const empty=outboundKind==='pool'?'暂无出站池。勾选直连或代理即可创建出站池。':'暂无代理。点击“添加出站”配置 HTTP 或 SOCKS5 代理。';
  configListEmpty('noOutbounds',items,visible,empty,'没有匹配的出站。');
  $('outboundPages').hidden=outboundList.total<=outboundList.size && outboundList.size===20;
  const poolCards=[], nodeCards=[];
  for (const [position,item] of visible.entries()) {
    const row=configRow(item);
    const builtin=item===direct;
    const isPool=!!item.members;
    const kind=outboundKindOf(item);
    const label=isPool?'出站池':'出站';
    row.dataset.kind=kind;
    if (item===reveal) row.classList.add('ob-revealed');
    const check=node('label',null,'ob-check');
    if (!isPool) {
      const box=node('input');
      box.type='checkbox';
      box.value=item.name;
      box.setAttribute('aria-label','选择出站 '+item.name);
      box.onchange=()=>{
        if (box.checked) memberSelection.add(item.name);
        else memberSelection.delete(item.name);
        updateMemberSelection();
      };
      check.append(box);
    }
    const name=node('div',null,'ob-name');
    name.append(node('strong',item.name));
    const links=node('div',null,'ob-links');
    if (builtin) name.append(node('small','内置'));
    const references=[];
    if (routes.fallback===item.name) references.push('兜底');
    if (ruleCounts.has(item.name)) references.push(ruleCounts.get(item.name)+' 条规则');
    if (references.length) {
      const routeLink=node('a',references.join(' · '));
      routeLink.href='#config';
      routeLink.title='查看路由规则';
      links.append(routeLink);
    }
    const dnsRefs=configDraft.dns.pools.filter(pool=>pool.outbound===item.name).map(pool=>pool.name);
    if (builtin) dnsRefs.unshift('系统 DNS');
    if (dnsRefs.length) {
      const link=node('a',dnsRefs.length+' 个 DNS 池');
      link.href='#config/dns';
      link.title='查看 DNS 池 · '+dnsRefs.join('、');
      link.onclick=()=>selectConfigTab($('dnsPoolsTab'));
      links.append(link);
    }
    const type=node('div',null,'ob-type');
    type.append(node('span',isPool?item.members.length+' 个成员':outboundType(item),'badge'));
    const details=node('div',null,'ob-detail');
    const binding=node('div',null,'ob-binding');
    const usedBy=poolsByMember.get(item.name)??[];
    if (isPool) {
      const members=node('div',null,'pool-members');
      for (const member of item.members) {
        const target=nodes.get(member);
        const link=routingButton(member,()=>{
          renderOutbounds(target);
          const targetRow=configRows.get(target);
          targetRow.querySelector('select').focus({preventScroll:true});
        });
        describeMember(link,target);
        link.setAttribute('aria-label','定位出站 '+member);
        members.append(link);
      }
      details.append(members);
      const strategy=routingSelect(item.strategy,poolStrategies,value=>{
        item.strategy=value;
        strategy.title=poolStrategyHints[value];
        warning.hidden=value!=='parallel';
        markConfigDirty('outbounds');
      });
      const warning=node('small','参与的出口都可能看到目标地址');
      warning.hidden=item.strategy!=='parallel';
      strategy.title=poolStrategyHints[strategy.value];
      strategy.setAttribute('aria-label',item.name+' 选取策略');
      binding.append(routingField('选取策略',strategy),warning);
    } else {
      if (kind==='proxy') {
        details.append(node('span',outboundEndpoint(item).replace(/^.*?:\/\//,''),'data-text'));
      } else {
        details.append(node('span','TCP / UDP / ICMP · 直连','muted'));
      }
      if (usedBy.length) {
        const refs=node('small','所属池 · '+usedBy.join('、'));
        details.append(refs);
      }
      const field=outboundInterface(item,item.name+' 出口网卡',()=>{
        if (builtin) row.querySelector('.ob-reset').disabled=!item.interface;
        for (const member of $('poolCards').querySelectorAll('[data-member]')) {
          if (member.dataset.member===item.name) describeMember(member,item);
        }
        markConfigDirty('outbounds');
      });
      if (builtin) field.querySelector('select').id='directInterface';
      binding.append(field);
    }
    const actions=node('div',null,'ob-actions');
    if (builtin) {
      const reset=routingButton('恢复默认',()=>{
        const select=$('directInterface');
        select.value='';
        select.dispatchEvent(new Event('change'));
        select.focus();
      },'ob-reset');
      reset.disabled=!item.interface;
      actions.append(reset);
    } else {
      const edit=routingButton('编辑',event=>{
        if (isPool) editOutboundPool(event.currentTarget,item);
        else editOutbound(outbounds.indexOf(item),event.currentTarget);
      });
      edit.dataset.edit='';
      edit.setAttribute('aria-label','编辑'+label+' '+item.name);
      const remove=routingButton('删除',()=>{
        if (usedBy.length) {
          configStatus('outbounds','请先从出站池 '+usedBy.join('、')+' 中移除 '+item.name+'。',true);
          return;
        }
        if (references.length) {
          configStatus('outbounds',item.name+' 正被路由引用，请先修改路由草稿。',true);
          return;
        }
        if (dnsRefs.length) {
          configStatus('outbounds',item.name+' 正被 DNS 池 '+dnsRefs.join('、')+' 引用，请先修改 DNS 草稿。',true);
          return;
        }
        const list=isPool?pools:outbounds;
        const neighbor=visible[position+1]||visible[position-1];
        const index=list.indexOf(item);
        list.splice(index,1);
        memberSelection.delete(item.name);
        markConfigDirty('outbounds');
        renderOutbounds();
        const undo=routingButton('撤销删除',()=>{
          list.splice(index,0,item);
          markConfigDirty('outbounds');
          renderOutbounds(item);
          configRowAction(item).focus({preventScroll:true});
        });
        $('configStatus').append(' ',undo);
        (configRowAction(neighbor)||undo).focus({preventScroll:true});
      },'ob-delete');
      remove.setAttribute('aria-label','删除'+label+' '+item.name);
      actions.append(iconButton(edit,'edit'),iconButton(remove,'trash'));
    }
    const head=node('div',null,'card-head');
    head.append(isPool?configIcon('layers'):check,name,type,actions);
    row.append(head,details,binding);
    if (links.childElementCount) row.append(links);
    (isPool?poolCards:nodeCards).push(row);
  }
  $('outboundPools').hidden=!poolCards.length;
  $('outboundNodes').hidden=!nodeCards.length;
  $('poolCards').replaceChildren(...poolCards);
  $('nodeCards').replaceChildren(...nodeCards);
  updateMemberSelection();
  if (reveal) configRows.get(reveal).scrollIntoView({block:'nearest'});
}
const routeConditionKinds={
  domain:'目标域名',dip:'目标 IP',ip:'目标 IP（ip）',sip:'来源 IP',dport:'目标端口',port:'目标端口（port）',
  sport:'来源端口',l4proto:'传输协议',ipversion:'IP 版本',dscp:'DSCP',entry:'入口',protocol:'入站协议',inport:'Mixed 监听端口'
};
const dnsConditionKinds={qname:'查询域名',qtype:'记录类型',sip:'来源 IP'};
const dnsDirect='DIRECT';
const conditionExamples={
  domain:'example.com',dip:'203.0.113.0/24',ip:'203.0.113.1',sip:'192.168.1.0/24',
  dport:'443',port:'443',sport:'1024-65535',dscp:'46',inport:'7890',qname:'example.com',qtype:'AAAA'
};
const conditionChoices={
  l4proto:[['tcp','TCP'],['udp','UDP'],['icmp','ICMP']],ipversion:[['4','IPv4'],['6','IPv6']],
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
    this.count=$(prefix+'Count');
    this.filters=$(prefix+'Filters');
    this.search=$(prefix+'Search');
    this.kind=$(prefix+'Kind');
    this.kind.append(new Option('全部条件',''),...Object.entries(kinds).map(([value,label])=>new Option(label,value)));
    this.kind.onchange=()=>this.render();
    this.lines=$(prefix+'Lines');
    this.source.onscroll=()=>{this.lines.scrollTop=this.source.scrollTop};
    this.search.oninput=()=>this.render();
    this.search.onkeydown=event=>{
      if (event.key==='Enter') event.preventDefault();
    };
    this.source.oninput=()=>{
      this.updateLines();
      markConfigDirty(section);
    };
    this.mode.onclick=()=>this.switchMode();
    this.add.onclick=()=>this.edit();
  }
  updateLines() {
    const count=this.source.value.split('\n').length;
    if (count!==this.lineCount) {
      this.lines.textContent=Array.from({length:count},(_,i)=>i+1).join('\n');
      this.lineCount=count;
    }
    this.lines.scrollTop=this.source.scrollTop;
  }
  load(source,model) {
    this.source.value=source;
    this.modelSource=source;
    this.updateLines();
    this.model=structuredClone(model);
    this.model.rules??=[];
    this.render();
  }
  setTextMode(textMode) {
    this.visual.hidden=this.add.hidden=this.filters.hidden=textMode;
    if (!textMode) this.kind.value=this.search.value='';
    this.textField.hidden=!textMode;
    if (textMode) this.updateLines();
    this.mode.textContent=textMode?'可视化编辑':'编辑源码';
  }
  async switchMode() {
    if (this.textField.hidden) {
      this.setTextMode(true);
      this.source.focus();
      return;
    }
    const draft={[this.section]:configPayload(this.section)};
    if (dirtyConfig.has('outbounds')) draft.outbounds=configPayload('outbounds');
    setConfigBusy(true);
    try {
      this.model=await configRequest('config/preview',draft,'POST');
      this.modelSource=this.source.value;
      this.model.rules??=[];
      showDraftStatus();
      this.setTextMode(false);
      this.render();
    } catch (err) {
      configStatus(err.section||this.section,err.message,true);
    } finally {
      setConfigBusy(false);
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
  targetOptions(name) {
    const options=this.targets();
    if (name && !options.some(([value])=>value===name)) options.push([name,name+'（未定义）']);
    return options;
  }
  targetSelect(name,update) {
    return routingSelect(name,[['','请选择'],...this.targetOptions(name)],update);
  }
  targetCard(name) {
    const card=node('div',null,'flow-target');
    card.append(node('strong',name||'请选择'));
    if (this.section==='dns') {
      if (name===dnsDirect) {
        card.append(node('small','系统解析器 · 直连'));
      } else if (name) {
        const pool=configDraft.dns.pools.find(item=>item.name===name);
        const transports=pool && new Set(pool.servers.map(dnsTransport));
        card.append(node('small',transports?[...transports,dnsExit(pool)].filter(Boolean).join(' · '):'上游池未定义'));
      }
    } else {
      const target=configDraft.outbounds.items.find(item=>item.name===name);
      const pool=configDraft.outbounds.pools.find(item=>item.name===name);
      const description=pool?'出站池 · '+poolStrategyLabel(pool):{DIRECT:'直连',REJECT:'拒绝',DNS:'转交 DNS 规则'}[name]
        ?? (stageNames[target?.type]||'出站未定义');
      const device=name==='DIRECT'?configDraft.outbounds.direct.interface:target?.interface;
      card.append(node('small',device?description+' · '+device:description));
      if (name==='REJECT') card.dataset.reject='';
    }
    return card;
  }
  inlineTarget(name,label,update) {
    const card=this.targetCard(name);
    // Build the full option list only for the active rule, even with many outbounds.
    const choice=routingSelect(name,[[name,name]],update);
    choice.title=name;
    const populate=()=>{
      if (choice.options.length>1) return;
      const options=this.targetOptions(name);
      choice.replaceChildren(...options.map(([id,description])=>{
        const option=new Option(id,id,false,id===name);
        option.title=description;
        return option;
      }));
    };
    choice.addEventListener('focus',populate);
    choice.addEventListener('pointerdown',populate);
    choice.setAttribute('aria-label',label);
    card.firstElementChild.replaceWith(choice);
    return card;
  }
  move(from,to) {
    const {rules}=this.model;
    rules.splice(to,0,rules.splice(from,1)[0]);
    this.change();
    this.focusRule(to);
  }
  focusRule(index) {
    const button=this.visual.querySelector('[data-flow="rule-'+(index+1)+'"] [data-edit-rule]');
    (button||this.add).focus();
  }
  enableDrag(row,index) {
    const grip=configIcon('grip');
    const handle=node('span',null,'rule-grip');
    handle.append(grip);
    handle.draggable=true;
    handle.title='拖动调整优先级';
    handle.ondragstart=event=>{
      this.dragIndex=index;
      event.dataTransfer.effectAllowed='move';
      event.dataTransfer.setData('text/plain',String(index+1));
      event.dataTransfer.setDragImage(row,20,20);
      row.classList.add('dragging');
    };
    handle.ondragend=()=>{
      this.dragIndex=null;
      row.classList.remove('dragging');
      for (const el of this.visual.querySelectorAll('[data-drop]')) delete el.dataset.drop;
    };
    row.ondragover=event=>{
      if (this.dragIndex==null || index===this.dragIndex) return;
      event.preventDefault();
      row.dataset.drop=this.dragIndex>index?'before':'after';
    };
    row.ondragleave=event=>{
      if (!row.contains(event.relatedTarget)) delete row.dataset.drop;
    };
    row.ondrop=event=>{
      if (this.dragIndex==null) return;
      event.preventDefault();
      const from=this.dragIndex;
      this.dragIndex=null;
      if (index!==from && !configBusy) this.move(from,index);
    };
    row.querySelector('.rule-index').prepend(handle);
  }
  showTrace(result,source) {
    if (!this.trace && !result) return;
    this.trace=result;
    this.traceSource=source;
    this.render();
  }
  async revealTrace() {
    if (this.modelSource!==this.traceSource) await this.switchMode();
    if (this.search.value || this.kind.value) {
      this.kind.value=this.search.value='';
      this.render();
    }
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
    const {rules,fallback}=this.model;
    const dns=this.section==='dns';
    const query=this.search.value.trim().toLowerCase();
    const trace=this.modelSource===this.traceSource?this.trace:null;
    const evaluated=new Map(trace?.rules.map(rule=>[rule.rule_id,rule]));
    this.count.textContent=rules.length;
    const kind=this.kind.value;
    const filtered=!!(query||kind);
    const list=node('div',null,'rule-list');
    const addRow=(id,number,condition,target,actions)=>{
      const row=node('article');
      row.dataset.flow=id;
      const order=node('div',null,'rule-index');
      order.append(node('span',number));
      const details=node('div',null,'rule-detail');
      details.append(condition);
      const destination=node('div',null,'rule-destination');
      destination.append(configIcon('arrow'),target);
      if (trace?.rule_id===id) {
        row.dataset.trace='hit';
        order.append(node('small','命中','flow-status'));
      } else if (evaluated.has(id)) {
        row.dataset.trace='miss';
        order.title='试算未命中';
      }
      row.append(order,details,destination,actions);
      list.append(row);
      return row;
    };
    if (!filtered && !dns) {
      const actions=node('div',null,'ob-actions');
      const link=node('a','配置 DNS');
      link.href='#config/dns';
      actions.append(link);
      addRow('dns-hijack','内置','透明 DNS 接管 · TUN TCP / UDP 53',this.targetCard('DNS'),actions);
    } else if (!filtered && configDraft.dns.hosts.length) {
      const actions=node('div',null,'ob-actions');
      actions.append(routingButton('查看绑定',()=>{
        selectConfigTab($('dnsHostsTab'));
        $('dnsHostsTab').focus();
      }));
      addRow('hosts','内置','优先匹配 '+configDraft.dns.hosts.length+' 条 Hosts 绑定','本地应答',actions);
    }
    if (!rules.length && !filtered) {
      const empty=node('div',null,'rules-empty');
      empty.append(configIcon(dns?'globe':'route'),node('strong',dns?'尚未配置查询规则':'尚未配置路由规则'),
        node('p',dns?'可按客户端网段、域名或记录类型选择上游池。':'可按来源 IP、目标域名或端口指定出站。'),
        routingButton('添加第一条规则',event=>this.edit(undefined,event.currentTarget)));
      list.append(empty);
    }
    const destinationLabel=dns?'上游池':'出站';
    for (const [index,rule] of rules.entries()) {
      if (kind && !rule.conditions.some(condition=>condition.kind===kind)) continue;
      const id='rule-'+(index+1);
      const result=evaluated.get(id);
      const conditions=flowConditions(rule.conditions,this.kinds,result?.conditions);
      if (query && ![conditions.textContent,this.targetCard(rule.outbound).textContent,...rule.conditions.map(ruleConditionText)].join(' ').toLowerCase().includes(query)) continue;
      const target=this.inlineTarget(rule.outbound,'规则 '+(index+1)+' '+destinationLabel,value=>{
        rule.outbound=value;
        this.change();
        (this.visual.querySelector('[data-flow="'+id+'"] select')||this.search).focus({preventScroll:true});
      });
      const actions=node('div',null,'ob-actions');
      const edit=routingButton('编辑',event=>this.edit(index,event.currentTarget));
      edit.dataset.editRule='';
      const up=routingButton('上移',()=>this.move(index,index-1));
      const down=routingButton('下移',()=>this.move(index,index+1));
      up.disabled=index===0 || filtered;
      down.disabled=index===rules.length-1 || filtered;
      const remove=routingButton('删除',()=>{
        rules.splice(index,1);
        this.change();
        this.focusRule(Math.min(index,rules.length-1));
      },'ob-delete');
      for (const [button,icon] of [[up,'up'],[down,'down'],[edit,'edit'],[remove,'trash']]) {
        button.setAttribute('aria-label',button.textContent+'规则 '+(index+1));
        if (filtered && (button===up || button===down)) button.title='清空筛选后可调整顺序';
        actions.append(iconButton(button,icon));
      }
      const row=addRow(id,String(index+1).padStart(2,'0'),conditions,target,actions);
      if (!filtered && rules.length>1) this.enableDrag(row,index);
    }
    if (!kind && (!query || ('兜底 fallback '+fallback).toLowerCase().includes(query))) {
      const target=this.inlineTarget(fallback,'兜底'+destinationLabel,value=>{
        this.model.fallback=value;
        this.change();
        (this.visual.querySelector('[data-flow=default] select')||this.search).focus({preventScroll:true});
      });
      addRow('default','兜底','未命中以上规则',target,node('div',null,'ob-actions'));
    }
    this.visual.replaceChildren(list.children.length?list:node('p','没有匹配的规则。','empty'));
  }
  change() {
    const comments=[...this.source.value.matchAll(/"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|(#.*)/g)]
      .flatMap(match=>match[1]?[match[1]]:[]);
    this.source.value=[
      ...comments,
      ...this.model.rules.map(rule=>rule.conditions.map(ruleConditionText).join(' && ')+' -> '+rule.outbound),
      'fallback: '+this.model.fallback,''
    ].join('\n');
    this.modelSource=this.source.value;
    markConfigDirty(this.section);
    this.render();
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
        this.kind.value=this.search.value='';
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
const namedOutboundOptions=()=>[
  ...configDraft.outbounds.items.map(item=>[item.name,[item.name,stageNames[item.type],item.interface].filter(Boolean).join(' · ')]),
  ...configDraft.outbounds.pools.map(pool=>[pool.name,pool.name+' · 出站池 · '+poolStrategyLabel(pool)])
];
const routeEditor=new RuleEditor('routing','routing',routeConditionKinds,()=>[
  ['DIRECT','DIRECT · 直连'],['REJECT','REJECT · 拒绝'],...namedOutboundOptions()
]);
const dnsExit=pool=>'出站 '+pool.outbound;
const dnsEditor=new RuleEditor('dns','dns',dnsConditionKinds,()=>[
  [dnsDirect,dnsDirect+' · 系统解析器'],
  ...configDraft.dns.pools.map(pool=>[pool.name,pool.name+' · '+dnsExit(pool)])
]);
const poolStrategies=[['failover','顺序故障转移'],['round-robin','轮询'],['parallel','并发择快']];
const poolStrategyHints={
  failover:'按成员顺序尝试，建连失败后切换到下一个。',
  'round-robin':'每条新会话轮换首选成员。TCP、UDP 和 ICMP 分别轮询，失败时依次重试。',
  parallel:'同时尝试所有可用成员，保留最先建连成功的一个。所有参与的出口都可能看到目标地址。'
};
function poolStrategyLabel(pool) {
  return poolStrategies.find(([value])=>value===pool.strategy)?.[1]||poolStrategies[0][1];
}
function editOutboundPool(trigger,pool) {
  const {pools,items:outbounds,direct}=configDraft.outbounds;
  const name=routingInput(pool?.name,'例如 dual-wan');
  name.required=true;
  name.maxLength=48;
  name.pattern='[a-z0-9_\\-]+';
  const hint=node('small');
  const strategy=routingSelect(pool?.strategy||'failover',poolStrategies,value=>{hint.textContent=poolStrategyHints[value]});
  hint.textContent=poolStrategyHints[strategy.value];
  const strategyField=routingField('选取策略',strategy);
  strategyField.append(hint);
  const choices=[direct,...outbounds];
  const members=pool?[...pool.members]:memberSelection.size?[...memberSelection]:[''];
  const field=node('fieldset',null,'pool-editor');
  const rows=node('div',null,'pool-rows');
  const note=node('small');
  const add=routingButton('添加成员',()=>{
    members.push('');
    renderMembers(members.length-1);
  });
  field.append(node('legend','出站成员'),rows,add,note);
  function renderMembers(focus) {
    rows.replaceChildren(...members.map((member,i)=>{
      const row=node('div',null,'pool-member');
      const options=choices.filter(item=>item.name===member || !members.includes(item.name))
        .map(item=>[item.name,[item.name,stageNames[item.type],item.interface||'系统默认'].join(' · ')]);
      const select=routingSelect(member,[['','选择出站'],...options],value=>{
        members[i]=value;
        renderMembers(i);
      });
      select.required=true;
      select.setAttribute('aria-label','出站成员 '+(i+1));
      const move=to=>{
        [members[i],members[to]]=[members[to],members[i]];
        renderMembers(to);
      };
      const actions=node('div',null,'routing-actions');
      const up=routingButton('↑',()=>move(i-1));
      const down=routingButton('↓',()=>move(i+1));
      const remove=routingButton('移除',()=>{
        members.splice(i,1);
        renderMembers(Math.min(i,members.length-1));
      },'danger');
      up.disabled=i===0;
      down.disabled=i===members.length-1;
      remove.disabled=members.length===1;
      for (const [button,label] of [[up,'上移'],[down,'下移'],[remove,'移除']]) {
        button.setAttribute('aria-label',label+'成员 '+(i+1));
        button.title=label;
      }
      actions.append(iconButton(up,'up'),iconButton(down,'down'),remove);
      row.append(node('span',i+1),select,actions);
      return row;
    }));
    const limit=Math.min(maxOutboundMembers,choices.length);
    add.disabled=members.length>=limit || members.includes('');
    const httpOnly=members.every(member=>choices.find(item=>item.name===member)?.type==='http');
    note.textContent=httpOnly?'只有 HTTP CONNECT 成员时，池仅适用于 TCP 规则，不能作为兜底。'
      :choices.length===1?'点击“添加出站”配置更多直连或代理，即可加入此池。'
      :'最多 '+maxOutboundMembers+' 个不同出站。UDP 跳过 HTTP 成员，直连 UDP 只检查本地套接字能否建立。';
    if (focus!==undefined) rows.children[focus].querySelector('select').focus();
  }
  renderMembers();
  openConfigEditor({
    title:pool?'编辑出站池':'添加出站池',fields:[routingField('池名称',name),strategyField,field],
    action:pool?undefined:'加入草稿',trigger,
    restoreFocus:()=>configRowAction(pool)||$('addOutboundPool'),
    submit:()=>{
      if (['direct','reject','dns'].includes(name.value)) throw new Error('池名称不能使用保留名称 direct、reject 或 dns。');
      if (outbounds.some(item=>item.name===name.value) || pools.some(item=>item!==pool && item.name===name.value)) {
        throw new Error('出站或出站池名称已存在。');
      }
      const values={name:name.value,strategy:strategy.value,members};
      if (pool) Object.assign(pool,values);
      else pools.push(values);
      markConfigDirty('outbounds');
      if (!pool) memberSelection.clear();
      renderOutbounds(pool||values);
    }
  });
}
$('addOutboundPool').onclick=event=>editOutboundPool(event.currentTarget);
const dnsPoolLimit=18;
const dnsServerLimit=8;
const dnsPoolList=new DataList({
  toolbar:$('dnsPoolTools'),footer:$('dnsPoolPages'),searchLabel:'搜索上游池、地址或出站',
  sorts:[['name','按名称',pool=>pool.name],['address','按地址',pool=>pool.servers.join(' ')],
    ['strategy','按策略',poolStrategyLabel],['outbound','按出站',pool=>pool.outbound]],render:renderDNSPools
});
const dnsHostType=host=>host.target?'CNAME':'IP 地址';
const dnsHostAddress=host=>host.target||host.addresses.join(' · ');
const dnsHostList=new DataList({
  toolbar:$('dnsHostTools'),footer:$('dnsHostPages'),searchLabel:'搜索域名、IP 或重定向目标',
  sorts:[['name','按域名',host=>host.name],['type','按类型',dnsHostType],['address','按地址',dnsHostAddress]],render:renderDNSHosts
});
function renderDNSHosts(reveal) {
  const {hosts}=configDraft.dns;
  const search=host=>[host.name,dnsHostType(host),dnsHostAddress(host)].join(' ');
  if (reveal && !search(reveal).toLowerCase().includes(dnsHostList.query)) dnsHostList.search.value='';
  const visible=dnsHostList.items(hosts,search,reveal);
  text('dnsHostCount',hosts.length);
  $('dnsHostPages').hidden=dnsHostList.total<=20 && dnsHostList.size===20;
  configListEmpty('noDNSHosts',hosts,visible,'暂无 Hosts 绑定。点击“添加绑定”设置 IP 地址或域名重定向。','没有匹配的绑定。');
  $('dnsHostRows').replaceChildren(...visible.map((host,position)=>{
    const row=configRow(host);
    const actions=node('div',null,'ob-actions');
    const edit=routingButton('编辑',event=>editDNSHost(event.currentTarget,host));
    edit.dataset.edit='';
    edit.setAttribute('aria-label','编辑绑定 '+host.name);
    const remove=routingButton('删除',()=>{
      const neighbor=visible[position+1]||visible[position-1];
      hosts.splice(hosts.indexOf(host),1);
      markConfigDirty('dns');
      renderDNSHosts();
      dnsEditor.render();
      (configRowAction(neighbor)||$('addDNSHost')).focus();
    },'ob-delete');
    remove.setAttribute('aria-label','删除绑定 '+host.name);
    actions.append(iconButton(edit,'edit'),iconButton(remove,'trash'));
    row.append(node('strong',host.name),node('span',dnsHostType(host),'badge'),configIcon('arrow'),
      node('span',dnsHostAddress(host),'data-text'),actions);
    return row;
  }));
  if (reveal) configRows.get(reveal).scrollIntoView({block:'nearest'});
}
function editDNSHost(trigger,host) {
  const {hosts}=configDraft.dns;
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
      markConfigDirty('dns');
      renderDNSHosts(host||values);
      dnsEditor.render();
    }
  });
}
function dnsPoolExit(pool, onChange) {
  const exits=[[dnsDirect,'DIRECT · 直连'],...namedOutboundOptions()];
  if (!exits.some(([name])=>name===pool.outbound)) {
    exits.push([pool.outbound,pool.outbound+'（未定义）']);
  }
  const select=routingSelect(pool.outbound,exits,value=>{
    pool.outbound=value;
    onChange?.();
  });
  select.setAttribute('aria-label',pool.name?pool.name+' DNS 出站':'DNS 池出站');
  select.className='dns-exit';
  const field=routingField('出站',select);
  if (onChange) return field;
  const hint=node('small');
  function updateHint() {
    const {items,pools}=configDraft.outbounds;
    const isHTTP=name=>items.some(item=>item.name===name && item.type==='http');
    const members=pools.find(item=>item.name===pool.outbound)?.members;
    if (isHTTP(pool.outbound) || members?.every(isHTTP)) hint.textContent='此出站仅支持 TCP。可使用 DoH、DoT 或 TCP，不支持 udp://。';
    else hint.textContent=members?'沿用出站池的选取策略和成员网卡。UDP 查询跳过 HTTP 代理。':'出口网卡在“出站”页统一设置。';
  }
  field.append(hint);
  select.addEventListener('change',updateHint);
  updateHint();
  return field;
}
function renderDNSPools(reveal) {
  const {pools}=configDraft.dns;
  const search=pool=>[pool.name,...pool.servers,poolStrategyLabel(pool),dnsExit(pool)].join(' ');
  if (reveal && !search(reveal).toLowerCase().includes(dnsPoolList.query)) dnsPoolList.search.value='';
  const visible=dnsPoolList.items(pools,search,reveal);
  text('dnsPoolCount',pools.length+1);
  $('dnsPoolPages').hidden=dnsPoolList.total<=20 && dnsPoolList.size===20;
  $('dnsDirectRow').hidden=!'direct 内置 系统 dns 系统默认 出站 direct 直连'.includes(dnsPoolList.query);
  $('noDNSPools').hidden=visible.length>0 || !$('dnsDirectRow').hidden;
  text('noDNSPools','没有匹配的上游池。');
  $('dnsPoolRows').replaceChildren(...visible.map((pool,position)=>{
    const row=configRow(pool);
    const name=node('div',null,'ob-name');
    name.append(node('strong',pool.name));
    const meta=node('div',null,'ob-detail');
    for (const server of pool.servers) {
      const endpoint=node('div',null,'dns-endpoint');
      endpoint.append(node('span',dnsTransport(server),'badge'),node('code',server));
      meta.append(endpoint);
    }
    meta.append(node('small',pool.cache_size?'缓存 '+pool.cache_size+' 条':'缓存关闭'));
    const strategy=routingSelect(pool.strategy,poolStrategies,value=>{
      pool.strategy=value;
      markConfigDirty('dns');
    });
    strategy.setAttribute('aria-label',pool.name+' DNS 选取策略');
    const choice=node('div',null,'ob-binding dns-strategy');
    choice.append(routingField('选取策略',strategy));
    const binding=node('div',null,'ob-binding');
    binding.append(dnsPoolExit(pool,()=>{
      markConfigDirty('dns');
      dnsEditor.render();
    }));
    const actions=node('div',null,'ob-actions');
    const edit=routingButton('编辑',event=>editDNSPool(event.currentTarget,pool));
    edit.dataset.edit='';
    edit.setAttribute('aria-label','编辑上游池 '+pool.name);
    const remove=routingButton('删除',()=>{
      const neighbor=visible[position+1]||visible[position-1];
      pools.splice(pools.indexOf(pool),1);
      markConfigDirty('dns');
      renderDNSPools();
      dnsEditor.render();
      (configRowAction(neighbor)||$('addDNSPool')).focus();
    },'ob-delete');
    remove.setAttribute('aria-label','删除上游池 '+pool.name);
    actions.append(iconButton(edit,'edit'),iconButton(remove,'trash'));
    const head=node('div',null,'card-head');
    head.append(configIcon('globe'),name,actions);
    row.append(head,meta,choice,binding);
    return row;
  }));
  $('addDNSPool').disabled=pools.length>=dnsPoolLimit;
  if (reveal) configRows.get(reveal).scrollIntoView({block:'nearest'});
}
function editDNSPool(trigger, pool) {
  const {pools}=configDraft.dns;
  const name=routingInput(pool?.name,'例如 office');
  name.required=true;
  name.maxLength=48;
  name.pattern='[a-z0-9_\\-]+';
  const strategy=routingSelect(pool?.strategy||poolStrategies[0][0],poolStrategies);
  const draft={outbound:pool?.outbound||dnsDirect};
  const binding=dnsPoolExit(draft);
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
    fields:[routingField('池名称',name),binding,serverField,options],
    action:pool?undefined:'加入草稿',trigger,
    restoreFocus:()=>configRowAction(pool)||$('dnsPoolTools').querySelector('input'),
    submit:()=>{
      const addresses=servers.map(address=>address.trim());
      if (addresses.some(address=>!address)) throw new Error('请填写每项上游 URL。');
      if (name.value===dnsDirect.toLowerCase()) throw new Error('DNS 池名称 direct 已保留。');
      if (pools.some(item=>item!==pool && item.name===name.value)) throw new Error('DNS 池名称已存在。');
      const values={name:name.value,...draft,servers:addresses,strategy:strategy.value,cache_size:Number(cache.value)};
      if (pool) {
        Object.assign(pool,values);
      } else {
        pools.push(values);
      }
      markConfigDirty('dns');
      renderDNSPools(pool||values);
      dnsEditor.render();
    }
  });
}
function applyConfig(snapshot) {
  clearRoutingTrace();
  dirtyConfig.clear();
  savedConfig=snapshot;
  const {items,pools,direct}=snapshot.outbounds;
  configDraft.outbounds={
    direct:{name:'DIRECT',type:'direct',interface:direct.interface||''},
    items:items.map(item=>({...item,originalName:item.name})),
    pools:structuredClone(pools)
  };
  memberSelection.clear();
  configDraft.dns=structuredClone(dnsConfig(snapshot.dns));
  routeEditor.load(snapshot.routing.rules,snapshot.routing.editor);
  dnsEditor.load(snapshot.dns.rules,snapshot.dns.editor);
  renderOutbounds();
  renderDNSHosts();
  renderDNSPools();
  showOutboundNames();
  const settings=snapshot.settings;
  trustedProxies=[...settings.trusted_proxies];
  logMode.value=settings.session_log_mode;
  sniffMode.value=settings.sniffer.mode;
  sniffTimeout.value=settings.sniffer.timeout_ms;
  bypassMark.value='0x'+settings.bypass_mark.toString(16);
  renderSettings();
}
function showOutboundNames() {
  const {items,pools}=configDraft.outbounds;
  text('routingOutbounds',[...Object.keys(builtInOutbounds),...items.map(item=>item.name),...pools.map(pool=>pool.name)].join('、'));
}
function outboundsChanged() {
  const {direct,items:outbounds,pools}=configDraft.outbounds;
  return direct.interface!==(savedConfig.outbounds.direct.interface||'') ||
    outbounds.length!==savedConfig.outbounds.items.length || pools.length!==savedConfig.outbounds.pools.length ||
    outbounds.some((item,i)=>{
      const saved=savedConfig.outbounds.items[i];
      return item.url || item.name!==saved.name || item.type!==saved.type || (item.interface||'')!==(saved.interface||'');
    }) || pools.some((pool,i)=>{
      const saved=savedConfig.outbounds.pools[i];
      return pool.name!==saved.name || pool.strategy!==saved.strategy || pool.members.length!==saved.members.length ||
        pool.members.some((member,j)=>member!==saved.members[j]);
    });
}
function dnsConfig({revision,pools,hosts,rules}) {
  return {revision,pools,hosts,rules};
}
function markConfigDirty(section) {
  if (!savedConfig) return;
  if (section==='routing' || section==='outbounds') clearRoutingTrace();
  let changed;
  switch (section) {
  case 'settings':
    changed=settingsChanged();
    break;
  case 'routing':
    changed=routeEditor.source.value!==savedConfig.routing.rules;
    break;
  case 'outbounds':
    showOutboundNames();
    changed=outboundsChanged();
    break;
  case 'dns':
    changed=JSON.stringify(dnsConfig(configPayload('dns')))!==JSON.stringify(dnsConfig(savedConfig.dns));
    break;
  }
  if (changed) dirtyConfig.add(section);
  else dirtyConfig.delete(section);
  showDraftStatus();
}
function showDraftStatus() {
  configStatus('',dirtyConfig.size?dirtyConfig.size+' 个分区有更改':'版本 '+savedConfig.revision);
}
async function configRequest(endpoint,config,method='POST') {
  const response=await fetch('/api/'+endpoint,config ? {
    method,headers:{'Content-Type':'application/json'},body:JSON.stringify(config),signal:AbortSignal.timeout(10000)
  } : {cache:'no-store',signal:AbortSignal.timeout(6000)});
  const result=await response.json().catch(()=>null);
  if (!response.ok || !result) {
    const failure=new Error(result?.error||'请求失败 ('+response.status+')');
    failure.section=result?.section;
    throw failure;
  }
  return result;
}
function configStatus(section,message,error=false) {
  const status=$('configStatus');
  status.textContent=error && pageNames[section]?pageNames[section]+' · '+message:message;
  status.classList.toggle('routing-error',error);
  updateConfigBar();
}
function updateConfigBar() {
  const dirty=dirtyConfig.size>0;
  $('configPanel').classList.toggle('has-draft',dirty);
  $('configPanel').setAttribute('aria-busy',String(configBusy));
  for (const tab of configTabs) {
    const section=tab.dataset.section;
    const changed=dirtyConfig.has(section);
    tab.classList.toggle('changed',changed);
    tab.setAttribute('aria-label',pageNames[section]+(changed?'，有未保存的更改':''));
    const panel=$(tab.getAttribute('aria-controls'));
    for (const fieldset of panel.querySelectorAll(':scope > fieldset')) fieldset.disabled=configBusy||!savedConfig;
  }
  $('saveConfig').disabled=configBusy||!dirty;
  $('reloadConfig').disabled=configBusy;
  $('reloadConfig').textContent=dirty?'放弃更改':'重新加载';
}
function setConfigBusy(busy) {
  configBusy=busy;
  updateConfigBar();
  setTraceAvailability();
}
const traceForm=$('traceForm');
$('jumpToTrace').onclick=()=>{
  traceForm.scrollIntoView({block:'center'});
  $('traceDestination').focus({preventScroll:true});
};
let traceBusy=false;
function clearRoutingTrace() {
  routeEditor.showTrace(null);
  if (!traceBusy) $('traceResult').hidden=true;
}
function setTraceAvailability() {
  const disabled=configBusy || traceBusy || !savedConfig;
  traceForm.querySelector('fieldset').disabled=disabled;
  traceForm.querySelector('button[type=submit]').disabled=disabled;
  const destination=$('traceDestination').value.trim();
  const ipTarget=/^(?:\d+(?:\.\d+){3}|\[[^\]]+:.*\]):\d+$/.test(destination);
  const mixed=$('traceEntry').value==='mixed', network=$('traceNetwork');
  network.querySelector('[value="icmp"]').disabled=mixed;
  if (mixed && network.value==='icmp') network.value='tcp';
  const icmp=network.value==='icmp';
  text('traceDestinationLabel',icmp?'目标 IP':'目标地址与端口');
  $('traceDestination').placeholder=icmp?'2001:db8::1':'example.com:443';
  $('traceDomain').closest('label').hidden=icmp;
  $('traceDomain').disabled=icmp || mixed || !ipTarget;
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
  if (configBusy || traceBusy || !savedConfig) return;
  const request={
    entry:$('traceEntry').value,network:$('traceNetwork').value,
    source:$('traceSource').value.trim(),destination:$('traceDestination').value.trim()
  };
  if (!$('traceDomain').disabled) request.domain=$('traceDomain').value.trim();
  if (!$('traceDSCP').disabled && $('traceDSCP').value) request.dscp=$('traceDSCP').valueAsNumber;
  if (!$('traceProtocol').disabled && $('traceProtocol').value) request.protocol=$('traceProtocol').value;
  if (!$('traceInboundPort').disabled && $('traceInboundPort').value) request.in_port=$('traceInboundPort').valueAsNumber;
  if ($('traceConfig').value==='draft') {
    request.draft=configPayload('routing').rules;
    if (dirtyConfig.has('outbounds')) request.outbounds=configPayload('outbounds');
  }
  const source=request.draft??savedConfig.routing.rules;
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
    const sameSource=source===routeEditor.source.value && result.revision===savedConfig.revision;
    text('traceStatus',label+result.revision+' · '+ruleName(result.rule_id)+' → '+outboundName(result.outbound)+
      (result.truncated?' · 显示前 256 条规则':''));
    if (result.rule_id==='default' && result.line && sameSource) {
      $('traceStatus').append(' ',routingButton('第 '+result.line+' 行',()=>routeEditor.selectLine(result.line)));
    }
    if (sameSource) {
      routeEditor.showTrace(result,source);
      $('traceStatus').append(' ',routingButton('定位规则',()=>routeEditor.revealTrace()));
    }
    $('traceRules').replaceChildren(...result.rules.map(rule=>{
      const row=node('li');
      const summary=(rule.matched?'命中':'未命中')+' · '+rule.outbound;
      const heading=node('div',null,'trace-rule-heading');
      heading.append(sameSource
        ? routingButton('第 '+rule.line+' 行',()=>routeEditor.selectLine(rule.line))
        : node('small','第 '+rule.line+' 行'),node('strong',summary));
      row.dataset.result=rule.matched?'hit':'miss';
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
    if (!traceForm.hidden) $('traceStatus').scrollIntoView({block:'nearest'});
  }
};
async function loadConfig() {
  if (configBusy) return;
  setConfigBusy(true);
  configStatus('','正在读取配置…');
  try {
    applyConfig(await configRequest('config'));
  } catch (err) {
    configStatus('',err.message,true);
  } finally {
    setConfigBusy(false);
  }
}
$('addDNSPool').onclick=event=>editDNSPool(event.currentTarget);
$('addDNSHost').onclick=event=>editDNSHost(event.currentTarget);
$('addOutbound').onclick=event=>editOutbound(configDraft.outbounds.items.length,event.currentTarget);
function configPayload(section) {
  const revision=savedConfig[section].revision;
  switch (section) {
  case 'settings':
    return settingsPayload();
  case 'routing':
    return {revision,rules:routeEditor.source.value};
  case 'outbounds':
    return {revision,direct:{interface:configDraft.outbounds.direct.interface},pools:configDraft.outbounds.pools,
      items:configDraft.outbounds.items.map(item=>({name:item.name,type:item.type,url:item.url,interface:item.interface||''}))};
  case 'dns':
    return {...configDraft.dns,revision,rules:dnsEditor.source.value};
  }
}
async function saveConfig() {
  if (configBusy || !savedConfig || !dirtyConfig.size) return;
  if (dirtyConfig.has('settings') && (!bypassMark.checkValidity() || !sniffTimeout.checkValidity())) {
    location.hash=configHash('settings');
    configStatus('settings',bypassMark.validity.valid?invalidTimeout:invalidMark,true);
    return;
  }
  const payload=Object.fromEntries([...dirtyConfig].map(section=>[section,configPayload(section)]));
  setConfigBusy(true);
  configStatus('','正在保存…');
  try {
    applyConfig(await configRequest('config',payload,'PATCH'));
    configStatus('','已保存版本 '+savedConfig.revision);
  } catch (err) {
    const section=err.section;
    configStatus(section,err.message,true);
    if (section && configPages[location.hash]) location.hash=configHash(section);
    if (section==='routing' || section==='dns') {
      const editor=section==='dns'?dnsEditor:routeEditor;
      const sourceLocation=err.message.match(/第 (\d+) 行，第 (\d+) 列/);
      if (sourceLocation) $('configStatus').append(
        ' ',routingButton('定位错误',()=>{
          location.hash=configHash(section);
          if (section==='dns') selectConfigTab($('dnsRulesTab'));
          editor.selectLine(Number(sourceLocation[1]),Number(sourceLocation[2]));
        }));
    }
  } finally {
    setConfigBusy(false);
  }
}
$('reloadConfig').onclick=()=>{
  const sections=[...dirtyConfig].map(key=>pageNames[key]).join('、');
  if (sections && !window.confirm('放弃'+sections+'的全部未保存更改并重新加载？')) return;
  if (configPages[location.hash]==='outbounds') loadInterfaces();
  loadConfig();
};
$('saveConfig').onclick=saveConfig;
const sessionLogModes={
  auto:['自动汇总','每 5 秒分别保留前 5 条路由、允许、拒绝或失败、警告，以及前 30 条调试记录。超出部分只保留计数。'],
  audit:['完整审计','逐条保留审计事件，路由、会话警告和调试日志仍自动汇总。'],
  full:['全部明细','关闭会话日志汇总，适合临时排查。连接较多时会增加日志量和写入开销。']
};
const sniffHints={
  auto:'识别 TCP 80、443、853、8080、8443 和 QUIC。其他 TCP 端口仅在规则需要域名时识别。',
  rules:'仅在域名可能改变选路时读取首包，适合优先减少连接开销的场景。',
  off:'不预读透明流量。以 IP 为目标的会话将按已知地址、端口等条件选路。'
};
const sniffMode=$('sniffMode');
const sniffTimeout=$('sniffTimeout');
const invalidTimeout='域名识别超时必须为 1 至 3000 毫秒。';
const logMode=$('sessionLogMode');
const bypassMark=$('bypassMark');
let trustedProxies=[];
logMode.append(...Object.entries(sessionLogModes).map(([value,[label]])=>new Option(label,value)));
const invalidMark='防环路标记必须为 1 到 4294967295。';
function parseBypassMark(input) {
  const raw=input.trim();
  const mark=/^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(raw)?Number(raw):NaN;
  return mark>=1 && mark<=0xffffffff?mark:NaN;
}
function settingsPayload() {
  const mark=parseBypassMark(bypassMark.value);
  return {revision:savedConfig.settings.revision,bypass_mark:mark,trusted_proxies:trustedProxies,session_log_mode:logMode.value,
    sniffer:{mode:sniffMode.value,timeout_ms:sniffTimeout.valueAsNumber}};
}
function settingsChanged() {
  const draft=settingsPayload();
  return draft.bypass_mark!==savedConfig.settings.bypass_mark || draft.session_log_mode!==savedConfig.settings.session_log_mode ||
    draft.sniffer.mode!==savedConfig.settings.sniffer.mode || draft.sniffer.timeout_ms!==savedConfig.settings.sniffer.timeout_ms ||
    JSON.stringify(draft.trusted_proxies)!==JSON.stringify(savedConfig.settings.trusted_proxies);
}
function renderSettings() {
  const mark=parseBypassMark(bypassMark.value);
  bypassMark.setCustomValidity(Number.isNaN(mark)?invalidMark:'');
  const pending=mark!==savedConfig.settings.active_bypass_mark;
  const invalid=Number.isNaN(mark);
  bypassMark.setAttribute('aria-invalid',String(invalid));
  $('markError').hidden=!invalid;
  text('markError',invalidMark);
  text('sniffHint',sniffHints[sniffMode.value]);
  $('sniffError').hidden=sniffTimeout.validity.valid;
  sniffTimeout.setAttribute('aria-invalid',String(!sniffTimeout.validity.valid));
  text('sniffError',invalidTimeout);
  const ranges=$('proxyRanges');
  ranges.replaceChildren(...trustedProxies.map((value,index)=>{
    const tag=node('code',value);
    const remove=routingButton('移除',()=>{
      trustedProxies.splice(index,1);
      renderSettings();
      const buttons=ranges.querySelectorAll('button');
      (buttons[index]||buttons[index-1]||$('editTrustedProxies')).focus();
    });
    remove.setAttribute('aria-label','移除 '+value);
    tag.append(iconButton(remove,'close'));
    return tag;
  }));
  if (!trustedProxies.length) ranges.append(node('small','未添加可信地址'));
  text('activeBypassMark','当前生效 0x'+savedConfig.settings.active_bypass_mark.toString(16));
  text('markPending',pending && mark===savedConfig.settings.bypass_mark?'待重启':'重启后生效');
  $('markPending').classList.toggle('pending',pending && !invalid);
  text('logModeHint',sessionLogModes[logMode.value][1]);
  markConfigDirty('settings');
}
logMode.onchange=bypassMark.oninput=sniffMode.onchange=sniffTimeout.oninput=renderSettings;
function editSettings(trigger,onlyTrusted) {
  const trusted=node('textarea');
  trusted.id='trustedProxies';
  trusted.value=trustedProxies.join('\n');
  trusted.rows=6;
  trusted.spellcheck=false;
  trusted.placeholder='留空拒绝所有 PROXY 头';
  const trustedField=routingField('可信前置代理',trusted);
  trustedField.append(node('small','每行一个 IP 或 CIDR，用于验证新连接中的 PROXY 头。'));
  const mode=logMode.cloneNode(true);
  mode.removeAttribute('id');
  mode.value=logMode.value;
  const hint=node('small',sessionLogModes[mode.value][1]);
  mode.onchange=()=>{hint.textContent=sessionLogModes[mode.value][1]};
  const modeField=routingField('会话日志',mode);
  modeField.append(hint);
  const sniff=sniffMode.cloneNode(true);
  sniff.removeAttribute('id');
  sniff.value=sniffMode.value;
  const timeout=sniffTimeout.cloneNode();
  timeout.removeAttribute('id');
  timeout.value=sniffTimeout.value;
  const inspection=node('div',null,'editor-pair');
  inspection.append(routingField('域名识别',sniff),routingField('超时（毫秒）',timeout));
  const mark=routingInput(bypassMark.value,'0x100');
  mark.required=true;
  const markField=routingField('防环路标记',mark);
  markField.append(node('small','支持十进制和十六进制。修改后在重启时生效。'));
  openConfigEditor({
    title:onlyTrusted?'编辑可信前置代理':'编辑设置',
    fields:onlyTrusted?[trustedField]:[modeField,inspection,trustedField,markField],trigger,
    submit:()=>{
      if (!onlyTrusted) {
        if (Number.isNaN(parseBypassMark(mark.value))) throw new Error(invalidMark);
        bypassMark.value=mark.value.trim();
        logMode.value=mode.value;
        sniffMode.value=sniff.value;
        sniffTimeout.value=timeout.value;
      }
      trustedProxies=trusted.value.split('\n').map(line=>line.trim()).filter(Boolean);
      renderSettings();
    }
  });
}
$('editSettings').onclick=event=>editSettings(event.currentTarget,false);
$('editTrustedProxies').onclick=event=>editSettings(event.currentTarget,true);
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
mobile.onchange = () => showNavigation(false);
document.addEventListener('keydown', event => {
  if (event.key==='Escape' && !$('navBackdrop').hidden) closeNavigation();
});
function route(focusContent=false) {
  const section=Object.hasOwn(configPages,location.hash) ? configPages[location.hash] : '';
  const hash=location.hash.slice(1);
  const nextView=section || (['connections','topology','logs'].includes(hash) ? hash : 'overview');
  const newPage=view!==nextView;
  view=nextView;
  $('overviewPanel').hidden=view!=='overview';
  $('connectionPanel').hidden=view!=='connections';
  $('topologyPanel').hidden=view!=='topology';
  $('configPanel').hidden=!section;
  traceForm.hidden=section!=='routing';
  $('logPanel').hidden=view!=='logs';
  const current=section ? $('configLink') : {overview:$('overviewLink'),connections:$('connLink'),topology:$('topologyLink'),logs:$('logLink')}[view];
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
  if (section) showConfigSection(section);
  if (focusContent && !$('configTabs').contains(document.activeElement)) $('content').focus({preventScroll:true});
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
