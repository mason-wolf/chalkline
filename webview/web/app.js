const msg = document.getElementById('msg');
if (!window.d3) { msg.style.display='flex'; msg.textContent='Could not load vendor/d3.min.js.'; throw 0; }
// Dark-surface categorical slots, fixed order by VLAN number; past 8 VLANs fold to gray.
const SLOTS = ['#338ced','#e76624','#00a888','#d28e05','#e24d8b','#0aac23','#9887ef','#eb6263'], OTHER = '#8a8a8a';
// Layout sizes: a device's slot, the gap to its children, a machine's cell in a block.
const DW = 128, DH = 78, VG = 56, HG = 30, CW = 104, RH = 15, BUDGET = 150, ANIMATE_MAX = 2500;
const svg = d3.select('#svg'), root = svg.append('g'), gLinks = root.append('g'), gBlocks = root.append('g'), gNodes = root.append('g');
const tip = document.getElementById('tip'), findBox = document.getElementById('find'), hostsBox = document.getElementById('showhosts');
let data = null, last = '', vlanColor = new Map(), framed = false, K = 1;
let userMoved = false, open = new Set(), known = new Set(), selected = null, model = null, matches = [], matchAt = 0;
const zoom = d3.zoom().scaleExtent([0.02, 8]).on('zoom', e => { if (e.sourceEvent) userMoved = true; root.attr('transform', e.transform); K = e.transform.k;
  svg.classed('zoomed', K > .85).classed('far', K < .35); });
svg.call(zoom).on('dblclick.zoom', null);
svg.on('click', () => select(null));

function color(n) { return n.vlan ? (vlanColor.get(n.vlan) || OTHER) : OTHER; }
const isDev = n => n.kind === 'router' || n.kind === 'switch' || n.kind === 'l3switch';
const KIND = {router:'Router', l3switch:'Layer 3 switch', switch:'Switch', dc:'Domain controller', host:'Machine'};
const cmp = (a, b) => a.id.localeCompare(b.id, undefined, {numeric: true});
const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 'es'.slice(w.endsWith('ch') ? 0 : 1));

// ---- model: one tree per connected piece of the network, machines hang off their switch ----
function build(json) {
  const byId = new Map(json.nodes.map(n => [n.id, n]));
  const links = json.links.filter(l => byId.has(l.source) && byId.has(l.target))
    .map(l => ({...l, source: byId.get(l.source), target: byId.get(l.target)}));
  const devs = json.nodes.filter(isDev).sort(cmp), hosts = json.nodes.filter(n => !isDev(n));
  devs.forEach(d => { d.adj = []; d.hosts = []; d.kids = []; });
  links.forEach(l => {
    const a = l.source, b = l.target;
    if (isDev(a) && isDev(b)) { a.adj.push([b, l]); b.adj.push([a, l]); }
    else if (isDev(a) !== isDev(b)) { const [s, h, port] = isDev(a) ? [a, b, l.sport] : [b, a, l.tport];
      if (!h.parent) { h.parent = s; h.plink = l; h.up = s.id + ' ' + port; s.hosts.push(h); } }
  });
  devs.forEach(d => { d.hosts.sort(cmp); d.adj.sort((x, y) => cmp(x[0], y[0])); });
  const bfs = (from, visit) => { const dist = new Map([[from, 0]]), q = [from];
    for (let i = 0; i < q.length; i++) for (const [y, l] of q[i].adj) if (!dist.has(y)) { dist.set(y, dist.get(q[i]) + 1); q.push(y); visit && visit(q[i], y, l); }
    return dist; };
  // Root each piece at its most central device, preferring a router that is nearly as central.
  const seen = new Set(), roots = [], treeLinks = new Set(), rank = {router: 0, l3switch: 1, switch: 2};
  for (const d of devs) {
    if (seen.has(d)) continue;
    const comp = [...bfs(d).keys()]; comp.forEach(c => seen.add(c));
    const ecc = new Map(comp.map(c => [c, Math.max(...bfs(c).values())])), best = Math.min(...ecc.values());
    const r = comp.filter(c => ecc.get(c) <= best + 1).sort((a, b) => rank[a.kind] - rank[b.kind] || ecc.get(a) - ecc.get(b) || cmp(a, b))[0];
    r.parent = null; r.depth = 0;
    bfs(r, (p, c, l) => { c.parent = p; c.plink = l; c.depth = p.depth + 1; p.kids.push(c); treeLinks.add(l); });
    roots.push({r, size: comp.length});
  }
  const count = d => { d.nSw = 0; d.nPc = d.hosts.length; d.kids.forEach(k => { count(k); d.nSw += 1 + k.nSw; d.nPc += k.nPc; }); };
  roots.forEach(x => count(x.r));
  const cross = links.filter(l => isDev(l.source) && isDev(l.target) && !treeLinks.has(l)
    && !(l.source.plink && l.source.parent === l.target) && !(l.target.plink && l.target.parent === l.source)); // skip extra cables between a parent and child
  return {byId, links, devs, hosts, cross, roots: roots.sort((a, b) => b.size - a.size).map(x => x.r),
    loose: {id: '(not connected)', loose: true, hosts: hosts.filter(h => !h.parent).sort(cmp)}};
}

// Open the tree a whole level at a time while about BUDGET things fit on screen; remembers what you opened or closed.
function decideOpen() {
  const show = hostsBox.checked, cost = d => d.kids.length + (show ? d.hosts.length : 0);
  let shown = model.roots.length + (show ? model.loose.hosts.length : 0), level = [...model.roots], full = false;
  while (level.length) {
    const fresh = level.filter(d => !known.has(d.id));
    if (!full && shown + fresh.reduce((a, d) => a + cost(d), 0) <= BUDGET) fresh.forEach(d => open.add(d.id)); else full = true;
    fresh.forEach(d => known.add(d.id));
    const next = [];
    level.forEach(d => { if (open.has(d.id)) { shown += cost(d); next.push(...d.kids); } });
    level = next;
  }
}

// ---- layout: a tree top-down; a parent's children wrap into rows when one row would be too wide ----
function blockItem(owner) {
  const k = owner.hosts.length, rows = Math.min(k, Math.max(4, Math.ceil(Math.sqrt(k * CW / RH)))), cols = Math.ceil(k / rows);
  return {block: owner, rows, cols, w: Math.max(150, cols * CW), h: rows * RH + 24};
}
function pack(items) {
  const area = items.reduce((a, it) => a + (it.w + HG) * (it.h + VG), 0);
  const maxW = items.length <= 3 ? Infinity : Math.max(...items.map(it => it.w), Math.sqrt(area) * 2.5);
  const rows = []; let row = null;
  items.forEach(it => { if (!row || row.w + HG + it.w > maxW) rows.push(row = {items: [], w: -HG, h: 0});
    row.items.push(it); row.w += HG + it.w; row.h = Math.max(row.h, it.h); });
  return {rows, w: Math.max(...rows.map(r => r.w)), h: rows.reduce((a, r) => a + r.h, 0) + (rows.length - 1) * VG};
}
function measure(d) {
  const items = [];
  if (open.has(d.id)) {
    if (hostsBox.checked && d.hosts.length) items.push(blockItem(d));
    d.kids.forEach(k => items.push({dev: k, ...measure(k)}));
  }
  d.items = items; d.pack = items.length ? pack(items) : null;
  return d.box = {w: Math.max(DW, d.pack ? d.pack.w : 0), h: DH + (d.pack ? VG + d.pack.h : 0)};
}
function placeItems(p, x0, y0, w, out, parent) {
  const ax = x0 + (w - p.w) / 2; let y = y0;
  p.rows.forEach((r, ri) => { let x = ax + (p.w - r.w) / 2;
    r.items.forEach(it => {
      if (it.dev) place(it.dev, x, y, out); else placeBlock(it, x, y, out);
      if (parent) { const cx = it.dev ? it.dev.x : x + 14, cy = it.dev ? it.dev.y - 34 : y, top = p.rows[0].y - VG / 2;
        out.edges.push({key: parent.id + '>' + (it.dev ? it.dev.id : '#block'), from: parent, to: it.dev, block: it.dev ? null : parent,
          d: `M${parent.x},${parent.y + 14}V${top}` + (ri ? `H${ax - 15}V${y - VG / 2}` : '') + `H${cx}V${cy}` }); }
      x += it.w + HG; });
    r.y = y; y += r.h + VG; });
}
function place(d, x0, y0, out) {
  d.x = x0 + d.box.w / 2; d.y = y0 + 30; out.nodes.push(d);
  if (d.pack) { d.pack.rows[0].y = y0 + DH + VG; placeItems(d.pack, x0, y0 + DH + VG, d.box.w, out, d); }
}
function placeBlock(it, x, y, out) {
  const o = it.block; out.blocks.push({id: o.id, x, y, w: it.w, h: it.h, n: o.hosts.length, loose: o.loose});
  o.hosts.forEach((h, i) => { h.x = x + 12 + Math.floor(i / it.rows) * CW; h.y = y + 30 + (i % it.rows) * RH; out.nodes.push(h); });
}
function layout() {
  decideOpen();
  const items = model.roots.map(r => ({dev: r, ...measure(r)}));
  if (hostsBox.checked && model.loose.hosts.length) items.push(blockItem(model.loose));
  const out = {nodes: [], edges: [], blocks: []};
  if (items.length) { const p = pack(items); p.rows[0].y = 0; placeItems(p, 0, 0, p.w, out, null); out.w = p.w; out.h = p.h; }
  const vis = new Set(out.nodes.map(n => n.id));
  model.cross.forEach(l => { if (vis.has(l.source.id) && vis.has(l.target.id)) out.edges.push({key: 'x' + l.source.id + '|' + l.sport + '|' + l.target.id,
    from: l.source, to: l.target, link: l, d: `M${l.source.x},${l.source.y}L${l.target.x},${l.target.y}`}); });
  out.edges.forEach(e => { if (!e.link && e.to) e.link = e.to.plink; });
  return out;
}

// ---- drawing ----
function shape(sel) {
  sel.each(function (d) {
    const g = d3.select(this);
    if (d.kind === 'router') { g.append('circle').attr('r', 16).attr('fill', '#2b2b2b').attr('stroke', '#d8d8d8').attr('stroke-width', 2);
      g.append('path').attr('d', 'M-8 0H8M0-8V8M-5-3L-8 0L-5 3M5-3L8 0L5 3M-3-5L0-8L3-5M-3 5L0 8L3 5').attr('stroke', '#d8d8d8').attr('fill', 'none').attr('stroke-width', 1.6); }
    else if (isDev(d)) { const w = d.kind === 'l3switch' ? 40 : 32;
      g.append('rect').attr('x', -w/2).attr('y', -10).attr('width', w).attr('height', 20).attr('rx', 4).attr('fill', '#2b2b2b').attr('stroke', '#d8d8d8').attr('stroke-width', d.kind === 'l3switch' ? 2.5 : 1.5);
      g.append('path').attr('d', `M${-w/2+7} -3h${w-14}M${-w/2+7} 3h${w-14}`).attr('stroke', '#888').attr('stroke-width', 1.4); }
    else if (d.kind === 'dc') g.append('path').attr('class', 'dot').attr('d', 'M0-6L6 0L0 6L-6 0Z').attr('fill', color(d));
    else g.append('circle').attr('class', 'dot').attr('r', 4).attr('fill', color(d));
    if (isDev(d)) { g.append('circle').attr('r', 24).attr('fill', 'transparent'); // bigger click target
      g.append('text').attr('class', 'dev-label').attr('text-anchor', 'middle').attr('dy', -21).text(d.id);
      g.append('text').attr('class', 'badge').attr('text-anchor', 'middle').attr('y', 30); }
    else { g.append('rect').attr('class', 'hover').attr('x', -6).attr('y', -7).attr('width', CW - 8).attr('height', 14).attr('fill', 'transparent');
      g.append('text').attr('class', 'host-label').attr('x', 8).attr('dy', '.32em').text(d.id); }
  });
}
function badge(d) { // what a closed device is hiding
  if (open.has(d.id)) return [];
  const out = [];
  if (d.nSw) out.push('+' + d.nSw + (d.nSw === 1 ? ' switch' : ' switches'));
  if (d.nPc && hostsBox.checked) out.push('+' + d.nPc + (d.nPc === 1 ? ' machine' : ' machines'));
  return out;
}
function draw(prev, anchor) {
  const out = layout(), animate = prev && out.nodes.length <= ANIMATE_MAX;
  const T = sel => animate ? sel.transition().duration(350) : sel;
  // keep the thing you clicked in the same spot on screen
  if (anchor && prev.has(anchor.id)) { const p = prev.get(anchor.id);
    T(svg).call(zoom.translateBy, p.x - anchor.x, p.y - anchor.y); }

  const ls = gLinks.selectAll('.link').data(out.edges, e => e.key);
  ls.exit().remove();
  const lsNew = ls.enter().append('path').attr('d', e => e.d).style('opacity', 0);
  T(lsNew).style('opacity', null);
  T(ls).attr('d', e => e.d);
  lsNew.merge(ls).attr('class', e => 'link ' + (e.block ? 'bus' : e.link.kind + (e.key[0] === 'x' ? ' cross' : '') + (e.link.up ? '' : ' down')))
    .on('mousemove', (ev, e) => showTip(ev, e.block ? '<b>' + e.block.id + '</b><br>' + plural(e.block.hosts.length, 'machine') + ' plugged in' : linkTip(e.link)))
    .on('mouseleave', () => tip.style.display = 'none');

  const bs = gBlocks.selectAll('.block').data(out.blocks, b => b.id);
  bs.exit().remove();
  const bsNew = bs.enter().append('g').attr('class', 'block').attr('transform', b => `translate(${b.x},${b.y})`).style('opacity', 0);
  bsNew.append('rect').attr('rx', 6); bsNew.append('text').attr('x', 10).attr('y', 15);
  T(bsNew).style('opacity', null); T(bs).attr('transform', b => `translate(${b.x},${b.y})`);
  bsNew.merge(bs).classed('loose', b => b.loose).call(g => { g.select('rect').attr('width', b => b.w).attr('height', b => b.h);
    g.select('text').text(b => b.loose ? plural(b.n, 'machine') + ' not plugged in' : plural(b.n, 'machine')); });

  const ns = gNodes.selectAll('.node').data(out.nodes, n => n.id + '|' + n.kind + '|' + n.vlan);
  ns.exit().remove();
  const nsNew = ns.enter().append('g').attr('class', n => 'node ' + (isDev(n) ? 'dev' : 'host')).call(shape)
    .attr('transform', n => { const p = prev && (prev.get(n.id) || (n.parent && prev.get(n.parent.id))); return `translate(${p ? p.x : n.x},${p ? p.y : n.y})`; });
  const nsAll = nsNew.merge(ns);
  T(nsAll).attr('transform', n => `translate(${n.x},${n.y})`);
  nsAll.classed('closed', n => isDev(n) && !open.has(n.id) && (n.kids.length || n.hosts.length))
    .classed('down', n => !isDev(n) && n.plink && !n.plink.up)
    .on('mousemove', (e, n) => showTip(e, tipHtml(n))).on('mouseleave', () => tip.style.display = 'none')
    .on('click', (e, n) => { e.stopPropagation(); if (isDev(n) && (n.kids.length || n.hosts.length)) toggle(n); select(n); });
  nsAll.filter(isDev).select('.badge').each(function (d) {
    const lines = badge(d), t = d3.select(this); t.selectAll('tspan').remove();
    lines.forEach((s, i) => t.append('tspan').attr('x', 0).attr('dy', i ? 12 : 0).text(s)); });
  highlight();
  return out;
}

function positions() { const m = new Map(); if (model) [...model.devs, ...model.hosts].forEach(n => { if (n.x !== undefined) m.set(n.id, {x: n.x, y: n.y}); }); return m; }
function toggle(d) { userMoved = true; const prev = positions(); open.has(d.id) ? open.delete(d.id) : open.add(d.id); draw(prev, d); }

function select(n) { selected = n ? n.id : null; highlight(); }
function highlight() {
  const n = selected && model && model.byId.get(selected);
  if (!n || n.x === undefined) { gNodes.selectAll('.node').classed('dim', false).classed('hit', false);
    gLinks.selectAll('.link').classed('dim', false); gBlocks.selectAll('.block').classed('dim', false); return; }
  const near = new Set([n.id]), ends = e => e.from.id === n.id || (e.to && e.to.id === n.id) || (e.block && n.parent === e.block);
  if (isDev(n)) { n.adj.forEach(([m]) => near.add(m.id)); n.hosts.forEach(h => near.add(h.id)); }
  else if (n.parent) near.add(n.parent.id);
  gNodes.selectAll('.node').classed('dim', m => !near.has(m.id)).classed('hit', m => m.id === n.id);
  gLinks.selectAll('.link').classed('dim', e => !ends(e));
  gBlocks.selectAll('.block').classed('dim', b => b.id !== n.id && !(n.parent && n.parent.id === b.id));
}

function tipHtml(d) {
  const rows = [['', KIND[d.kind]]];
  if (d.model) rows.push(['model', d.model]);
  (d.ips || []).forEach(ip => rows.push(['ip', ip]));
  if (d.ip) rows.push(['ip', d.ip + (d.method ? ' (' + d.method + ')' : '')]);
  if (d.vlan) { const v = data.vlans.find(v => v.id === d.vlan); rows.push(['vlan', d.vlan + (v ? ' ' + v.name : '')]); }
  if (d.domain) rows.push(['domain', d.domain]);
  if (d.up) rows.push(['plugged into', d.up]);
  if (d.acls) rows.push(['ACLs', d.acls]);
  if (d.routes) rows.push(['static routes', d.routes]);
  if (isDev(d) && (d.nSw || d.nPc)) rows.push(['below it', [d.nSw && plural(d.nSw, 'switch'), d.nPc && plural(d.nPc, 'machine')].filter(Boolean).join(', ')]);
  if (!isDev(d) && !d.up) rows.push(['', 'not connected']);
  if (isDev(d) && (d.kids.length || d.hosts.length)) rows.push(['', '<span class="k">click to ' + (open.has(d.id) ? 'close' : 'open') + '</span>']);
  return '<b>' + d.id + '</b><br>' + rows.map(([k, v]) => (k ? '<span class="k">' + k + '</span> ' : '') + v).join('<br>');
}
function linkTip(l) {
  const end = (n, p) => n.id + (p ? ' ' + p : '');
  return '<b>' + end(l.source, l.sport) + ' ↔ ' + end(l.target, l.tport) + '</b><br>' +
    {trunk:'802.1Q trunk', routed:'routed link', access:'access port', 'access-link':'access link'}[l.kind] +
    (l.vlan ? ', VLAN ' + l.vlan : '') + '<br>' + (l.up ? 'up' : '<span style="color:var(--down)">down</span>');
}
function showTip(e, html) { tip.innerHTML = html; tip.style.display = 'block';
  tip.style.left = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8) + 'px'; tip.style.top = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8) + 'px'; }

function render(json, fresh) {
  const prev = positions();
  data = json; model = build(json);
  if (fresh) { open = new Set(); known = new Set(); }
  document.getElementById('title').textContent = data.title || 'CHALKLINE network';
  vlanColor = new Map(data.vlans.filter(v => v.id !== 1).map((v, i) => [v.id, SLOTS[i] || OTHER]));
  const st = data.nodes.reduce((a, n) => (a[isDev(n) ? 'dev' : 'host']++, a), {dev: 0, host: 0});
  document.getElementById('stats').textContent = `${st.dev} switches/routers · ${st.host} machines · ${model.links.length} cables` +
    (model.links.some(l => !l.up) ? ` · ${model.links.filter(l => !l.up).length} down` : '');
  msg.style.display = data.nodes.length ? 'none' : 'flex';
  msg.innerHTML = 'The network is empty.<br>Build one at the CHALKLINE prompt, e.g. <code>apply samples/corp/topology.yml</code>';
  if (fresh) { gNodes.selectAll('*').remove(); gLinks.selectAll('*').remove(); gBlocks.selectAll('*').remove(); }

  const lg = document.getElementById('legend'), used = data.vlans.filter(v => v.id !== 1);
  const wasOpen = lg.querySelector('details') ? lg.querySelector('details').open : used.length <= 12;
  let h = `<details${wasOpen ? ' open' : ''}><summary><h2>VLANs (${used.length})</h2></summary>`;
  h += used.length ? used.map(v => `<div><span class="sw" style="background:${vlanColor.get(v.id)}"></span>${v.id} ${v.name} <span class="sub">${v.subnet}</span></div>`).join('') : '<div class="sub">none</div>';
  h += '</details><h2>Shapes</h2><div>◯ router</div><div>▭ switch (thick border: layer 3)</div><div>◆ domain controller</div><div>● machine (VLAN color)</div>';
  h += '<h2>Cables</h2><div>━ trunk</div><div>╍ routed link</div><div>─ access port</div><div><span style="color:var(--down)">┅</span> down</div>';
  h += '<div class="sub" style="margin-top:8px">Click a switch or router to open or close it;<br>"+12 switches" under one counts what\'s inside.<br>Drag to move around, scroll to zoom.<br>Search, then Enter for the next match.</div>';
  lg.innerHTML = h;
  const out = draw(fresh ? null : prev, null);
  if ((fresh || !userMoved) && out.nodes.length) { framed = true; fit(out); } // follow a growing network until you move the view
}

function fit(out) {
  const L = document.getElementById('legend').offsetWidth + 24; // keep clear of the legend
  const W = svg.node().clientWidth - L - 20, H = svg.node().clientHeight - 20, w = out.w + 40, h = out.h + 40;
  const k = Math.max(0.02, Math.min(1.5, W / w, H / h));
  svg.call(zoom.transform, d3.zoomIdentity.translate(L + 10 + (W - k * w) / 2 + 20 * k, 10 + 20 * k).scale(k));
}
function relayout(btn) { if (!model) return; const prev = positions(); btn(); userMoved = false; findBox.value = ''; matches = []; showMatches(); selected = null; const out = draw(prev, null); fit(out); }
document.getElementById('overview').onclick = () => relayout(() => { open = new Set(); known = new Set(); });
document.getElementById('expandall').onclick = () => relayout(() => model.devs.forEach(d => { open.add(d.id); known.add(d.id); }));
hostsBox.onchange = () => { if (model) draw(positions(), null); };

// ---- search: jumps to the first match, Enter for the next one; opens whatever hides it ----
function goTo(n) {
  userMoved = true;
  if (!isDev(n) && !hostsBox.checked) hostsBox.checked = true;
  for (let p = isDev(n) ? n.parent : n.parent; p; p = p.parent) { open.add(p.id); known.add(p.id); }
  draw(positions(), null); select(n);
  if (n.x !== undefined) { const k = Math.max(K, 1.4), W = svg.node().clientWidth, H = svg.node().clientHeight;
    svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity.translate(W / 2 - k * n.x, H / 2 - k * n.y).scale(k)); }
}
function showMatches() { document.getElementById('found').textContent = !findBox.value.trim() ? '' :
  matches.length ? (matchAt + 1) + ' of ' + matches.length : 'no match'; }
findBox.oninput = () => {
  const q = findBox.value.trim().toLowerCase(); matches = []; matchAt = 0;
  if (q && model) matches = [...model.devs, ...model.hosts.slice().sort(cmp)].filter(n => n.id.toLowerCase().includes(q)
    || (n.ip || '').startsWith(q) || (n.ips || []).some(i => i.includes(q)));
  showMatches();
  if (!q) select(null); else if (matches.length) goTo(matches[0]);
};
findBox.onkeydown = e => {
  if (e.key === 'Escape') { findBox.value = ''; findBox.oninput(); }
  if (e.key !== 'Enter' || !matches.length) return;
  matchAt = (matchAt + (e.shiftKey ? matches.length - 1 : 1)) % matches.length; showMatches(); goTo(matches[matchAt]);
};

async function poll() {
  try { const t = await (await fetch('topology.json', {cache: 'no-store'})).text();
    if (t !== last) { last = t; render(JSON.parse(t), !framed); } }
  catch (e) { document.getElementById('stats').textContent = 'lost contact with CHALKLINE (is it still running?)'; }
  setTimeout(poll, 3000);
}
poll();
