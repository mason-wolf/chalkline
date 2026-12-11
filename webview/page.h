#pragma once
// The web view page. D3 v7 comes from a CDN, so the browser needs internet access.

namespace webview {

inline const char *PAGE = R"HTML(<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>simnet</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#191919;--panel:#222;--line:#3a3a3a;--text:#e8e8e8;--muted:#9a9a9a;--down:#dc3c3d}
*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--text);font:13px system-ui,sans-serif}
header{position:fixed;top:0;left:0;right:0;height:44px;display:flex;align-items:center;gap:16px;padding:0 14px;background:var(--panel);border-bottom:1px solid var(--line);z-index:2}
header h1{font-size:15px;margin:0;font-weight:600}header .stats{color:var(--muted)}
header label{margin-left:auto;color:var(--muted);cursor:pointer}header input[type=search]{background:#111;border:1px solid var(--line);color:var(--text);padding:4px 8px;border-radius:4px;width:170px}
#legend{position:fixed;top:56px;left:12px;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:10px 12px;z-index:2;max-height:calc(100% - 70px);overflow:auto}
#legend h2{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:8px 0 6px}#legend h2:first-child{margin-top:0}
#legend div{display:flex;align-items:center;gap:8px;margin:3px 0;white-space:nowrap}#legend .sub{color:var(--muted)}
.sw{width:12px;height:12px;border-radius:50%;flex:none}
svg{position:fixed;top:44px;left:0;width:100%;height:calc(100% - 44px)}
.link{fill:none;stroke:#6b6b6b}.link.trunk{stroke:#b8b8b8;stroke-width:3}.link.routed{stroke:#b8b8b8;stroke-width:2;stroke-dasharray:6 3}
.link.access{stroke-width:1;stroke-opacity:.55}.link.down{stroke:var(--down);stroke-dasharray:3 3;stroke-opacity:1}
.node text{fill:var(--text);font-size:11px;paint-order:stroke;stroke:var(--bg);stroke-width:3px;pointer-events:none}
.node .host-label{font-size:8px;fill:var(--muted);display:none}svg.zoomed .node .host-label{display:block}
.node.dim,.link.dim{opacity:.12}.node.hit circle,.node.hit rect,.node.hit path{stroke:#fff;stroke-width:2.5}
#tip{position:fixed;pointer-events:none;background:#000d;border:1px solid var(--line);border-radius:5px;padding:7px 9px;line-height:1.45;display:none;z-index:3;max-width:320px}
#tip b{font-size:13px}#tip .k{color:var(--muted)}
#msg{position:fixed;inset:44px 0 0 0;display:none;align-items:center;justify-content:center;color:var(--muted);font-size:15px;text-align:center;line-height:1.6}
</style></head><body>
<header><h1 id="title">simnet</h1><span class="stats" id="stats"></span>
<input type="search" id="find" placeholder="find a name or IP"><label><input type="checkbox" id="showhosts" checked> machines</label></header>
<div id="legend"></div><div id="tip"></div><div id="msg"></div><svg id="svg"></svg>
<script src="https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js"></script>
<script>
const msg = document.getElementById('msg');
if (!window.d3) { msg.style.display='flex'; msg.innerHTML='Could not load D3 from cdn.jsdelivr.net.<br>The web view needs internet access in the browser.'; throw 0; }
// Dark-surface categorical slots, fixed order by VLAN number; past 8 VLANs fold to gray.
const SLOTS = ['#338ced','#e76624','#00a888','#d28e05','#e24d8b','#0aac23','#9887ef','#eb6263'], OTHER = '#8a8a8a';
const svg = d3.select('#svg'), root = svg.append('g'), gLinks = root.append('g'), gNodes = root.append('g');
const tip = document.getElementById('tip');
let data = null, last = '', pos = new Map(), vlanColor = new Map(), sim = null;
const zoom = d3.zoom().scaleExtent([0.15, 6]).on('zoom', e => { root.attr('transform', e.transform); svg.classed('zoomed', e.transform.k > 1.6); });
svg.call(zoom).on('dblclick.zoom', null);
svg.on('click', () => focus(null));

function color(n) { return n.vlan ? (vlanColor.get(n.vlan) || OTHER) : OTHER; }
const fanR = k => 55 + Math.max(0, k - 8) * 4; // radius of the fan of machines under a switch
const isDev = n => n.kind === 'router' || n.kind === 'switch' || n.kind === 'l3switch';
const KIND = {router:'Router', l3switch:'Layer 3 switch', switch:'Switch', dc:'Domain controller', host:'Machine'};

function shape(sel) {
  sel.each(function (d) {
    const g = d3.select(this);
    if (d.kind === 'router') { g.append('circle').attr('r', 16).attr('fill', '#2b2b2b').attr('stroke', '#d8d8d8').attr('stroke-width', 2);
      g.append('path').attr('d', 'M-8 0H8M0-8V8M-5-3L-8 0L-5 3M5-3L8 0L5 3M-3-5L0-8L3-5M-3 5L0 8L3 5').attr('stroke', '#d8d8d8').attr('fill', 'none').attr('stroke-width', 1.6); }
    else if (isDev(d)) { const w = d.kind === 'l3switch' ? 40 : 32;
      g.append('rect').attr('x', -w/2).attr('y', -10).attr('width', w).attr('height', 20).attr('rx', 4).attr('fill', '#2b2b2b').attr('stroke', '#d8d8d8').attr('stroke-width', d.kind === 'l3switch' ? 2.5 : 1.5);
      g.append('path').attr('d', `M${-w/2+7} -3h${w-14}M${-w/2+7} 3h${w-14}`).attr('stroke', '#888').attr('stroke-width', 1.4); }
    else if (d.kind === 'dc') g.append('path').attr('d', 'M0-10L10 0L0 10L-10 0Z').attr('fill', color(d)).attr('stroke', '#191919').attr('stroke-width', 2);
    else g.append('circle').attr('r', 6).attr('fill', color(d)).attr('stroke', '#191919').attr('stroke-width', 2);
    g.append('circle').attr('r', isDev(d) ? 24 : 11).attr('fill', 'transparent'); // bigger hover target
    g.append('text').attr('class', isDev(d) || d.kind === 'dc' ? '' : 'host-label').attr('text-anchor', 'middle')
      .attr('dy', isDev(d) ? -20 : (d.kind === 'dc' ? -14 : 17)).text(d.id);
  });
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
  if (!isDev(d) && !d.up) rows.push(['', 'not connected']);
  return '<b>' + d.id + '</b><br>' + rows.map(([k, v]) => (k ? '<span class="k">' + k + '</span> ' : '') + v).join('<br>');
}
function linkTip(l) {
  const end = (n, p) => n.id + (p ? ' ' + p : '');
  return '<b>' + end(l.source, l.sport) + ' ↔ ' + end(l.target, l.tport) + '</b><br>' +
    {trunk:'802.1Q trunk', routed:'routed link', access:'access port', 'access-link':'access link'}[l.kind] +
    (l.vlan ? ', VLAN ' + l.vlan : '') + '<br>' + (l.up ? 'up' : '<span style="color:var(--down)">down</span>');
}
function showTip(e, html) { tip.innerHTML = html; tip.style.display = 'block';
  tip.style.left = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8) + 'px'; tip.style.top = (e.clientY + 14) + 'px'; }

let focused = null, framed = false;
function focus(d) {
  focused = d;
  if (!d) { gNodes.selectAll('.node').classed('dim', false).classed('hit', false); gLinks.selectAll('.link').classed('dim', false); return; }
  const near = new Set([d.id]);
  data.links.forEach(l => { if (l.source.id === d.id) near.add(l.target.id); if (l.target.id === d.id) near.add(l.source.id); });
  gNodes.selectAll('.node').classed('dim', n => !near.has(n.id)).classed('hit', n => n.id === d.id);
  gLinks.selectAll('.link').classed('dim', l => l.source.id !== d.id && l.target.id !== d.id);
}

function render(json, fresh) {
  const showHosts = document.getElementById('showhosts').checked;
  if (data) data.nodes.forEach(n => pos.set(n.id, {x: n.x, y: n.y}));
  data = json;
  document.getElementById('title').textContent = data.title || 'simnet network';
  vlanColor = new Map(data.vlans.filter(v => v.id !== 1).map((v, i) => [v.id, SLOTS[i] || OTHER]));
  const byId = new Map(data.nodes.map(n => [n.id, n]));
  data.links = data.links.filter(l => byId.has(l.source) && byId.has(l.target))
    .map(l => ({...l, source: byId.get(l.source), target: byId.get(l.target)}));
  // Where each machine is plugged in, and how deep each device sits (BFS from the routers).
  const kids = new Map();
  data.links.forEach(l => { const [h, s] = isDev(l.source) ? [l.target, l.source] : [l.source, l.target];
    if (!isDev(h)) { h.parent = s; h.up = s.id + (l.source === s ? ' ' + l.sport : ' ' + l.tport); if (!kids.has(s.id)) kids.set(s.id, []); kids.get(s.id).push(h); } });
  kids.forEach(list => list.sort((a, b) => a.id.localeCompare(b.id, undefined, {numeric: true})));
  const devs = data.nodes.filter(isDev), adj = new Map(devs.map(d => [d.id, []]));
  data.links.forEach(l => { if (isDev(l.source) && isDev(l.target)) { adj.get(l.source.id).push(l.target); adj.get(l.target.id).push(l.source); } });
  const rootKind = devs.some(d => d.kind === 'router') ? 'router' : 'l3switch';
  let queue = devs.filter(d => d.kind === rootKind); devs.forEach(d => d.depth = undefined); queue.forEach(d => d.depth = 0);
  while (queue.length) { const d = queue.shift(); adj.get(d.id).forEach(n => { if (n.depth === undefined) { n.depth = d.depth + 1; queue.push(n); } }); }
  const maxDepth = Math.max(0, ...devs.map(d => d.depth ?? 0));
  devs.forEach(d => { if (d.depth === undefined) d.depth = maxDepth + 1; });
  const W = svg.node().clientWidth, H = svg.node().clientHeight, ROW = 170, rowY = n => 80 + n.depth * ROW;
  data.nodes.forEach(n => { const p = pos.get(n.id); if (p) { n.x = p.x; n.y = p.y; } else { n.x = W/2 + (Math.random()-.5)*W*.5; n.y = 80 + (n.depth ?? maxDepth+2) * ROW; } });

  const visible = data.nodes.filter(n => isDev(n) || showHosts);
  const vis = new Set(visible.map(n => n.id));
  const links = data.links.filter(l => vis.has(l.source.id) && vis.has(l.target.id));
  const st = data.nodes.reduce((a, n) => (a[isDev(n) ? 'dev' : 'host']++, a), {dev: 0, host: 0});
  document.getElementById('stats').textContent = `${st.dev} switches/routers · ${st.host} machines · ${data.links.length} cables` +
    (data.links.some(l => !l.up) ? ` · ${data.links.filter(l => !l.up).length} down` : '');
  msg.style.display = data.nodes.length ? 'none' : 'flex';
  msg.innerHTML = 'The network is empty.<br>Build one at the simnet prompt, e.g. <code>apply samples/afb/topology.yml</code>';

  const ls = gLinks.selectAll('.link').data(links, l => l.source.id + '|' + l.sport + '|' + l.target.id);
  ls.exit().remove();
  const lsAll = ls.enter().append('path').merge(ls)
    .attr('class', l => 'link ' + l.kind + (l.up ? '' : ' down'))
    .attr('stroke', l => l.kind === 'access' && l.up ? color(isDev(l.source) ? l.target : l.source) : null)
    .on('mousemove', (e, l) => showTip(e, linkTip(l))).on('mouseleave', () => tip.style.display = 'none');
  const ns = gNodes.selectAll('.node').data(visible, n => n.id + '|' + n.kind + '|' + n.vlan);
  ns.exit().remove();
  const nsAll = ns.enter().append('g').attr('class', 'node').call(shape).merge(ns)
    .on('mousemove', (e, d) => showTip(e, tipHtml(d))).on('mouseleave', () => tip.style.display = 'none')
    .on('click', (e, d) => { e.stopPropagation(); focus(focused === d ? null : d); })
    .call(d3.drag().on('start', (e, d) => { if (!e.active) sim.alphaTarget(.2).restart(); d.fx = d.x; d.fy = d.y; })
      .on('drag', (e, d) => { d.fx = e.x; d.fy = e.y; }).on('end', (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = isDev(d) ? d.y : null; }));

  // Devices are simulated in rows by depth; machines fan out under their switch.
  const devLinks = links.filter(l => isDev(l.source) && isDev(l.target));
  if (sim) sim.stop();
  visible.forEach(n => { if (isDev(n)) n.fy = rowY(n); }); // each tier stays on its row
  sim = d3.forceSimulation(visible.filter(isDev))
    .force('link', d3.forceLink(devLinks).distance(ROW).strength(.4))
    .force('charge', d3.forceManyBody().strength(d => -300 - 25 * (kids.get(d.id) || []).length))
    .force('x', d3.forceX(W / 2).strength(.03))
    .force('collide', d3.forceCollide(d => { const k = (kids.get(d.id) || []).length; return k ? fanR(k) + 45 : 40; }))
    .on('tick', tick);
  function tick() {
      let loose = 0;
      visible.forEach(n => { if (isDev(n)) return;
        if (!n.parent) { n.x = 40 + (loose % 20) * 28; n.y = H - 40 - Math.floor(loose++ / 20) * 28; return; }
        const sib = kids.get(n.parent.id), i = sib.indexOf(n), k = sib.length;
        const r = fanR(k), a = Math.PI * (k === 1 ? .5 : .82 - .64 * i / (k - 1)); // left to right
        n.x = n.parent.x + r * Math.cos(a); n.y = n.parent.y + 18 + r * Math.sin(a) * .8; n.angle = a; });
      lsAll.attr('d', l => `M${l.source.x},${l.source.y}L${l.target.x},${l.target.y}`);
      nsAll.attr('transform', d => `translate(${d.x},${d.y})`);
      // Machine names point away from their switch so neighbours don't overlap.
      nsAll.select('.host-label').attr('dy', '.32em').each(function (d) {
        if (d.angle === undefined) return d3.select(this).attr('text-anchor', 'middle').attr('x', 0).attr('transform', null).attr('dy', 17);
        const deg = d.angle * 180 / Math.PI, flip = deg > 90;
        d3.select(this).attr('text-anchor', flip ? 'end' : 'start').attr('x', flip ? -10 : 10).attr('transform', `rotate(${flip ? deg - 180 : deg})`);
      });
  }
  if (fresh && visible.length) { framed = true; sim.stop(); sim.tick(300); tick(); } // first look: settle the layout (framed below)
  else sim.alpha(.3).restart();
  if (focused) focus(data.nodes.find(n => n.id === focused.id) || null);

  const lg = document.getElementById('legend'); let h = '<h2>VLANs</h2>';
  const used = data.vlans.filter(v => v.id !== 1);
  h += used.length ? used.map(v => `<div><span class="sw" style="background:${vlanColor.get(v.id)}"></span>${v.id} ${v.name} <span class="sub">${v.subnet}</span></div>`).join('') : '<div class="sub">none</div>';
  h += '<h2>Shapes</h2><div>◯ router</div><div>▭ switch (thick border: layer 3)</div><div>◆ domain controller</div><div>● machine (VLAN color)</div>';
  h += '<h2>Cables</h2><div>━ trunk</div><div>╍ routed link</div><div>─ access port</div><div><span style="color:var(--down)">┅</span> down</div>';
  h += '<div class="sub" style="margin-top:8px">Click a node to highlight its links.<br>Scroll to zoom; zoom in for machine names.</div>';
  lg.innerHTML = h;
  if (fresh && framed) fit(visible);
}

document.getElementById('showhosts').onchange = () => { if (last) render(JSON.parse(last)); };
document.getElementById('find').oninput = e => {
  const q = e.target.value.trim().toLowerCase(); if (!q || !data) return focus(null);
  const n = data.nodes.find(n => n.id.toLowerCase().includes(q) || (n.ip || '').startsWith(q) || (n.ips || []).some(i => i.includes(q)));
  if (n) { focus(n); if (n.x !== undefined) svg.transition().duration(500).call(zoom.translateTo, n.x, n.y); }
};
async function poll() {
  try { const t = await (await fetch('topology.json', {cache: 'no-store'})).text();
    if (t !== last) { last = t; render(JSON.parse(t), !framed); } }
  catch (e) { document.getElementById('stats').textContent = 'lost contact with simnet (is it still running?)'; }
  setTimeout(poll, 3000);
}
function fit(nodes) {
  if (!nodes.length) return;
  const xs = nodes.map(n => n.x), ys = nodes.map(n => n.y);
  const x0 = Math.min(...xs) - 60, x1 = Math.max(...xs) + 60, y0 = Math.min(...ys) - 40, y1 = Math.max(...ys) + 40;
  const L = document.getElementById('legend').offsetWidth + 24; // keep clear of the legend
  const W = svg.node().clientWidth - L, H = svg.node().clientHeight, k = Math.min(2, .95 * Math.min(W / (x1 - x0), H / (y1 - y0)));
  svg.call(zoom.transform, d3.zoomIdentity.translate(L + W/2 - k*(x0 + x1)/2, H/2 - k*(y0 + y1)/2).scale(k));
}
poll();
</script></body></html>)HTML";

} // namespace webview
