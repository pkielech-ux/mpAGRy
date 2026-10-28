"""Konsola web (HTTPS): tabele, timeline z zoomem, akcje, przyciski rozłączenia."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

PAGE = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR console</title>
<style>
:root{--bg:#0f1115;--fg:#d7dbe0;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--err:#f85149;--warn:#d29922;--bd:#30363d;--panel:#161b22}
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--fg)}
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--bg);z-index:8}
header b{color:var(--acc);letter-spacing:.08em}
nav button{background:none;border:1px solid transparent;color:var(--dim);padding:4px 10px;cursor:pointer;border-radius:4px;font:inherit}
nav button.on{color:var(--fg);border-color:var(--bd);background:var(--panel)}
#key{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;width:150px;font:inherit}
main{padding:14px;max-width:1600px}
h3{color:var(--acc);margin:16px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:12px}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;text-align:left;vertical-align:top;white-space:pre-wrap}
th{color:var(--dim);font-weight:600;background:var(--bg)}
td.r,th.r{text-align:right}
tr.click{cursor:pointer}tr.click:hover td{background:var(--panel)}
form{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 14px;align-items:center}
input,select{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;font:inherit}
button.go{background:#1f6feb;border:0;color:#fff;padding:5px 12px;border-radius:4px;cursor:pointer;font:inherit}
button.ghost{background:var(--panel);border:1px solid var(--bd);color:var(--fg);padding:4px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.danger{background:#8b1e1e;border:1px solid #b62324;color:#fff;padding:4px 8px;border-radius:4px;cursor:pointer;font:inherit}
button.small{padding:2px 7px;font-size:12px}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}.dim{color:var(--dim)}
.kv{display:grid;grid-template-columns:250px 1fr;gap:2px 12px;margin:6px 0 12px}
.kv div:nth-child(odd){color:var(--dim)}
.actions{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}
.zoom{display:flex;gap:4px}.zoom button{padding:3px 9px}
.zoom button.on{background:#1f6feb;color:#fff;border-color:#1f6feb}
/* timeline */
.tl{margin:8px 0 6px;border:1px solid var(--bd);border-radius:6px;padding:8px;background:#0b0e13}
.axis{position:relative;height:20px;margin-left:170px;border-bottom:1px solid var(--bd)}
.axis span{position:absolute;top:0;transform:translateX(-50%);font-size:10px;color:var(--dim);white-space:nowrap;border-left:1px solid #30363d;padding-left:3px;height:14px}
.lane{display:grid;grid-template-columns:162px 1fr;gap:8px;align-items:center;margin:3px 0}
.lane .name{color:var(--dim);font-size:11px;text-align:right;padding-right:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.track{position:relative;height:24px;background:#0d1117;border:1px solid #21262d;border-radius:4px;overflow:hidden}
.track .grid{position:absolute;top:0;bottom:0;width:1px;background:#1b222b}
.track .now{position:absolute;top:0;bottom:0;width:1px;background:#f0883e}
.bar{position:absolute;top:3px;height:18px;border-radius:3px;background:#1f6feb;overflow:hidden;font-size:10px;line-height:18px;color:#fff;padding:0 4px;white-space:nowrap;cursor:pointer;min-width:3px;opacity:.95}
.bar.sess{background:#238636}.bar.sess.done{background:#2d5a35;color:#cfe8d4}
.bar.v4{background:#8957e5}.bar.v6{background:#1f6feb}.bar.v6pd{background:#2f81f7}
.bar.band{background:#0ea5a5}.bar.nat{background:#d29922;color:#0f1115}.bar.nat1n{background:#bf8700;color:#0f1115}
.bar.active{outline:1px solid #3fb950}
.legend{display:flex;gap:12px;color:var(--dim);font-size:11px;margin:6px 0 2px;flex-wrap:wrap}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
#toast{position:fixed;right:16px;bottom:16px;max-width:640px;background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:10px 14px;display:none;z-index:30;box-shadow:0 6px 24px #0008}
#toast pre{margin:6px 0 0;max-height:240px}
.modal{position:fixed;inset:0;background:#000a;display:none;z-index:40;padding:40px;overflow:auto}
.modal .box{background:var(--bg);border:1px solid var(--bd);border-radius:8px;max-width:1100px;margin:0 auto;padding:16px}
</style></head><body>
<header>
  <b>MPAGR</b>
  <nav>
    <button data-t="stats" class="on">stats</button>
    <button data-t="sessions">sessions</button>
    <button data-t="client">client</button>
    <button data-t="timeline">timeline</button>
    <button data-t="nat444">nat444</button>
    <button data-t="actions">actions</button>
    <button data-t="terminate">terminate</button>
    <button data-t="log">log</button>
  </nav>
  <span style="margin-left:auto">
    <input id="key" placeholder="X-API-Key">
    <button class="go" onclick="save()">zapisz</button>
  </span>
</header>
<main id="view"></main>
<div id="toast"></div>
<div class="modal" id="modal"><div class="box"><div id="modal-body"></div>
  <div style="margin-top:10px"><button class="ghost" onclick="closeModal()">zamknij</button></div></div></div>
<script>
const $ = (s, r=document) => r.querySelector(s);
const key = () => localStorage.getItem('mpagr_key') || '';
function save(){ localStorage.setItem('mpagr_key', $('#key').value.trim());
  document.querySelector('nav button.on').click(); }
$('#key').value = key();

async function api(path, opts={}){
  opts.headers = Object.assign({'X-API-Key': key()}, opts.headers||{});
  const r = await fetch(path, opts);
  const txt = await r.text();
  let data; try { data = JSON.parse(txt); } catch(e){ data = {raw: txt}; }
  if(!r.ok) throw new Error(data.detail || data.error || ('HTTP '+r.status));
  return data;
}
const esc = v => (v===null||v===undefined) ? '' : String(v)
  .replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function toast(html, kind){ const t=$('#toast'); t.className=kind||''; t.innerHTML=html;
  t.style.display='block'; clearTimeout(t._h); t._h=setTimeout(()=>t.style.display='none', 10000); }
function openModal(html){ $('#modal-body').innerHTML = html; $('#modal').style.display='block'; }
function closeModal(){ $('#modal').style.display='none'; }

function render(data, el){
  if(!data) return;
  if(data.kv) for(const b of data.kv){
    el.insertAdjacentHTML('beforeend', `<h3>${esc(b.title)}</h3><div class="kv">` +
      b.items.map(([k,v])=>`<div>${esc(k)}</div><div>${esc(v)}</div>`).join('') + `</div>`);
  }
  if(data.tables) for(const t of data.tables){
    el.insertAdjacentHTML('beforeend', `<h3>${esc(t.title)} — ${t.rows.length}</h3>`);
    if(!t.rows.length){ el.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); continue; }
    const al = t.align || {};
    el.insertAdjacentHTML('beforeend', `<table><thead><tr>` +
      t.columns.map(c=>`<th class="${al[c]==='r'?'r':''}">${esc(c)}</th>`).join('') + `</tr></thead><tbody>` +
      t.rows.map(r=>`<tr>`+r.map((v,i)=>`<td class="${al[t.columns[i]]==='r'?'r':''}">${esc(v)}</td>`).join('')+`</tr>`).join('') +
      (t.footer?`<tr class="dim">`+t.footer.map(v=>`<td>${esc(v)}</td>`).join('')+`</tr>`:'') +
      '</tbody></table>');
    if(t.note) el.insertAdjacentHTML('beforeend', `<p class="dim">${esc(t.note)}</p>`);
  }
  if(data.notes) for(const n of data.notes) el.insertAdjacentHTML('beforeend', `<p class="dim">${esc(n)}</p>`);
  if(data.error) el.insertAdjacentHTML('beforeend', `<pre class="err">${esc(data.error)}</pre>`);
}

/* ---------------- rozłączanie ---------------- */
async function terminate(payload, button){
  if(!confirm(`Rozłączyć: ${payload.field}=${payload.match} (${payload.method})?`)) return;
  if(button) button.disabled = true;
  try {
    const res = await api('/diag/terminate', {method:'POST',
      headers:{'content-type':'application/json'}, body: JSON.stringify(payload)});
    const rows = res.results || [];
    const okCount = rows.filter(r=>r.status==='ok').length;
    const bad = rows.filter(r=>r.status!=='ok');
    let html = `<b>${esc(res.method||payload.method)}:</b> ${okCount}/${res.count||rows.length} OK`;
    if(bad.length) html += `<pre class="err">${esc(bad.map(e=>`${e.login} ${e.status}: ${e.error||e.reason||''}`).join('\n'))}</pre>`;
    else if(rows.length) html += `<pre>${esc(rows.map(r=>`${r.login} @ ${r.ip} → ${r.status}${r.nas?(' nas='+r.nas):''}`).join('\n'))}</pre>`;
    if(res.error) html += `<pre class="warn">${esc(res.error)}</pre>`;
    toast(html, bad.length ? 'err' : '');
  } catch(err){ toast(`<span class="err">Błąd: ${esc(err.message)}</span>`, 'err'); }
  finally { if(button) button.disabled = false; }
}

/* ---------------- timeline ---------------- */
function axisTicks(from, to){
  const span = to - from, day = 86400000;
  let step = day;
  if(span <= day) step = 3600000;
  else if(span <= 3*day) step = 6*3600000;
  while(span/step > 16) step *= 2;
  const out = []; let t = new Date(from); t.setMinutes(0,0,0);
  while(t.getTime() <= to){ if(t.getTime() >= from) out.push(t.getTime()); t = new Date(t.getTime()+step); }
  return out;
}
function lbl(ts, span){
  const d = new Date(ts);
  return span <= 2*86400000
    ? d.toLocaleString('pl-PL',{hour:'2-digit',minute:'2-digit'})
    : d.toLocaleDateString('pl-PL',{day:'2-digit',month:'2-digit'});
}
function drawTimeline(data, el){
  const from = data.from_ts*1000, to = data.to_ts*1000, span = Math.max(1, to-from);
  const pct = ts => Math.min(100, Math.max(0, ((ts*1000)-from)/span*100));
  const full = ts => new Date(ts*1000).toLocaleString('pl-PL');
  const ticks = axisTicks(from, to);

  let html = `<div class="legend">
    <span><i class="bar sess"></i>sesja</span><span><i class="bar v4"></i>IPv4</span>
    <span><i class="bar v6"></i>IPv6 ND</span><span><i class="bar v6pd"></i>IPv6 PD</span>
    <span><i class="bar band"></i>prędkość</span><span><i class="bar nat"></i>NAT444</span>
    <span><i class="bar nat1n"></i>NAT 1:1/1:N</span></div>`;
  html += `<div class="axis">` + ticks.map(t=>`<span style="left:${pct(t/1000)}%">${lbl(t, span)}</span>`).join('') + `</div>`;
  for(const lane of data.lanes){
    if(!lane.bars.length){
      html += `<div class="lane"><div class="name">${esc(lane.label)}</div>
        <div class="track"><span class="dim" style="position:absolute;left:8px;top:4px;font-size:11px">brak danych</span></div></div>`;
      continue;
    }
    html += `<div class="lane"><div class="name">${esc(lane.label)}</div><div class="track">`;
    html += ticks.map(t=>`<div class="grid" style="left:${pct(t/1000)}%"></div>`).join('');
    html += `<div class="now" style="left:${pct(data.to_ts)}%" title="teraz"></div>`;
    for(const bar of lane.bars){
      const left = pct(bar.from_ts), right = pct(bar.to_ts);
      const w = Math.max(0.35, right - left);
      html += `<div class="bar ${lane.css} ${bar.kind||''}" style="left:${left}%;width:${w}%"
        data-info="${esc(JSON.stringify({lane:lane.label,label:bar.label,from:full(bar.from_ts),
          to:full(bar.to_ts),meta:bar.meta||{}}))}"
        title="${esc(bar.label)} | ${full(bar.from_ts)} → ${full(bar.to_ts)}">${w>6?esc(bar.label):''}</div>`;
    }
    html += `</div></div>`;
  }
  el.insertAdjacentHTML('beforeend', `<div class="tl">${html}</div>`);
  if(data.sessions && data.sessions.length){
    render({tables:[{title:'Sesje RADIUS w oknie',
      columns:['start','stop','ip','session_id','cause','duration','rx','tx','nas'],
      align:{duration:'r',rx:'r',tx:'r'},
      rows:data.sessions.map(s=>[s.start,s.stop,s.ip,s.session_id,s.cause,s.duration,s.rx,s.tx,s.nas])}]}, el);
  }
}

/* ---------------- widoki ---------------- */
const SESS_COLS = [["username","login"],["pppoe_ip","ip"],["pppoe_ip6","ip6 /64"],
  ["pppoe_ip6_dp","ip6 PD"],["iface","iface"],["band","band"],["uptime_human","uptime"],
  ["router","router"],["client_id","client_id"],["state","state"]];

function routerOptions(){
  return `<select id="rw"><option value="">(wszystkie)</option>` +
    (window._routers||[]).map(r=>`<option value="${esc(r.name)}">${esc(r.name)} (${esc(r.host)})</option>`).join('') +
    `</select>`;
}

const views = {
  stats: async el => render(await api('/diag/stats'), el),

  sessions: async el => {
    el.innerHTML = `<form onsubmit="return runShow(event)">
      <select id="f"><option>login</option><option>ip</option><option>client</option>
      <option>ip6</option><option>pd</option><option>if</option><option>mac</option>
      <option>band</option><option>state</option></select>
      <input id="m" placeholder="fraza (puste = wszystkie)" size="26">
      ${routerOptions()}<button class="go">szukaj</button></form><div id="out"></div>`;
    return runShow(null);
  },

  client: async el => {
    el.innerHTML = `<form onsubmit="return runClient(event)">
      <input id="id" placeholder="IP lub login" size="34" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>
      <label class="dim"><input id="raw" type="checkbox"> RAW z routera</label>
      <button class="go">pokaż</button></form><div id="out"></div><div id="act"></div>`;
  },

  timeline: async el => {
    el.innerHTML = `<form onsubmit="return runTimeline(event)">
      <input id="id" placeholder="IP lub login" size="32" required>
      <span class="zoom" id="zoom">
        <button type="button" data-d="1">1d</button>
        <button type="button" data-d="3">3d</button>
        <button type="button" data-d="7" class="on">7d</button>
        <button type="button" data-d="30">30d</button>
      </span>
      <input id="d" type="number" value="7" min="1" max="120" style="width:74px">
      <button class="go">rysuj</button></form><div id="out"></div>`;
  },

  nat444: async el => {
    el.innerHTML = `<form onsubmit="return runNat(event)">
      <input id="ip" placeholder="IP klienta (framed)" size="22" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>
      <label class="dim"><input id="act" type="checkbox"> tylko aktywne</label>
      <button class="go">szukaj</button></form><div id="out"></div>`;
  },

  actions: async el => {
    el.innerHTML = `<form onsubmit="return runActions(event)">
      <label class="dim">limit <input id="n" type="number" value="100" min="5" max="500" style="width:80px"></label>
      <button class="go">odśwież</button></form><div id="out"></div>`;
    return runActions();
  },

  terminate: async el => {
    el.innerHTML = `<form onsubmit="return runTerm(event)">
      <select id="f"><option>login</option><option>username</option><option>ip</option>
      <option>client</option><option>mac</option></select>
      <input id="m" placeholder="fraza" size="30" required>
      ${routerOptions()}
      <select id="mth"><option value="radius">RADIUS Disconnect</option>
      <option value="ssh">SSH cut access-user</option></select>
      <label class="dim"><input id="fr" type="checkbox"> force</label>
      <button class="danger">rozłącz</button></form><div id="out"></div>`;
  },

  log: async el => {
    const d = await api('/log?limit=300');
    el.innerHTML = `<h3>log (${d.lines.length})</h3><pre>${esc(d.lines.join('\n'))}</pre>`;
  }
};

/* ---------------- akcje widoków ---------------- */
window.runShow = async e => {
  if(e) e.preventDefault();
  const q = new URLSearchParams({field: $('#f').value, match: $('#m').value, limit: 500});
  const rw = $('#rw') ? $('#rw').value.trim() : '';
  if(rw) q.set('router', rw);
  const out = $('#out'); out.innerHTML = '<p class="dim">ładowanie…</p>';
  try {
    const d = await api('/diag/sessions?' + q);
    out.innerHTML = `<h3>sessions — ${d.count}</h3>`;
    if((d.notes||[]).length) out.insertAdjacentHTML('beforeend',
      (d.notes||[]).map(n=>`<p class="dim">${esc(n)}</p>`).join(''));
    if(!d.rows.length){ out.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); return false; }
    let html = '<table><thead><tr>' + SESS_COLS.map(c=>`<th>${esc(c[1])}</th>`).join('') +
      '<th>akcje</th></tr></thead><tbody>';
    for(const r of d.rows){
      html += '<tr>' + SESS_COLS.map(([k])=>`<td>${esc(r[k])}</td>`).join('') +
        `<td><button class="danger small" data-act="term" data-login="${esc(r.username)}"
           data-ip="${esc(r.pppoe_ip)}" data-method="radius" title="Disconnect RADIUS">⏻ RADIUS</button>
         <button class="ghost small" data-act="term" data-login="${esc(r.username)}"
           data-ip="${esc(r.pppoe_ip)}" data-method="ssh" title="cut access-user">✂ SSH</button>
         <button class="ghost small" data-act="client" data-ident="${esc(r.username)}">diagnostyka</button>
         <button class="ghost small" data-act="timeline" data-ident="${esc(r.username)}">timeline</button></td></tr>`;
    }
    out.insertAdjacentHTML('beforeend', html + '</tbody></table>');
  } catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runClient = async e => {
  e.preventDefault();
  const ident = $('#id').value.trim();
  const q = new URLSearchParams({days: $('#d').value, include_raw: $('#raw').checked});
  const out = $('#out'); out.innerHTML = '<p class="dim">ładowanie…</p>';
  try {
    const d = await api('/diag/client/' + encodeURIComponent(ident) + '?' + q);
    out.innerHTML = ''; render(d, out);
    const s = d.session || {};
    const login = s.username || ident;
    $('#act').innerHTML = `<div class="actions">
      <button class="danger" data-act="term" data-login="${esc(login)}" data-ip="${esc(s.pppoe_ip||'')}" data-method="radius">⏻ Disconnect (RADIUS)</button>
      <button class="ghost" data-act="term" data-login="${esc(login)}" data-ip="${esc(s.pppoe_ip||'')}" data-method="ssh">✂ cut access-user (SSH)</button>
      <button class="ghost" data-act="timeline" data-ident="${esc(login)}">⏱ timeline</button>
      <button class="ghost" data-act="nat444" data-ip="${esc(s.pppoe_ip||'')}">NAT444</button></div>`;
  } catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runTimeline = async e => {
  if(e) e.preventDefault();
  const out = $('#out'); out.innerHTML = '<p class="dim">rysowanie…</p>';
  try {
    const d = await api('/diag/timeline/' + encodeURIComponent($('#id').value.trim()) + '?days=' + $('#d').value);
    out.innerHTML = `<h3>Timeline: ${esc(d.login||d.ident)} ${d.ip?('('+esc(d.ip)+')'):''} — ${d.days} dni</h3>`;
    drawTimeline(d, out);
    for(const n of d.notes||[]) out.insertAdjacentHTML('beforeend', `<p class="dim">${esc(n)}</p>`);
  } catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runNat = async e => {
  if(e) e.preventDefault();
  const q = new URLSearchParams({days: $('#d').value, active_only: $('#act').checked});
  const out = $('#out'); out.innerHTML = '<p class="dim">ładowanie…</p>';
  try { const d = await api('/nat444?ip=' + encodeURIComponent($('#ip').value.trim()) + '&' + q);
        out.innerHTML=''; render(d, out); }
  catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runActions = async e => {
  if(e) e.preventDefault();
  const out = $('#out'); out.innerHTML = '<p class="dim">ładowanie…</p>';
  try {
    const d = await api('/actions?limit=' + ($('#n') ? $('#n').value : 100));
    out.innerHTML = `<h3>actions — ${d.actions.length}</h3>`;
    if(!d.actions.length){ out.insertAdjacentHTML('beforeend','<p class="dim">(brak akcji)</p>'); return false; }
    let html = `<table><thead><tr><th>czas</th><th>id</th><th>kind</th><th>login</th><th>ip</th>
      <th>metoda</th><th>status</th><th class="r">ms</th><th>nas</th><th>błąd</th></tr></thead><tbody>`;
    for(const a of d.actions){
      const t = a.ts ? new Date(a.ts*1000).toLocaleString('pl-PL') : '-';
      html += `<tr class="click" data-act="action" data-id="${esc(a.id)}">
        <td>${esc(t)}</td><td>${esc(a.id)}</td><td>${esc(a.kind)}</td><td>${esc(a.username||a.login)}</td>
        <td>${esc(a.ip)}</td><td>${esc(a.method||'-')}</td>
        <td class="${a.status==='ok'?'ok':(a.status==='error'?'err':'warn')}">${esc(a.status)}</td>
        <td class="r">${esc(a.duration_ms)}</td><td>${esc(a.nas||'-')}</td>
        <td>${esc(a.error||a.reason||'')}</td></tr>`;
    }
    out.insertAdjacentHTML('beforeend', html + '</tbody></table>');
  } catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runTerm = async e => {
  e.preventDefault();
  const body = {field:$('#f').value, match:$('#m').value, method:$('#mth').value,
                force:$('#fr').checked};
  const rw = $('#rw') ? $('#rw').value.trim() : '';
  if(rw) body.router = rw;
  const out = $('#out'); out.innerHTML = '';
  await terminate(body, e.submitter);
  try { const d = await api('/diag/sessions?field=' + encodeURIComponent(body.field) +
      '&match=' + encodeURIComponent(body.match) + '&limit=20');
    render({tables:[{title:'Po rozłączeniu (cache)', columns:['login','ip','router','state'],
      rows:d.rows.map(r=>[r.username,r.pppoe_ip,r.router,r.state])}]}, out);
  } catch(_){ }
  return false;
};

window.gotoTimeline = ident => { document.querySelector('[data-t=timeline]').click();
  setTimeout(()=>{ $('#id').value = ident; runTimeline(); }, 60); };
window.gotoNat = ip => { document.querySelector('[data-t=nat444]').click();
  setTimeout(()=>{ $('#ip').value = ip; runNat(); }, 60); };

/* ---------------- delegacja zdarzeń ---------------- */
document.addEventListener('click', async ev => {
  const zoom = ev.target.closest('#zoom button');
  if(zoom){ document.querySelectorAll('#zoom button').forEach(b=>b.classList.remove('on'));
    zoom.classList.add('on'); $('#d').value = zoom.dataset.d; runTimeline(); return; }

  const bar = ev.target.closest('.bar');
  if(bar){ const info = JSON.parse(bar.dataset.info);
    openModal(`<h3>${esc(info.lane)} — ${esc(info.label||'-')}</h3>
      <div class="kv"><div>od</div><div>${esc(info.from)}</div>
      <div>do</div><div>${esc(info.to)}</div></div>
      <pre>${esc(JSON.stringify(info.meta,null,2))}</pre>`); return; }

  const el = ev.target.closest('[data-act]');
  if(!el) return;
  const act = el.dataset.act;
  if(act === 'term'){
    await terminate({field:'login', match:el.dataset.login, method:el.dataset.method, force:false},
                    el.tagName === 'BUTTON' ? el : null);
  } else if(act === 'client'){
    document.querySelector('[data-t=client]').click();
    setTimeout(()=>{ $('#id').value = el.dataset.ident; runClient(new Event('submit')); }, 60);
  } else if(act === 'timeline'){
    gotoTimeline(el.dataset.ident);
  } else if(act === 'nat444'){
    gotoNat(el.dataset.ip);
  } else if(act === 'action'){
    try {
      const d = await api('/actions/' + encodeURIComponent(el.dataset.id));
      const box = document.createElement('div'); render(d, box);
      openModal(box.innerHTML);
    } catch(err){ toast(`<span class="err">${esc(err.message)}</span>`, 'err'); }
  }
});

/* ---------------- start ---------------- */
(async () => {
  try { window._routers = (await api('/config/routers')).routers; } catch(_){ window._routers = []; }
  document.querySelectorAll('nav button').forEach(b=>b.onclick=async()=>{
    document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on'));
    b.classList.add('on');
    const el = $('#view'); el.innerHTML='';
    try { await views[b.dataset.t](el); }
    catch(err){ el.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  });
  document.querySelector('nav button.on').click();
})();
</script></body></html>
"""


def create_web_router(ctx) -> APIRouter:
    router = APIRouter()

    @router.get("/ui", response_class=HTMLResponse, include_in_schema=False)
    def ui():
        return PAGE

    return router