"""Konsola web (HTTPS): tabele, osie czasu, przyciski rozłączenia.

Montowana w API pod /ui. Włącz HTTPS w data/config.json -> api.tls.enabled.
"""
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
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--bg);z-index:6}
header b{color:var(--acc);letter-spacing:.08em}
nav button{background:none;border:1px solid transparent;color:var(--dim);padding:4px 10px;cursor:pointer;border-radius:4px;font:inherit}
nav button.on{color:var(--fg);border-color:var(--bd);background:var(--panel)}
#key{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;width:160px;font:inherit}
main{padding:14px;max-width:1560px}
h3{color:var(--acc);margin:16px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:12px}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;text-align:left;vertical-align:top;white-space:pre-wrap}
th{color:var(--dim);font-weight:600;background:var(--bg);position:sticky;top:41px}
td.r{text-align:right}tr:hover td{background:var(--panel)}
form{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 14px;align-items:center}
input,select{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;font:inherit}
button.go{background:#1f6feb;border:0;color:#fff;padding:5px 12px;border-radius:4px;cursor:pointer;font:inherit}
button.ghost{background:var(--panel);border:1px solid var(--bd);color:var(--fg);padding:4px 10px;border-radius:4px;cursor:pointer;font:inherit}
button.danger{background:#8b1e1e;border:1px solid #b62324;color:#fff;padding:4px 8px;border-radius:4px;cursor:pointer;font:inherit}
button.icon{padding:2px 7px;font-size:12px}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}.dim{color:var(--dim)}
.kv{display:grid;grid-template-columns:250px 1fr;gap:2px 12px;margin:6px 0 12px}
.kv div:nth-child(odd){color:var(--dim)}
.actions{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}
/* timeline */
.tl{margin:8px 0 18px}
.axis{position:relative;height:18px;margin-left:168px;border-bottom:1px solid var(--bd)}
.axis span{position:absolute;transform:translateX(-50%);font-size:10px;color:var(--dim);white-space:nowrap;padding-bottom:2px;border-left:1px solid var(--bd);padding-left:3px}
.lane{display:grid;grid-template-columns:160px 1fr;gap:8px;align-items:center;margin:4px 0}
.lane .name{color:var(--dim);font-size:11px;text-align:right;padding-right:4px}
.track{position:relative;height:22px;background:#0d1117;border:1px solid var(--bd);border-radius:4px}
.bar{position:absolute;top:3px;bottom:3px;border-radius:3px;background:#1f6feb;overflow:hidden;font-size:10px;line-height:16px;color:#fff;padding:0 4px;white-space:nowrap;cursor:pointer;min-width:2px}
.bar.sess{background:#238636}.bar.sess.done{background:#2d5a35}
.bar.v4{background:#8957e5}.bar.v6,.bar.v6pd{background:#1f6feb}.bar.v6pd{background:#3b82f6}
.bar.band{background:#0ea5a5}
.bar.nat{background:var(--warn);color:#0f1115}.bar.active{background:#3fb950}
.legend{display:flex;gap:12px;color:var(--dim);font-size:11px;margin:4px 0 10px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
#toast{position:fixed;right:16px;bottom:16px;max-width:520px;background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:10px 14px;display:none;z-index:20;box-shadow:0 6px 24px #0008}
#toast pre{margin:6px 0 0;max-height:220px}
</style></head><body>
<header>
  <b>MPAGR</b>
  <nav>
    <button data-t="stats" class="on">stats</button>
    <button data-t="sessions">sessions</button>
    <button data-t="client">client</button>
    <button data-t="timeline">timeline</button>
    <button data-t="nat444">nat444</button>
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
<script>
const $ = (s, r=document) => r.querySelector(s);
const key = () => localStorage.getItem('mpagr_key') || '';
function save(){ localStorage.setItem('mpagr_key', $('#key').value.trim()); document.querySelector('nav button.on').click(); }
$('#key').value = key();

async function api(path, opts={}){
  opts.headers = Object.assign({'X-API-Key': key()}, opts.headers||{});
  const r = await fetch(path, opts);
  const txt = await r.text();
  let data; try { data = JSON.parse(txt); } catch(e){ data = {raw: txt}; }
  if(!r.ok) throw new Error(data.detail || data.error || ('HTTP '+r.status));
  return data;
}
const esc = v => (v===null||v===undefined) ? '' : String(v).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function toast(html, kind){ const t=$('#toast'); t.className = kind||''; t.innerHTML=html; t.style.display='block';
  clearTimeout(t._h); t._h = setTimeout(()=>{ t.style.display='none'; }, 8000); }

function render(data, el){
  if(data === null || data === undefined) return;
  if(data.kv) for(const b of data.kv){
    el.insertAdjacentHTML('beforeend', `<h3>${esc(b.title)}</h3><div class="kv">` +
      b.items.map(([k,v])=>`<div>${esc(k)}</div><div>${esc(v)}</div>`).join('') + `</div>`);
  }
  if(data.tables) for(const t of data.tables){
    el.insertAdjacentHTML('beforeend', `<h3>${esc(t.title)} — ${t.rows.length}</h3>`);
    if(!t.rows.length){ el.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); continue; }
    const al = t.align || {};
    el.insertAdjacentHTML('beforeend', `<table><thead><tr>` +
      t.columns.map(c=>`<th>${esc(c)}</th>`).join('') + `</tr></thead><tbody>` +
      t.rows.map(r=>`<tr>`+r.map((v,i)=>`<td class="${al[t.columns[i]]==='r'?'r':''}">${esc(v)}</td>`).join('')+`</tr>`).join('') +
      (t.footer ? `<tr class="dim">` + t.footer.map(v=>`<td>${esc(v)}</td>`).join('') + `</tr>` : '') +
      '</tbody></table>');
  }
  if(data.notes) for(const n of data.notes) el.insertAdjacentHTML('beforeend', `<p class="dim">${esc(n)}</p>`);
  if(data.error) el.insertAdjacentHTML('beforeend', `<pre class="err">${esc(data.error)}</pre>`);
}

// ------------------------------------------------------------ rozłączanie
async function terminate(payload, button){
  if(!confirm(`Rozłączyć: ${payload.field}=${payload.match} (${payload.method})?`)) return;
  if(button) button.disabled = true;
  try {
    const res = await api('/diag/terminate', {method:'POST', headers:{'content-type':'application/json'},
      body: JSON.stringify(payload)});
    const okCount = (res.results||[]).filter(r=>r.status==='ok').length;
    const errs = (res.results||[]).filter(r=>r.status!=='ok');
    toast(`<b>${res.method}:</b> ${okCount}/${res.count} OK` +
      (errs.length ? `<pre class="err">${esc(errs.map(e=>`${e.login} ${e.status}: ${e.error||e.reason||''}`).join('\n'))}</pre>` : ''),
      errs.length ? 'err' : '');
  } catch(err){ toast(`<span class="err">Błąd: ${esc(err.message)}</span>`); }
  finally { if(button) button.disabled = false; }
}
window.doTerm = (login, ip, method, btn) => terminate({field:'login', match:login, method:method, force:false}, btn);

// ------------------------------------------------------------ timeline
function timeline(data, el){
  const from = data.from_ts*1000, to = data.to_ts*1000, span = Math.max(1, to-from);
  const pct = t => Math.min(100, Math.max(0, ((t*1000)-from)/span*100));
  const fmt = ts => new Date(ts*1000).toLocaleString('pl-PL', {day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
  let html = `<h3>Timeline: ${esc(data.login||data.ident)} ${data.ip?('('+esc(data.ip)+')'):''} — ${data.days} dni, ${data.samples} próbek</h3>`;
  html += `<div class="legend"><span><i class="bar sess"></i>sesja</span><span><i class="bar v4"></i>IPv4</span>
    <span><i class="bar v6pd"></i>IPv6/PD</span><span><i class="bar nat"></i>NAT444</span>
    <span><i class="bar band"></i>prędkość</span></div>`;
  // osie: dzień + godziny
  const ticks = [];
  let cur = new Date(from); cur.setHours(0,0,0,0);
  while(cur.getTime() < to){
    if(cur.getTime() >= from) ticks.push(cur.getTime());
    cur = new Date(cur.getTime() + 86400000);
  }
  if(ticks.length > 14) ticks.length = 14;
  html += `<div class="axis">` + ticks.map(t=>`<span style="left:${pct(t/1000)}%">${new Date(t).toLocaleDateString('pl-PL',{day:'2-digit',month:'2-digit'})}</span>`).join('') + `</div>`;
  for(const lane of data.lanes){
    html += `<div class="lane"><div class="name">${esc(lane.label)}</div><div class="track">`;
    for(const bar of lane.bars){
      const left = pct(bar.from_ts), right = pct(bar.to_ts);
      const w = Math.max(0.4, right-left);
      const cls = `bar ${lane.css} ${bar.kind||''}`;
      html += `<div class="${cls}" style="left:${left}%;width:${w}%" title="${esc(bar.label)} | ${fmt(bar.from_ts)} → ${fmt(bar.to_ts)}" onclick="barInfo(this)" data-info="${esc(JSON.stringify({label:bar.label, from:fmt(bar.from_ts), to:fmt(bar.to_ts), meta:bar.meta||{}}))}">${esc(bar.label)}</div>`;
    }
    html += `</div></div>`;
  }
  el.insertAdjacentHTML('beforeend', `<div class="tl">${html}</div>`);
}
window.barInfo = el => { const d = JSON.parse(el.dataset.info);
  toast(`<b>${esc(d.label||'-')}</b><div class="dim">${esc(d.from)} → ${esc(d.to)}</div>
    <pre>${esc(JSON.stringify(d.meta,null,2))}</pre>`); };

// ------------------------------------------------------------ widoki
const COLS = [["username","login"],["pppoe_ip","ip"],["pppoe_ip6","ip6 /64"],["pppoe_ip6_dp","ip6 PD"],
  ["iface","iface"],["band","band"],["uptime","uptime"],["router","router"],["client_id","client_id"],["state","state"]];

const views = {
  stats: async el => { const d = await api('/diag/stats'); render(d, el); },

  sessions: async el => {
    el.innerHTML = `<form onsubmit="return runShow(event)">
      <select id="f"><option>login</option><option>ip</option><option>client</option><option>ip6</option>
      <option>pd</option><option>if</option><option>mac</option><option>band</option><option>state</option></select>
      <input id="m" placeholder="fraza (puste = wszystkie)" size="26">
      <input id="rw" placeholder="router" size="10">
      <button class="go">szukaj</button></form><div id="out"></div>`;
    runShow(null);
  },

  client: async el => {
    el.innerHTML = `<form onsubmit="return runClient(event)">
      <input id="id" placeholder="IP lub login" size="34" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:72px"></label>
      <label class="dim"><input id="raw" type="checkbox"> RAW z routera</label>
      <button class="go">pokaż</button></form><div id="out"></div><div id="act"></div>`;
  },

  timeline: async el => {
    el.innerHTML = `<form onsubmit="return runTimeline(event)">
      <input id="id" placeholder="IP lub login" size="34" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:72px"></label>
      <button class="go">rysuj</button></form><div id="out"></div>`;
  },

  nat444: async el => {
    el.innerHTML = `<form onsubmit="return runNat(event)">
      <input id="ip" placeholder="IP klienta (framed)" size="22" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:72px"></label>
      <label class="dim"><input id="act" type="checkbox"> tylko aktywne</label>
      <button class="go">szukaj</button></form><div id="out"></div>`;
  },

  terminate: async el => {
    el.innerHTML = `<form onsubmit="return runTerm(event)">
      <select id="f"><option>login</option><option>ip</option><option>client</option><option>mac</option></select>
      <input id="m" placeholder="fraza" size="30" required>
      <input id="rw" placeholder="router" size="10">
      <select id="mth"><option value="radius">RADIUS Disconnect</option><option value="ssh">SSH cut access-user</option></select>
      <label class="dim"><input id="fr" type="checkbox"> force (bulk)</label>
      <button class="danger">rozłącz</button></form><div id="out"></div>`;
  },

  log: async el => {
    const d = await api('/log?limit=300');
    el.innerHTML = `<h3>log (${d.lines.length})</h3><pre>${esc(d.lines.join('\n'))}</pre>`;
  }
};

window.runShow = async e => {
  if(e) e.preventDefault();
  const q = new URLSearchParams({field: $('#f').value, match: $('#m').value, limit: 500});
  if($('#rw').value.trim()) q.set('router', $('#rw').value.trim());
  const out = $('#out'); out.innerHTML = '<p class="dim">ładowanie…</p>';
  try {
    const d = await api('/diag/sessions?' + q);
    out.innerHTML = `<h3>sessions — ${d.count}</h3>`;
    if(!d.rows.length){ out.insertAdjacentHTML('beforeend', '<p class="dim">(brak danych)</p>'); return false; }
    let html = '<table><thead><tr>' + COLS.map(c=>`<th>${esc(c[1])}</th>`).join('') +
      '<th>akcje</th></tr></thead><tbody>';
    for(const r of d.rows){
      html += '<tr>' + COLS.map(([k])=>`<td>${esc(k==='uptime'?r.uptime_human:r[k])}</td>`).join('') +
        `<td><button class="danger icon" title="Disconnect RADIUS" onclick="doTerm('${esc(r.username)}','${esc(r.pppoe_ip)}','radius',this)">⏻</button>
         <button class="ghost icon" title="SSH cut access-user" onclick="doTerm('${esc(r.username)}','${esc(r.pppoe_ip)}','ssh',this)">✂</button></td></tr>`;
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
    out.innerHTML = '';
    if(d.notes && d.notes.length && !d.found)
      out.insertAdjacentHTML('beforeend', `<p class="warn">${esc(d.notes.join(' '))}</p>`);
    render(d, out);
    const s = d.session || {};
    const login = s.username || ident;
    $('#act').innerHTML = `<div class="actions">
      <button class="danger" onclick="doTerm('${esc(login)}','${esc(s.pppoe_ip||'')}','radius',this)">⏻ Disconnect (RADIUS)</button>
      <button class="ghost" onclick="doTerm('${esc(login)}','${esc(s.pppoe_ip||'')}','ssh',this)">✂ cut access-user (SSH)</button>
      <button class="ghost" onclick="gotoTimeline('${esc(login)}')">⏱ timeline</button>
      <button class="ghost" onclick="gotoNat('${esc(s.pppoe_ip||'')}')">NAT444</button></div>`;
  } catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runTimeline = async e => {
  e.preventDefault();
  const out = $('#out'); out.innerHTML = '<p class="dim">rysowanie…</p>';
  try {
    const d = await api('/diag/timeline/' + encodeURIComponent($('#id').value.trim()) + '?days=' + $('#d').value);
    out.innerHTML = '';
    timeline(d, out);
    if(d.sessions && d.sessions.length){
      render({tables:[{title:'Sesje RADIUS w oknie', columns:['start','stop','ip','session_id','cause','duration','rx','tx','nas'],
        rows:d.sessions.map(s=>[s.start,s.stop,s.ip,s.session_id,s.cause,s.duration,s.rx,s.tx,s.nas])}]}, out);
    }
  } catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.gotoTimeline = ident => { document.querySelector('[data-t=timeline]').click();
  setTimeout(()=>{ $('#id').value = ident; runTimeline(); }, 60); };
window.gotoNat = ip => { document.querySelector('[data-t=nat444]').click();
  setTimeout(()=>{ $('#ip').value = ip; runNat(); }, 60); };

window.runNat = async e => {
  if(e) e.preventDefault();
  const q = new URLSearchParams({days: $('#d').value, active_only: $('#act').checked});
  const out = $('#out'); out.innerHTML = '<p class="dim">ładowanie…</p>';
  try { const d = await api('/nat444?ip=' + encodeURIComponent($('#ip').value.trim()) + '&' + q);
        out.innerHTML=''; render(d, out); }
  catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false;
};

window.runTerm = async e => {
  e.preventDefault();
  const body = {field:$('#f').value, match:$('#m').value, method:$('#mth').value, force:$('#fr').checked};
  if($('#rw').value.trim()) body.router = $('#rw').value.trim();
  const out = $('#out'); out.innerHTML='';
  await terminate(body, e.submitter);
  return false;
};

document.querySelectorAll('nav button').forEach(b=>b.onclick=async()=>{
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');
  const el = $('#view'); el.innerHTML='';
  try { await views[b.dataset.t](el); } catch(err){ el.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
});
document.querySelector('nav button.on').click();
</script></body></html>
"""


def create_web_router(ctx) -> APIRouter:
    router = APIRouter()

    @router.get("/ui", response_class=HTMLResponse, include_in_schema=False)
    def ui():
        return PAGE

    return router