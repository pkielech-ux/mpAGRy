"""Konsola web (HTTPS) - wariant 2 z 2, te same dane co shell.

Montowane w API pod /ui. HTTPS: uvicorn + api.tls.{certfile,keyfile}
(w agr.start_api). Front: jeden plik HTML + fetch na /diag/*.
"""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

PAGE = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR console</title>
<style>
:root{--bg:#0f1115;--fg:#d7dbe0;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--err:#f85149;--warn:#d29922;--bd:#30363d}
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--fg)}
header{display:flex;gap:12px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--bg);z-index:5}
header b{color:var(--acc)}
nav button{background:none;border:1px solid transparent;color:var(--dim);padding:4px 10px;cursor:pointer;border-radius:4px;font:inherit}
nav button.on{color:var(--fg);border-color:var(--bd);background:#161b22}
#key{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;width:170px;font:inherit}
main{padding:14px;max-width:1500px}
h3{color:var(--acc);margin:18px 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.06em}
table{border-collapse:collapse;width:100%;margin:6px 0 14px;font-size:12px}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;text-align:left;vertical-align:top;white-space:pre-wrap}
th{color:var(--dim);font-weight:600;position:sticky;top:41px;background:var(--bg)}
tr:hover td{background:#161b22}
.kv{display:grid;grid-template-columns:260px 1fr;gap:2px 12px;margin:6px 0 14px}
.kv div:nth-child(odd){color:var(--dim)}
form{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 14px}
input,select,button{font:inherit}
input,select{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px}
button.go{background:#1f6feb;border:0;color:#fff;padding:5px 12px;border-radius:4px;cursor:pointer}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}
label{color:var(--dim)}
</style></head><body>
<header>
  <b>MPAGR</b>
  <nav>
    <button data-t="stats" class="on">stats</button>
    <button data-t="sessions">sessions</button>
    <button data-t="client">client</button>
    <button data-t="nat444">nat444</button>
    <button data-t="term">terminate</button>
    <button data-t="log">log</button>
  </nav>
  <span style="margin-left:auto">
    <input id="key" placeholder="X-API-Key" title="token z config api.token">
    <button class="go" onclick="save()">zapisz</button>
  </span>
</header>
<main id="view"></main>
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
  if(!r.ok) throw new Error((data.detail||data.error||r.status)+'');
  return data;
}
const esc = v => (v===null||v===undefined) ? '' : String(v).replace(/[&<>]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));

function render(data, el){
  if(data === null || data === undefined) return;
  if(data.kv) for(const b of data.kv){
    el.insertAdjacentHTML('beforeend', `<h3>${esc(b.title)}</h3><div class="kv">` +
      b.items.map(([k,v])=>`<div>${esc(k)}</div><div>${esc(v)}</div>`).join('') + `</div>`);
  }
  if(data.tables) for(const t of data.tables){
    el.insertAdjacentHTML('beforeend', `<h3>${esc(t.title)} — ${t.rows.length}</h3>`);
    if(!t.rows.length){ el.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); continue; }
    el.insertAdjacentHTML('beforeend', `<table><thead><tr>` +
      t.columns.map(c=>`<th>${esc(c)}</th>`).join('') + `</tr></thead><tbody>` +
      t.rows.map(r=>`<tr>`+r.map(v=>`<td>${esc(v)}</td>`).join('')+`</tr>`).join('') +
      '</tbody></table>');
  }
  if(data.results){ render({tables:[{title:'Wynik terminate', columns:['login','ip','router','method','status','error'], rows: data.results.map(r=>[r.login,r.ip,r.router,r.method,r.status,r.error||r.reason||''])}]}, el); }
  if(data.error) el.insertAdjacentHTML('beforeend', `<pre class="err">${esc(data.error)}</pre>`);
  if(data.status && !data.tables && !data.kv) el.insertAdjacentHTML('beforeend', `<pre>${esc(JSON.stringify(data,null,2))}</pre>`);
}

const views = {
  stats: async el => { el.innerHTML='<p>ładowanie…</p>'; el.innerHTML=''; render(await api('/diag/stats'), el); },
  sessions: async el => {
    el.innerHTML = `<form onsubmit="return runShow(event)">
      <select id="f"><option>login</option><option>ip</option><option>client</option><option>ip6</option><option>if</option><option>mac</option><option>band</option><option>state</option></select>
      <input id="m" placeholder="fraza (min. 3 znaki)" size="28">
      <input id="rw" placeholder="router (opcjonalnie)" size="12">
      <button class="go">szukaj</button></form><div id="out"></div>`;
  },
  client: async el => {
    el.innerHTML = `<form onsubmit="return runClient(event)">
      <input id="id" placeholder="IP lub login" size="34" required>
      <label>dni <input id="d" type="number" value="7" min="1" max="90" style="width:70px"></label>
      <label><input id="raw" type="checkbox"> dane z routera</label>
      <button class="go">pokaż</button></form><div id="out"></div>`;
  },
  nat444: async el => {
    el.innerHTML = `<form onsubmit="return runNat(event)">
      <input id="ip" placeholder="IP klienta (framed)" size="24" required>
      <label>dni <input id="d" type="number" value="7" min="1" max="90" style="width:70px"></label>
      <label><input id="act" type="checkbox"> tylko aktywne</label>
      <button class="go">szukaj</button></form><div id="out"></div>`;
  },
  term: async el => {
    el.innerHTML = `<form onsubmit="return runTerm(event)">
      <select id="f"><option>login</option><option>ip</option><option>client</option><option>mac</option></select>
      <input id="m" placeholder="fraza" size="30" required>
      <input id="rw" placeholder="router" size="12">
      <select id="mth"><option value="radius">RADIUS Disconnect</option><option value="router">SSH cut access-user</option></select>
      <label><input id="fr" type="checkbox"> force (bulk)</label>
      <button class="go">rozłącz</button></form><div id="out"></div>`;
  },
  log: async el => {
    el.innerHTML='<p>ładowanie…</p>';
    const d = await api('/log?limit=300');
    el.innerHTML = `<h3>log (${d.lines.length})</h3><pre>${esc(d.lines.join('\n'))}</pre>`;
  }
};

window.runShow = async e => { e.preventDefault();
  const q = new URLSearchParams({field:$('#f').value, match:$('#m').value, limit:500});
  if($('#rw').value.trim()) q.set('router', $('#rw').value.trim());
  const out=$('#out'); out.innerHTML=''; render(await api('/diag/sessions?'+q), out); return false; };
window.runClient = async e => { e.preventDefault();
  const q = new URLSearchParams({days:$('#d').value, include_raw:$('#raw').checked});
  const out=$('#out'); out.innerHTML=''; render(await api('/diag/client/'+encodeURIComponent($('#id').value.trim())+'?'+q), out); return false; };
window.runNat = async e => { e.preventDefault();
  const q = new URLSearchParams({days:$('#d').value, active_only:$('#act').checked});
  const out=$('#out'); out.innerHTML=''; render(await api('/nat444?ip='+encodeURIComponent($('#ip').value.trim())+'&'+q), out); return false; };
window.runTerm = async e => { e.preventDefault();
  const body = {field:$('#f').value, match:$('#m').value, method:$('#mth').value, force:$('#fr').checked};
  if($('#rw').value.trim()) body.router = $('#rw').value.trim();
  if(!confirm('Rozłączyć sesje pasujące do kryterium?')) return false;
  const out=$('#out'); out.innerHTML='';
  try { render(await api('/diag/terminate', {method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify(body)}), out); }
  catch(err){ out.innerHTML = `<pre class="err">${esc(err.message)}</pre>`; }
  return false; };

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

    @router.get("/", include_in_schema=False)
    def root():
        return {"service": "mpagr", "ui": "/ui", "docs": "/docs"}

    return router