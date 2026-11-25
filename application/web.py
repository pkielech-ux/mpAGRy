"""Konsola web MPAGR: logowanie, pasek statusu (cache/jobs), wykresy, bulk terminate."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

PAGE = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR console</title>
<style>
#bulk-progress{position:sticky;top:48px;z-index:7}
tr.hot td{background:#0d2a17;color:#7ee787}
.bulk-bar{height:18px;background:#21262d;border-radius:5px;overflow:hidden;margin:8px 0}
.bulk-fill{height:100%;background:#238636;transition:width .3s}
:root{--bg:#0f1115;--fg:#d7dbe0;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--err:#f85149;--warn:#d29922;--bd:#30363d;--panel:#161b22}
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--fg)}
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);
  position:sticky;top:0;background:var(--bg);z-index:8;flex-wrap:wrap}
header b{color:var(--acc);letter-spacing:.08em;font-size:14px}
nav{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
nav button{background:var(--panel);border:1px solid var(--bd);color:var(--dim);
  padding:6px 14px;cursor:pointer;border-radius:999px;font:inherit;line-height:1;
  transition:color .15s,border-color .15s,background .15s}
nav button:hover{color:var(--fg);border-color:var(--acc)}
nav button.on{color:#fff;background:#1f6feb;border-color:#1f6feb;font-weight:600}
input,select{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;font:inherit}
main{padding:14px;max-width:1680px}
h3{color:var(--acc);margin:14px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:12px}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;text-align:left;vertical-align:top;white-space:pre-wrap}
th{color:var(--dim);font-weight:600}td.r,th.r{text-align:right}td.c,th.c{text-align:center}
tr.click{cursor:pointer}tr.click:hover td,tr:hover td{background:var(--panel)}
form{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 12px;align-items:center}
button.go{background:#1f6feb;border:0;color:#fff;padding:5px 12px;border-radius:4px;cursor:pointer;font:inherit}
button.ghost{background:var(--panel);border:1px solid var(--bd);color:var(--fg);padding:3px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.danger{background:#8b1e1e;border:1px solid #b62324;color:#fff;padding:3px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.icon{display:inline-flex;align-items:center;justify-content:center;width:26px;height:24px;padding:0;border-radius:4px;border:1px solid var(--bd);background:var(--panel);color:var(--fg);cursor:pointer}
button.icon:hover{border-color:var(--acc);color:var(--acc)}
button.icon.r:hover{border-color:var(--err);color:var(--err)}
button.icon.s:hover{border-color:var(--warn);color:var(--warn)}
button:disabled{opacity:.45;cursor:not-allowed}
button.ghost.sel{background:#1f6feb;border-color:#1f6feb;color:#fff}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px;max-height:340px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}.dim{color:var(--dim)}
.kv{display:grid;grid-template-columns:250px 1fr;gap:2px 12px;margin:6px 0 12px}
.kv div:nth-child(odd){color:var(--dim)}
.acts{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0;align-items:center}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:12px}
.card{border:1px solid var(--bd);border-radius:6px;padding:10px;background:#0b0e13}
.chart .row{display:grid;grid-template-columns:minmax(140px,240px) minmax(80px,1fr) 100px;gap:10px;align-items:center;margin:5px 0;font-size:12px}
.chart .traffic{grid-column:1/-1}
.traffic-row{display:grid;grid-template-columns:minmax(220px,34%) minmax(100px,1fr) 110px;gap:12px;align-items:center;margin:7px 0}
.traffic-label{overflow-wrap:anywhere;color:var(--fg)}
.traffic-label span{display:block;color:var(--dim);font-size:10px}
.traffic-track{background:#161b22;border-radius:4px;min-width:80px}
.traffic-bar{height:16px;background:#58a6ff;border-radius:4px;min-width:2px}
.traffic-bar.p{background:#8957e5}
.traffic-value{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.chart .bar{background:#1f6feb;height:12px;border-radius:3px;min-width:2px}
.chart .bar.g{background:#238636}.chart .bar.y{background:#d29922}.chart .bar.p{background:#8957e5}
.chart .lbl{color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chart .val{text-align:right;white-space:nowrap}
.log-results{white-space:pre-wrap;overflow-wrap:anywhere;max-height:65vh}
@media(max-width:800px){.traffic-row{grid-template-columns:minmax(130px,40%) minmax(60px,1fr) 85px;gap:6px}}
.tl{margin:8px 0;border:1px solid var(--bd);border-radius:6px;padding:8px;background:#0b0e13}
.axis{position:relative;height:20px;margin-left:170px;border-bottom:1px solid var(--bd)}
.axis span{position:absolute;top:0;font-size:10px;color:var(--dim);white-space:nowrap;border-left:1px solid #30363d;padding-left:3px}
.lane{display:grid;grid-template-columns:162px 1fr;gap:8px;align-items:center;margin:3px 0}
.name{color:var(--dim);font-size:11px;text-align:right;padding-right:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.track{position:relative;height:24px;background:#0d1117;border:1px solid #21262d;border-radius:4px;overflow:hidden}
.grid{position:absolute;top:0;bottom:0;width:1px;background:#1b222b}
.now{position:absolute;top:0;bottom:0;width:1px;background:#f0883e}
.bar2{position:absolute;top:3px;height:18px;border-radius:3px;background:#1f6feb;overflow:hidden;font-size:10px;line-height:18px;color:#fff;padding:0 4px;white-space:nowrap;cursor:pointer;min-width:2px}
.bar2.sess{background:#238636}.bar2.sess.done{background:#2d5a35}
.bar2.v4{background:#8957e5}.bar2.v6{background:#1f6feb}.bar2.v6pd{background:#2f81f7}
.bar2.band{background:#0ea5a5}.bar2.nat,.bar2.nat1n{background:#d29922;color:#0f1115}.bar2.active{outline:1px solid #3fb950}
.legend{display:flex;gap:12px;color:var(--dim);font-size:11px;margin:6px 0;flex-wrap:wrap}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
#toast{position:fixed;right:16px;bottom:16px;max-width:660px;background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:10px 14px;display:none;z-index:30;box-shadow:0 6px 24px #0008}
.modal{position:fixed;inset:0;background:#000a;display:none;z-index:40;padding:32px;overflow:auto}
.modal .box{background:var(--bg);border:1px solid var(--bd);border-radius:8px;max-width:1150px;margin:0 auto;padding:16px}
#login{position:fixed;inset:0;background:#0b0e13;display:none;z-index:50;align-items:center;justify-content:center}
#login .card{min-width:340px}
#login h2{margin:0 0 12px;color:var(--acc);font-size:15px}
#login input{width:100%;margin-bottom:8px}
.status{color:var(--dim);font-size:11px;display:flex;gap:10px;align-items:center}
.status b{color:var(--fg);font-weight:600}

/* fix-web-login-v2 */
#login{display:flex}
#login.hidden{display:none}

/* v25: wykresy - login nie rozpycha ukladu */
.grid2{grid-template-columns:repeat(auto-fit,minmax(520px,1fr))}
.chart .row{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(70px,2.3fr) 112px;
  gap:8px;align-items:center;margin:3px 0;font-size:11px}
.chart .lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%}
.chart .val{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}
@media (max-width:760px){
  .grid2{grid-template-columns:1fr}
  .chart .row{grid-template-columns:minmax(0,1.2fr) 1.4fr 92px}
}
/* --- stats: donut + lista interfejsow + top rx/tx --- */
.donut-wrap{display:flex;gap:16px;align-items:center}
.donut-wrap svg{flex:0 0 140px}
.donut-wrap .dnum{fill:var(--fg);font-size:24px;font-weight:700}
.donut-wrap .dsub{fill:var(--dim);font-size:11px}
.legend2{display:flex;flex-direction:column;gap:3px;font-size:12px;
  max-height:190px;overflow:auto;flex:1;min-width:0}
.legend2 .lg{display:grid;grid-template-columns:10px minmax(0,1fr) auto 46px;
  gap:8px;align-items:center}
.legend2 .lg i{width:10px;height:10px;border-radius:3px}
.legend2 .nm{color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.legend2 .vv{font-weight:600}
.legend2 .pc{color:var(--dim);text-align:right}

.trow{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr) 84px;
  gap:8px;align-items:center;margin:2px 0}
.tname{display:flex;flex-direction:column;min-width:0}
.tlogin{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px}
.tip{color:var(--dim);font-size:10px}
.tbar{background:#0d1117;border-radius:3px;height:12px;overflow:hidden}
.tbar i{display:block;height:12px;background:#1f6feb;border-radius:3px}
.tbar i.p{background:#8957e5}
.tval{text-align:right;font-size:12px}

.igroup{margin:10px 0 16px}
.ihdr{display:flex;gap:10px;align-items:center;font-size:12px;margin-bottom:5px}
.ihdr b{color:var(--acc);font-size:13px}
.ilist{display:flex;flex-direction:column;gap:2px}
.irow{display:grid;grid-template-columns:minmax(180px,320px) minmax(0,1fr) 56px;
  gap:10px;align-items:center;font-size:12px}
.irow.ifhidden{display:none}
.iname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ibar{height:11px;background:#0d1117;border-radius:3px;overflow:hidden}
.ibar i{display:block;height:11px;background:#0f766e;border-radius:3px}
.icount{text-align:right;font-weight:600}
button.tiny{padding:2px 9px;font-size:11px}
.donut-wrap{display:flex;gap:16px;align-items:center}
.donut-wrap svg{flex:0 0 140px}
.donut-wrap .dnum{fill:var(--fg);font-size:24px;font-weight:700}
.donut-wrap .dsub{fill:var(--dim);font-size:11px}
.legend2{display:flex;flex-direction:column;gap:3px;font-size:12px;
  max-height:190px;overflow:auto;flex:1;min-width:0}
.legend2 .lg{display:grid;grid-template-columns:10px minmax(0,1fr) auto 46px;
  gap:8px;align-items:center}
.legend2 .lg i{width:10px;height:10px;border-radius:3px}
.legend2 .nm{color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.legend2 .vv{font-weight:600}
.legend2 .pc{color:var(--dim);text-align:right}
.trow{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr) 84px;
  gap:8px;align-items:center;margin:2px 0}
.tname{display:flex;flex-direction:column;min-width:0}
.tlogin{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px}
.tip{color:var(--dim);font-size:10px}
.tbar{background:#0d1117;border-radius:3px;height:12px;overflow:hidden}
.tbar i{display:block;height:12px;background:#1f6feb;border-radius:3px}
.tbar i.p{background:#8957e5}
.tval{text-align:right;font-size:12px}
.igroup{margin:10px 0 16px}
.ihdr{display:flex;gap:10px;align-items:center;font-size:12px;margin-bottom:5px}
.ihdr b{color:var(--acc);font-size:13px}
.ilist{display:flex;flex-direction:column;gap:2px}
.irow{display:grid;grid-template-columns:minmax(180px,320px) minmax(0,1fr) 56px;
  gap:10px;align-items:center;font-size:12px}
.irow.ifhidden{display:none}
.iname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ibar{height:11px;background:#0d1117;border-radius:3px;overflow:hidden}
.ibar i{display:block;height:11px;background:#0f766e;border-radius:3px}
.icount{text-align:right;font-weight:600}
button.tiny{padding:2px 9px;font-size:11px}
</style></head><body>
<header>
  <b>MPAGR</b>
  <nav id="nav">
    <button data-t="stats" class="on">stats</button><button data-t="sessions">sessions</button>
    <button data-t="client">client</button><button data-t="timeline">timeline</button>
    <button data-t="nat444">nat444</button><button data-t="actions">actions</button>
    <button data-t="terminate">terminate</button><button data-t="logs">logs</button>
    
  </nav>
  <button class="ghost" id="btn-refresh" title="wymus odczyt z routerow">odśwież cache</button>
  <span class="status" id="hdr-status"></span>
  <span style="margin-left:auto;display:flex;gap:8px;align-items:center">
    <span class="status" id="who"></span>
    <button class="ghost" id="logout" title="wyloguj">wyloguj</button>
  </span>
</header>
<main id="view"></main><div id="toast"></div>
<div class="modal" id="modal"><div class="box"><div id="mbody"></div>
<div style="margin-top:10px"><button class="ghost" onclick="closeModal()">zamknij</button></div></div></div>
<div id="login"><div class="card"><h2>MPAGR — logowanie</h2>
<form id="login-form"><input id="lu" placeholder="użytkownik" autocomplete="username">
<input id="lp" type="password" placeholder="hasło" autocomplete="current-password">
<button class="go" style="width:100%">zaloguj</button>
<div id="lerr" class="err" style="margin-top:8px"></div></form>
<div class="dim" style="margin-top:8px;font-size:11px">konto systemowe Linux (PAM) lub admin lokalny</div>
</div></div>
<script>

const GRAFANA={base:'/grafana', dash:'d-solo/mpagr-pppoe/mpagr-e28094-pppoe-per-login',
               panel:'panel-8', ds:'', ranges:['1h','6h','12h','24h','2d','7d'], def:'24h'};

function grafanaUrl(login,range){
  const q=new URLSearchParams({from:'now-'+(range||GRAFANA.def),to:'now',
    timezone:'browser',refresh:'30s',orgId:'1','var-login':login,panelId:GRAFANA.panel});
  if(GRAFANA.ds) q.set('var-DS',GRAFANA.ds);
  return GRAFANA.base+'/'+GRAFANA.dash+'?'+q.toString();
}

function loadGrafana(login){
  const box=$('#gr'); if(!box) return;
  const range=window._grRange||GRAFANA.def;
  const tabs=GRAFANA.ranges.map(r=>'<button class="ghost'+(r===range?' sel':'')+
    '" data-gr="'+r+'">'+r+'</button>').join('');
  box.innerHTML='<div class="acts"><span class="dim">Grafana:</span>'+tabs+'</div>'+
    '<iframe src="'+esc(grafanaUrl(login,range))+'" loading="lazy" '+
    'style="width:100%;height:280px;border:1px solid var(--bd);border-radius:6px;background:#0d1117"></iframe>';
  box.querySelectorAll('[data-gr]').forEach(b=>b.onclick=function(){
    window._grRange=b.dataset.gr; loadGrafana(login);});
}

const $=(s,r=document)=>(r||document).querySelector(s);
const esc=v=>(v===null||v===undefined)?'':String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const ICON={
  radius:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v9"/><path d="M6.6 6.6a8 8 0 1 0 10.8 0"/></svg>',
  ssh:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M20 4 8.1 15.9M14.5 14.5 20 20M8.1 8.1 12 12"/></svg>',
  diag:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  telnet:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 5h16v12H4z"/><path d="m7 21 3-4M17 21l-3-4"/><path d="m8 10 2 2-2 2M13 14h3"/></svg>',
  time:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>'
};

/* ---------------- HTTP ---------------- */
async function api(path,opts){
  opts=opts||{};
  opts.headers=Object.assign({},opts.headers||{});
  const r=await fetch(path,opts);
  const txt=await r.text();
  let d; try{d=JSON.parse(txt);}catch(e){d={raw:txt};}
  if(r.status===401 && !path.startsWith('/ui/login')){ showLogin(); throw new Error('wymagane logowanie'); }
  if(!r.ok) throw new Error(d.detail||d.error||('HTTP '+r.status));
  return d;
}
function toast(html,kind){const t=$('#toast');t.className=kind||'';t.innerHTML=html;t.style.display='block';
  if(t._h) clearTimeout(t._h); t._h=setTimeout(()=>{t.style.display='none';},12000);}
function openModal(html){$('#mbody').innerHTML=html;$('#modal').style.display='block';}
function closeModal(){$('#modal').style.display='none';}
function flatten(obj,prefix){const out=[];
  for(const k of Object.keys(obj||{})){const v=obj[k];const n=prefix?prefix+'.'+k:k;
    if(v&&typeof v==='object'&&!Array.isArray(v)) out.push(...flatten(v,n));
    else if(Array.isArray(v)) out.push([n,v.join(', ')]);
    else out.push([n,v===null?'':v]);}
  return out;}

function render(data,el){
  if(!data) return;
  if(data.summary){const s=data.summary;
    el.insertAdjacentHTML('beforeend','<h3>Podsumowanie okna</h3><div class="kv">'+
      Object.keys(s).map(k=>`<div>${esc(k)}</div><div>${esc(s[k])}</div>`).join('')+'</div>');}
  (data.kv||[]).forEach(b=>el.insertAdjacentHTML('beforeend',
    `<h3>${esc(b.title)}</h3><div class="kv">`+
    (b.items||[]).map(p=>`<div>${esc(p[0])}</div><div>${esc(p[1])}</div>`).join('')+'</div>'));
  (data.tables||[]).forEach(t=>{
    const rows=t.rows||[]; const al=t.align||{};
    el.insertAdjacentHTML('beforeend',`<h3>${esc(t.title)} — ${rows.length}</h3>`);
    if(!rows.length){el.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>');return;}
    el.insertAdjacentHTML('beforeend','<table><thead><tr>'+
      t.columns.map(c=>`<th class="${al[c]==='r'?'r':(al[c]==='c'?'c':'')}">${esc(c)}</th>`).join('')+
      '</tr></thead><tbody>'+
          rows.map(r=>{
        const hot = r.some(v=>v===true||v==='YES'||String(v).toUpperCase()==='ACTIVE');
        return `<tr class="${hot?'hot':''}">`+
          r.map((v,i)=>{const a=al[t.columns[i]];
            return `<td class="${a==='r'?'r':(a==='c'?'c':'')}">${esc(v)}</td>`;}).join('')+
          '</tr>';
      }).join('')+
      (t.footer?'<tr class="dim">'+t.footer.map(v=>`<td>${esc(v)}</td>`).join('')+'</tr>':'')+
      '</tbody></table>');
    if(t.note) el.insertAdjacentHTML('beforeend',`<p class="dim">${esc(t.note)}</p>`);});
  (data.notes||[]).forEach(n=>el.insertAdjacentHTML('beforeend',`<p class="dim">${esc(n)}</p>`));
  if(data.error) el.insertAdjacentHTML('beforeend',`<pre class="err">${esc(data.error)}</pre>`);
}

/* ---------------- wykresy ---------------- */
function chartBars(title,rows,iLabel,iValue,cls){
  const values=rows.map(r=>parseFloat(r[iValue])||0);
  const max=Math.max.apply(null,[1].concat(values));
  let html='<div class="card chart"><h3 style="margin-top:0">'+esc(title)+'</h3>';
  rows.slice(0,12).forEach(r=>{
    const value=parseFloat(r[iValue])||0;
    const pct=Math.max(1,Math.round(value/max*100));
    html+='<div class="row"><div class="lbl" title="'+esc(r[iLabel])+'">'+
      esc(r[iLabel])+'</div><div><div class="bar '+(cls||'')+
      '" style="width:'+pct+'%"></div></div><div class="val">'+
      esc(r[iValue])+'</div></div>';
  });
  return html+'</div>';
}

/* Top RX/TX: szerokie wykresy; pelny login oraz IP w opisie. */
function chartTraffic(title,rows,valueIndex,colorClass){
  const values=rows.map(r=>parseFloat(r[valueIndex])||0);
  const maximum=Math.max.apply(null,[1].concat(values));
  let html='<div class="card chart traffic"><h3 style="margin-top:0">'+
    esc(title)+'</h3>';
  if(!rows.length){
    return html+'<p class="dim">brak danych</p></div>';
  }
  rows.slice(0,10).forEach(row=>{
    const login=String(row[0]||'-');
    const ip=String(row[1]||'-');
    const value=String(row[valueIndex]||'0 B');
    const number=parseFloat(value)||0;
    const percent=Math.max(1,Math.round(number/maximum*100));
    html+='<div class="traffic-row"><div class="traffic-label" title="'+
      esc(login)+'">'+esc(login)+'<span>'+esc(ip)+'</span></div>'+
      '<div class="traffic-track"><div class="traffic-bar '+(colorClass||'')+
      '" style="width:'+percent+'%"></div></div>'+
      '<div class="traffic-value">'+esc(value)+'</div></div>';
  });
  return html+'</div>';
}


/* Akcje 24 h - czytelna lista godzin z liczba akcji (ok/err) */
function chartActions(actions){
  const now=Date.now();
  const buckets=[];
  const index={};
  for(let i=23;i>=0;i--){
    const d=new Date(now-i*3600000);
    const key=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')
      +'T'+String(d.getHours()).padStart(2,'0');
    const b={key,label:String(d.getHours()).padStart(2,'0')+':00',count:0,ok:0,err:0};
    buckets.push(b); index[key]=b;
  }
  (actions||[]).forEach(a=>{
    if(!a.ts) return;
    const d=new Date(a.ts*1000);
    const key=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')
      +'T'+String(d.getHours()).padStart(2,'0');
    const b=index[key]; if(!b) return;
    b.count++; if(a.status==='ok') b.ok++; else b.err++;
  });
  const total=buckets.reduce((s,b)=>s+b.count,0);
  const shown=buckets.filter(b=>b.count>0);
  const max=Math.max.apply(null,[1].concat(shown.map(b=>b.count)));
  let html=`<div class="card chart"><h3 style="margin-top:0">Akcje — 24 h `+
    `<span class="dim">(razem ${total}, błędów ${buckets.reduce((s,b)=>s+b.err,0)})</span></h3>`;
  if(!shown.length){ html+='<p class="dim">brak akcji w ostatnich 24 h</p>'; }
  shown.forEach(b=>{
    const w=Math.max(2,Math.round(b.count/max*100));
    html+=`<div class="row"><div class="lbl">${esc(b.label)}</div>`+
      `<div><div class="bar ${b.err?'y':'g'}" style="width:${w}%"></div></div>`+
      `<div class="val">${b.count} <span class="dim">(${b.ok}/${b.err})</span></div></div>`;});
  return html+'</div>';
}


function parseBytes(txt){
  if(txt===null||txt===undefined) return 0;
  const m=String(txt).trim().match(/^([\d.,]+)\s*(B|KiB|MiB|GiB|TiB|PiB)?/i);
  if(!m) return 0;
  const v=parseFloat(m[1].replace(',','.'))||0;
  const u=(m[2]||'B').toLowerCase();
  const mult={b:1,kib:1024,mib:1024**2,gib:1024**3,tib:1024**4,pib:1024**5}[u]||1;
  return v*mult;
}
function fmtBytes(v){
  const u=['B','KiB','MiB','GiB','TiB','PiB']; let i=0; v=Number(v)||0;
  while(v>=1024 && i<u.length-1){ v/=1024; i++; }
  return (i? v.toFixed(1):v.toFixed(0))+' '+u[i];
}
function shortLogin(l, n){
  const s=String(l||''); n=n||26;
  if(s.length<=n) return s;
  return s.slice(0, n-1)+'…';
}
const DONUT_COLORS=['#1f6feb','#238636','#8957e5','#d29922','#0ea5a5',
                    '#db6d28','#a371f7','#3fb950','#f85149','#58a6ff',
                    '#bc8cff','#e3b341'];

function chartDonut(title, items){
  const data=(items||[]).map(x=>({label:String(x[0]??''), value:Number(x[1])||0}))
    .filter(x=>x.value>0).sort((a,b)=>b.value-a.value);
  const total=data.reduce((s,x)=>s+x.value,0);
  const R=54, C=2*Math.PI*R;
  let off=0, arcs='';
  data.forEach((x,i)=>{
    const len=(x.value/(total||1))*C;
    arcs+=`<circle r="${R}" cx="70" cy="70" fill="none"
      stroke="${DONUT_COLORS[i%DONUT_COLORS.length]}" stroke-width="22"
      stroke-dasharray="${len} ${C-len}" stroke-dashoffset="${-off}"
      transform="rotate(-90 70 70)"><title>${esc(x.label)}: ${x.value}</title></circle>`;
    off+=len;
  });
  const legend=data.map((x,i)=>
    `<div class="lg"><i style="background:${DONUT_COLORS[i%DONUT_COLORS.length]}"></i>`+
    `<span class="nm" title="${esc(x.label)}">${esc(x.label)}</span>`+
    `<span class="vv">${x.value}</span>`+
    `<span class="pc">${total?(x.value/total*100).toFixed(1):0}%</span></div>`).join('');
  return `<div class="card"><h3 style="margin-top:0">${esc(title)}</h3>`+
    `<div class="donut-wrap"><svg viewBox="0 0 140 140" width="140" height="140">${arcs}`+
    `<text x="70" y="66" text-anchor="middle" class="dnum">${total}</text>`+
    `<text x="70" y="84" text-anchor="middle" class="dsub">sesji</text></svg>`+
    `<div class="legend2">${legend||'<span class="dim">brak danych</span>'}</div></div></div>`;
}

function parseBytes(txt){
  if(txt===null||txt===undefined) return 0;
  const m=String(txt).trim().match(/^([\d.,]+)\s*(B|KiB|MiB|GiB|TiB|PiB)?/i);
  if(!m) return 0;
  const v=parseFloat(m[1].replace(',','.'))||0;
  const u=(m[2]||'B').toLowerCase();
  const mult={b:1,kib:1024,mib:1024**2,gib:1024**3,tib:1024**4,pib:1024**5}[u]||1;
  return v*mult;
}
function fmtBytes(v){
  const u=['B','KiB','MiB','GiB','TiB','PiB']; let i=0; v=Number(v)||0;
  while(v>=1024 && i<u.length-1){ v/=1024; i++; }
  return (i? v.toFixed(1):v.toFixed(0))+' '+u[i];
}
function shortLogin(l,n){
  const s=String(l||''); n=n||26;
  return s.length<=n ? s : s.slice(0,n-1)+'…';
}

function chartTop(title, rows, cls){
  const items=(rows||[]).map(r=>({login:String(r[0]??''), ip:String(r[1]??''),
                                  value:parseBytes(r[2])}))
    .filter(x=>x.value>0).sort((a,b)=>b.value-a.value);
  const max=items.length?items[0].value:1;
  let html=`<div class="card"><h3 style="margin-top:0">${esc(title)}</h3>`;
  if(!items.length) html+='<p class="dim">brak danych</p>';
  items.slice(0,10).forEach(x=>{
    const w=Math.max(1,Math.round(x.value/max*100));
    html+=`<div class="trow">
      <div class="tname"><span class="tlogin" title="${esc(x.login)}">`+
      `${esc(shortLogin(x.login,26))}</span><span class="tip">${esc(x.ip)}</span></div>`+
      `<div class="tbar"><i class="${cls||''}" style="width:${w}%"></i></div>`+
      `<div class="tval">${esc(fmtBytes(x.value))}</div></div>`;
  });
  return html+'</div>';
}

function chartIfaceGroups(rows, perPage){
  perPage=perPage||10;
  const groups={};
  (rows||[]).forEach(r=>{
    const rn=String(r[0]??'?');
    (groups[rn]=groups[rn]||[]).push({iface:String(r[1]??'-'), n:Number(r[2])||0});
  });
  const names=Object.keys(groups).sort((a,b)=>{
    const sa=groups[a].reduce((s,x)=>s+x.n,0), sb=groups[b].reduce((s,x)=>s+x.n,0);
    return sb-sa;
  });
  let html='<div class="card" style="margin-top:12px">'+
    '<h3 style="margin-top:0">Sesje z podziałem na interfejs '+
    '<span class="dim">(per router, top 10 + „więcej”)</span></h3>';
  if(!names.length) return html+'<p class="dim">brak danych</p></div>';
  names.forEach((rn,gi)=>{
    const list=groups[rn].sort((a,b)=>b.n-a.n);
    const total=list.reduce((s,x)=>s+x.n,0);
    const max=list[0]?list[0].n:1;
    const id='ifg'+gi;
    html+=`<div class="igroup"><div class="ihdr"><b>${esc(rn)}</b>`+
      `<span class="dim">${list.length} interfejsów · ${total} sesji</span>`+
      (list.length>perPage
        ?`<button class="ghost tiny" data-ifmore="${id}">więcej</button>`:'')+
      `</div><div class="ilist" data-iflist="${id}">`;
    list.forEach((x,i)=>{
      const w=Math.max(1,Math.round(x.n/max*100));
      html+=`<div class="irow${i>=perPage?' ifhidden':''}" title="${esc(x.iface)} — ${x.n} sesji">`+
        `<span class="iname">${esc(x.iface)}</span>`+
        `<span class="ibar"><i style="width:${w}%"></i></span>`+
        `<span class="icount">${x.n}</span></div>`;
    });
    html+='</div></div>';
  });
  return html+'</div>';
}

function chartBuckets(title, rows, labelIdx, valueIdx, cls){
  const items=(rows||[]).map(r=>({l:String(r[labelIdx]??''), v:Number(r[valueIdx])||0}));
  const max=Math.max(1, ...items.map(x=>x.v));
  let html=`<div class="card chart"><h3 style="margin-top:0">${esc(title)}</h3>`;
  items.forEach(x=>{
    const w=Math.max(1,Math.round(x.v/max*100));
    html+=`<div class="row"><div class="lbl">${esc(x.l)}</div>`+
      `<div><div class="bar ${cls||''}" style="width:${w}%"></div></div>`+
      `<div class="val">${x.v}</div></div>`;
  });
  return html+'</div>';
}

function chartActions(actions){
  const now=Date.now();
  const buckets=[], index={};
  for(let i=23;i>=0;i--){
    const d=new Date(now-i*3600000);
    const key=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+
      String(d.getDate()).padStart(2,'0')+'T'+String(d.getHours()).padStart(2,'0');
    const b={key,label:String(d.getHours()).padStart(2,'0')+':00',count:0,ok:0,err:0};
    buckets.push(b); index[key]=b;
  }
  (actions||[]).forEach(a=>{
    if(!a.ts) return;
    const d=new Date(a.ts*1000);
    const key=d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+
      String(d.getDate()).padStart(2,'0')+'T'+String(d.getHours()).padStart(2,'0');
    const b=index[key]; if(!b) return;
    b.count++; if(a.status==='ok') b.ok++; else b.err++;
  });
  const total=buckets.reduce((s,b)=>s+b.count,0);
  const shown=buckets.filter(b=>b.count>0);
  const max=Math.max.apply(null,[1].concat(shown.map(b=>b.count)));
  let html=`<div class="card chart"><h3 style="margin-top:0">Akcje — 24 h `+
    `<span class="dim">(razem ${total}, błędów ${buckets.reduce((s,b)=>s+b.err,0)})</span></h3>`;
  if(!shown.length){ html+='<p class="dim">brak akcji w ostatnich 24 h</p>'; }
  shown.forEach(b=>{
    const w=Math.max(2,Math.round(b.count/max*100));
    html+=`<div class="row"><div class="lbl">${esc(b.label)}</div>`+
      `<div><div class="bar ${b.err?'y':'g'}" style="width:${w}%"></div></div>`+
      `<div class="val">${b.count} <span class="dim">(${b.ok}/${b.err})</span></div></div>`;});
  return html+'</div>';
}

async function drawCharts(el, stats){
  const tables=stats.tables||[];
  const byTitle=p=>(tables.find(t=>String(t.title||'').toLowerCase()
                                        .startsWith(p))||{}).rows||[];
  const routers = byTitle('routery');
  const ifaces  = byTitle('interfejsy');
  const uptime  = byTitle('uptime');
  const topRx   = byTitle('top 10 rx');
  const topTx   = byTitle('top 10 tx');

  let actions=[];
  try{ actions=(await api('/actions?limit=500')).actions||[]; }catch(e){}

  const donut = chartDonut('Sesje per router',
                           routers.map(r=>[r[0], Number(r[3])||0]));
  const cardRx = chartTop('Top 10 RX', topRx, '');
  const cardTx = chartTop('Top 10 TX', topTx, 'p');

  el.insertAdjacentHTML('afterbegin',
    `<div class="grid2">${donut}${cardRx}${cardTx}</div>`
    + chartIfaceGroups(ifaces, 10)
    + `<div class="grid2" style="margin-top:12px">`
      + chartBuckets('Uptime sesji', uptime, 0, 1, 'y')
      + chartActions(actions)
      + `</div>`);
}

function methodButtons(r){
  const kind = String(r.router_kind || '').toLowerCase();
  const login = esc(r.username);
  const ip = esc(r.pppoe_ip);
  const router = esc(r.router || '');

  if(kind === 'accel'){
    // Soft-router: rozłączanie wyłącznie przez telnet accel-ppp.
    return `<button class="icon r" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="telnet"
      title="terminate przez Telnet na ${router}">${ICON.telnet}</button>`;
  }

  // NE8000: zachowujemy RADIUS Disconnect oraz SSH cut.
  return `<button class="icon r" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="radius"
      title="RADIUS Disconnect">${ICON.radius}</button>
    <button class="icon s" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="ssh"
      title="cut access-user przez SSH na ${router}">${ICON.ssh}</button>`;
}

/* ---------------- rozlaczanie ---------------- */
const errText=x=>(x&&(x.error||x.reason||x.status))||'';
function resultsHtml(res){
  const rows=(res&&res.results)||[];
  const ok=rows.filter(r=>r.status==='ok').length;
  const bad=rows.filter(r=>r.status!=='ok');
  let h=`<b>${esc((res&&res.method)||'')}</b> — <span class="${bad.length?'err':'ok'}">${ok}/${rows.length} OK</span>`;
  if(rows.length) h+='<pre>'+esc(rows.map(r=>
    `${r.login||r.username} @ ${r.ip} → ${r.status}${r.nas?'  nas='+r.nas:''}`+
    `${(r.status!=='ok'&&errText(r))?'  ['+errText(r)+']':''}`).join('\n'))+'</pre>';
  if(res&&res.error) h+=`<pre class="warn">${esc(res.error)}</pre>`;
  return h;
}
function showJobResult(job){
  const res=(job&&job.result)||{};
  const bad=((res.results)||[]).filter(r=>r.status!=='ok');
  toast(resultsHtml(res),bad.length?'err':'');
  const box=document.createElement('div');
  render({kv:[{title:'Zadanie '+esc(job.id),items:[['status',job.status],['kind',job.kind],
      ['czas [ms]',job.duration_ms||'-']]}].concat(res.kv||[]),
    tables:res.tables||[],notes:res.notes||[],error:res.error},box);
  openModal(box.innerHTML);
}
async function pollJob(id,btn,quiet){
  const t0=Date.now();
  while(true){
    let job;
    try{ job=await api('/jobs/'+encodeURIComponent(id)); }
    catch(e){ if(btn)btn.disabled=false; if(!quiet) toast(`<span class="err">${esc(e.message)}</span>`,'err'); return null; }
    if(job.status==='done'||job.status==='error'){ if(btn)btn.disabled=false; if(!quiet) showJobResult(job); return job; }
    if(Date.now()-t0>180000){ if(btn)btn.disabled=false;
      if(!quiet) toast(`<span class="warn">Zadanie ${esc(id)} nadal w kolejce</span>`,'warn'); return null; }
    await sleep(1000);
  }
}
async function terminateFlow(payload,btn){
  if(!confirm(`Rozłączyć: ${payload.field}=${payload.match} (${payload.method})?`)) return;
  if(btn)btn.disabled=true;
  toast('<b>Wysłano zlecenie rozłączenia…</b>');
  let res=null;
  try{
    res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify(Object.assign({},payload,{queue:true}))});
  }catch(e){
    try{
      res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify(payload)});
    }catch(e2){ if(btn)btn.disabled=false; toast(`<span class="err">${esc(e2.message)}</span>`,'err'); return; }
    if(btn)btn.disabled=false; toast(resultsHtml(res),''); return;
  }
  if(res&&res.job_id){ await pollJob(res.job_id,btn); return; }
  if(btn)btn.disabled=false;
  toast(resultsHtml(res),'');
}
function bulkProgressHtml(job){
  const total=Number(job.bulk_total||job.count||0);
  const done=Number(job.bulk_done||0);
  const ok=Number(job.bulk_ok||0);
  const failed=Number(job.bulk_failed||0);
  const remaining=Number(
    job.bulk_remaining===undefined?Math.max(0,total-done):job.bulk_remaining
  );
  const pct=total?Math.min(100,Math.round(done/total*100)):0;
  const current=job.bulk_current||'-';

  return `
    <div class="card" style="margin:10px 0">
      <h3 style="margin-top:0">Rozłączanie zbiorcze — ${esc(job.status||'running')}</h3>
      <div class="dim">
        ${done} / ${total} · OK: <span class="ok">${ok}</span>
        · błędy: <span class="${failed?'err':'dim'}">${failed}</span>
        · zostało: ${remaining}
      </div>
      <div class="bulk-bar">
        <div class="bulk-fill" style="width:${pct}%;background:${failed?'#d29922':'#238636'}"></div>
      </div>
      <div class="dim">${pct}% · aktualnie: <b>${esc(current)}</b></div>
      <div class="dim" style="margin-top:6px">job: ${esc(job.id||'-')}</div>
    </div>`;
}

async function pollBulkJob(jobId, container, button){
  const started=Date.now();

  while(true){
    let job;
    try{
      job=await api('/jobs/'+encodeURIComponent(jobId));
    }catch(e){
      if(button) button.disabled=false;
      toast(`<span class="err">${esc(e.message)}</span>`,'err');
      return null;
    }

    container.innerHTML=bulkProgressHtml(job);

    if(job.status==='done'||job.status==='done_with_errors'||job.status==='error'){
      if(button) button.disabled=false;

      const result=job.result||{};
      const total=Number(job.bulk_total||result.count||0);
      const ok=Number(job.bulk_ok||result.ok||0);
      const failed=Number(job.bulk_failed||result.failed||0);

      container.insertAdjacentHTML(
        'beforeend',
        `<div class="${failed?'warn':'ok'}">
          Zakończono: ${ok} OK, ${failed} błędów
          ${total?` (łącznie ${total})`:''}
        </div>`
      );

      const rows=result.results||[];
      if(rows.length){
        const bad=rows.filter(r=>
          !['ok','reported'].includes(String(r.status||''))
        );
        if(bad.length){
          container.insertAdjacentHTML(
            'beforeend',
            '<pre>'+esc(bad.map(r=>
              `${r.login||r.username||'-'} @ ${r.ip||'-'} → ${r.status}`+
              `${r.error?' ['+r.error+']':''}`
            ).join('\n'))+'</pre>'
          );
        }
      }

      toast(
        `<b>Bulk zakończony:</b> ${ok} OK`+
        (failed?` <span class="err">${failed} błędów</span>`:''),
        failed?'err':''
      );

      return job;
    }

    if(Date.now()-started>15*60*1000){
      if(button) button.disabled=false;
      toast(
        `<span class="warn">Bulk ${esc(jobId)} przekroczył 15 minut</span>`,
        'warn'
      );
      return null;
    }

    await sleep(1000);
  }
}

async function bulkTerminate(logins,btn){
  if(!logins.length){
    toast('<span class="warn">nie zaznaczono sesji</span>','warn');
    return;
  }

  if(!confirm(`Rozłączyć ${logins.length} sesji?`)) return;

  if(btn) btn.disabled=true;

  const old=$('#bulk-progress');
  if(old) old.remove();

  const box=document.createElement('div');
  box.id='bulk-progress';
  const anchor=$('#out')||$('#view');
  anchor.parentNode.insertBefore(box,anchor);

  box.innerHTML=
    '<div class="card"><b>Tworzenie zadania zbiorczego…</b></div>';

  let response;
  try{
    response=await api('/diag/terminate/bulk',{
      method:'POST',
      headers:{'content-type':'application/json'},
      body:JSON.stringify({
        logins:logins,
        method:'auto'
      })
    });
  }catch(e){
    if(btn) btn.disabled=false;
    toast(`<span class="err">${esc(e.message)}</span>`,'err');
    return;
  }

  const jobId=response.job_id||(response.jobs||[])[0];
  if(!jobId){
    if(btn) btn.disabled=false;
    toast('<span class="err">API nie zwróciło job_id dla bulk</span>','err');
    return;
  }

  await pollBulkJob(jobId,box,btn);
  refreshStatus();
}
async function routerMassTerminate(btn){
  const rn=($('#rw')&&$('#rw').value)||'';
  if(!rn){ toast('<span class="warn">wybierz router w filtrze powyżej</span>','warn'); return; }
  if(!confirm('Rozłączyć WSZYSTKICH klientów z '+rn+' (jedno logowanie)?')) return;
  if(btn) btn.disabled=true;
  try{
    const res=await api('/diag/terminate',{method:'POST',
      headers:{'content-type':'application/json'},
      body:JSON.stringify({field:'router',match:rn,method:'auto',force:true})});
    const rows=res.results||[];
    const ok=rows.filter(r=>r.status==='ok'||r.status==='reported').length;
    toast(`<b>${esc(rn)}:</b> ${ok}/${rows.length} OK <span class="dim">(metoda: ${esc(res.method||'-')})</span>`+
      (res.error?`<pre class="warn">${esc(res.error)}</pre>`:''), rows.some(r=>r.status==='error')?'err':'');
  }catch(e){ toast(`<span class="err">${esc(e.message)}</span>`,'err'); }
  finally{ if(btn) btn.disabled=false; }
}
async function showAction(id){
  let data=null;
  try{ data=await api('/diag/action/'+encodeURIComponent(id)); }
  catch(e){
    try{ const raw=await api('/actions/'+encodeURIComponent(id));
      data={kv:[{title:'Akcja '+(raw.id||id),items:flatten(raw)}]}; }
    catch(e2){ toast(`<span class="err">${esc(e2.message)}</span>`,'err'); return; }
  }
  const box=document.createElement('div'); render(data,box); openModal(box.innerHTML);
}

/* ---------------- timeline ---------------- */
function axisTicks(from,to){
  const span=to-from; let step=86400000;
  if(span<=86400000) step=3600000;
  else if(span<=3*86400000) step=6*3600000;
  while(span/step>18) step*=2;
  const out=[]; let t=new Date(from); t.setMinutes(0,0,0);
  while(t.getTime()<=to){ if(t.getTime()>=from) out.push(t.getTime()); t=new Date(t.getTime()+step); }
  return out;
}
function fmtTick(ts,span){ const d=new Date(ts);
  return span<=2*86400000 ? d.toLocaleString('pl-PL',{hour:'2-digit',minute:'2-digit'})
                          : d.toLocaleDateString('pl-PL',{day:'2-digit',month:'2-digit'}); }
function fmtFull(ts){ return new Date(ts*1000).toLocaleString('pl-PL'); }
function drawTimeline(data,el){
  const from=data.from_ts*1000, to=data.to_ts*1000, span=Math.max(1,to-from);
  const pct=ts=>Math.min(100,Math.max(0,((ts*1000)-from)/span*100));
  const ticks=axisTicks(from,to);
  let html='<div class="legend">'+
    '<span><i class="bar2 sess"></i>sesja</span><span><i class="bar2 v4"></i>IPv4</span>'+
    '<span><i class="bar2 v6"></i>IPv6 ND</span><span><i class="bar2 v6pd"></i>IPv6 PD</span>'+
    '<span><i class="bar2 band"></i>prędkość</span><span><i class="bar2 nat"></i>NAT444</span></div>';
  html+='<div class="axis">'+ticks.map(t=>`<span style="left:${pct(t/1000)}%">${fmtTick(t,span)}</span>`).join('')+'</div>';
  (data.lanes||[]).forEach(lane=>{
    html+=`<div class="lane"><div class="name">${esc(lane.label)}</div><div class="track">`;
    html+=ticks.map(t=>`<div class="grid" style="left:${pct(t/1000)}%"></div>`).join('');
    html+=`<div class="now" style="left:${pct(data.to_ts)}%" title="teraz"></div>`;
    if(!(lane.bars||[]).length)
      html+='<span class="dim" style="position:absolute;left:8px;top:4px;font-size:11px">brak danych</span>';
    (lane.bars||[]).forEach(bar=>{
      const left=pct(bar.from_ts), right=pct(bar.to_ts);
      const w=Math.max(0.35,right-left);
      const info=JSON.stringify({lane:lane.label,label:bar.label,from:fmtFull(bar.from_ts),
                                 to:fmtFull(bar.to_ts),meta:bar.meta||{}});
      html+=`<div class="bar2 ${lane.css} ${bar.kind||''}" style="left:${left}%;width:${w}%"`+
        ` data-info="${esc(info)}" title="${esc((bar.label||'')+' | '+fmtFull(bar.from_ts)+' → '+fmtFull(bar.to_ts))}">`+
        `${w>5?esc(bar.label):''}</div>`;});
    html+='</div></div>';});
  el.insertAdjacentHTML('beforeend',`<div class="tl">${html}</div>`);
}

/* ---------------- widoki ---------------- */
const SESS_COLS=[['username','login'],['pppoe_ip','ip'],['pppoe_ip6','ip6 /64'],
  ['pppoe_ip6_dp','ip6 PD'],['user_group','User-Group'],['iface','iface'],['band','band'],
  ['uptime_human','uptime'],['router','router'],['router_group','grupa'],
  ['router_mode','tryb'],['client_id','client_id'],['state','state']];

function routerOptions(){
  return '<select id="rw"><option value="">(wszystkie)</option>'+
    ((window._routers)||[]).map(r=>`<option value="${esc(r.name)}">${esc(r.name)} (${esc(r.host)})</option>`).join('')+
    '</select>';
}

const views={
  stats: async el=>{
    const d=await api('/diag/stats');
    const tables=d.tables||[];
    // tabele rysowane jako wykresy nie moga sie dublowac pod spodem
    const skip=/^(routery|interfejsy|uptime|top 10)/i;
    el.innerHTML='';
    render({kv:d.kv, notes:d.notes, error:d.error,
            tables:tables.filter(t=>!skip.test(String(t.title||'')))}, el);
    await drawCharts(el,d);
  },
   sessions: async el=>{
    el.innerHTML=`
      <form id="fsess">
        <select id="f">
          <option>login</option><option>ip</option>
          <option>client</option><option>ip6</option>
          <option>pd</option><option>if</option>
          <option>mac</option><option>band</option><option>state</option>
        </select>

        <input id="m" placeholder="fraza (puste = wszystkie)" size="24">
        ${routerOptions()}

        <label class="dim">pokaż
          <select id="n">
            <option value="10">10</option>
            <option value="100">100</option>
            <option value="200">200</option>
            <option value="500" selected>500</option>
            <option value="1000">1000</option>
          </select>
        </label>

        <label class="dim">sortuj
          <select id="sort">
            <option value="uptime" selected>uptime</option>
            <option value="login">login</option>
            <option value="ip">IP</option>
            <option value="router">router</option>
            <option value="band">band</option>
            <option value="client_id">client_id</option>
          </select>
        </label>

        <label class="dim">kierunek
          <select id="direction">
            <option value="desc" selected>malejąco</option>
            <option value="asc">rosnąco</option>
          </select>
        </label>

        <label class="dim">
          <input type="checkbox" id="auto"> auto 10 s
        </label>
        <button class="go">szukaj</button>
      </form>

      <div class="acts">
        <button type="button" class="ghost" id="shortest">najkrótszy uptime</button>
        <button type="button" class="ghost" id="longest">najdłuższy uptime</button>
        <button type="button" class="ghost" id="select-visible">zaznacz widoczne</button>
        <button type="button" class="ghost" id="select-none">odznacz</button>
        <button type="button" class="danger" id="bulk" disabled>
          rozłącz zaznaczone
        </button>
        <span class="dim" id="selinfo">zaznaczono: 0</span>
      </div>
      <div id="out"></div>`;

    const bind=(selector,event,handler)=>{
      const node=$(selector);
      if(node) node[event]=handler;
    };

    bind('#fsess','onsubmit',runShow);
    bind('#n','onchange',()=>runShow(null));
    bind('#sort','onchange',()=>runShow(null));
    bind('#direction','onchange',()=>runShow(null));

    bind('#shortest','onclick',()=>{
      $('#sort').value='uptime';
      $('#direction').value='asc';
      runShow(null);
    });

    bind('#longest','onclick',()=>{
      $('#sort').value='uptime';
      $('#direction').value='desc';
      runShow(null);
    });

    bind('#select-visible','onclick',()=>{
      document.querySelectorAll('.chk').forEach(c=>{c.checked=true;});
      selUpdate();
    });

    bind('#select-none','onclick',()=>{
      document.querySelectorAll('.chk').forEach(c=>{c.checked=false;});
      selUpdate();
    });

    bind('#bulk','onclick',function(){
      bulkTerminate(selectedLogins(),this);
    });

    bind('#auto','onchange',function(){
      if(window._sessTimer){
        clearInterval(window._sessTimer);
        window._sessTimer=null;
      }
      if(this.checked){
        window._sessTimer=setInterval(()=>runShow(null),10000);
      }
    });

    return runShow(null);
  },
  
  client: async el=>{
    el.innerHTML=`<form id="fcli"><input id="id" placeholder="IP lub login" size="34" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>
      <label class="dim"><input id="raw" type="checkbox"> RAW z routera</label>
      <button class="go">pokaż</button></form><div id="out"></div><div id="act"></div><div id="gr"></div>`;
    $('#fcli').onsubmit=runClient;
  },

  timeline: async el=>{
    el.innerHTML=`<form id="fz"><input id="id" placeholder="IP lub login" size="32" required>
      <span id="zoom"><button type="button" class="ghost" data-d="1">1d</button>
      <button type="button" class="ghost" data-d="3">3d</button>
      <button type="button" class="ghost sel" data-d="7">7d</button>
      <button type="button" class="ghost" data-d="30">30d</button></span>
      <input id="d" type="number" value="7" min="1" max="120" style="width:74px">
      <button class="go">rysuj</button></form><div id="out"></div>`;
    $('#fz').onsubmit=runTimeline;
  },

  nat444: async el=>{
    el.innerHTML=`<form id="fnat">
      <select id="nmode">
        <option value="client">po IP klienta</option>
        <option value="find">publiczny IP + port → find</option>
        <option value="lookup">publiczny IP + port → lookup</option>
      </select>
      <input id="ip" placeholder="FramedIPAddress klienta" size="18">
      <input id="pip" placeholder="publiczny IP (NATPublicAddress)" size="20">
      <input id="port" placeholder="port" size="7">
      <input id="when" placeholder="2026-10-27 11:13:00 (puste = teraz)" size="28">
      <label class="dim" id="dlab">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>
      <label class="dim" id="actlab"><input id="act" type="checkbox"> tylko aktywne</label>
      <button class="go">szukaj</button></form>
      <p class="dim" id="nhint"></p><div id="out"></div>`;
    $('#fnat').onsubmit=runNat;
    $('#nmode').onchange=natModeSync;
    natModeSync();
  },

  actions: async el=>{
    el.innerHTML=`<form id="fact"><label class="dim">limit
      <input id="n" type="number" value="100" min="5" max="500" style="width:80px"></label>
      <button class="go">odśwież</button></form><div id="out"></div>`;
    $('#fact').onsubmit=runActions;
    return runActions(null);
  },

  terminate: async el=>{
    el.innerHTML=`<form id="fterm"><select id="f"><option>login</option><option>username</option>
      <option>ip</option><option>client</option><option>mac</option></select>
      <input id="m" placeholder="fraza" size="30" required>${routerOptions()}
        <select id="mth">
          <option value="auto">Automatycznie wg routera</option>
          <option value="telnet">Telnet (accel-ppp)</option>
          <option value="radius">RADIUS Disconnect (NE8000)</option>
          <option value="ssh">SSH cut access-user (NE8000)</option>
        </select>
      <label class="dim"><input id="fr" type="checkbox"> force</label>
      <button class="danger">rozłącz</button></form><div id="out"></div>`;
    $('#fterm').onsubmit=runTerm;
  },

  logs: async el=>{
    const now=new Date();
    const ago=new Date(now.getTime()-3600000);
    const iso=d=>{
      const p=n=>String(n).padStart(2,'0');
      return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+
        'T'+p(d.getHours())+':'+p(d.getMinutes());
    };
    el.innerHTML='<form id="flogs">'+
      '<label class="dim">od <input id="ls" type="datetime-local" value="'+iso(ago)+'"></label>'+
      '<label class="dim">do <input id="le" type="datetime-local" value="'+iso(now)+'"></label>'+
      '<input id="lp" placeholder="filtr tekstowy (opcjonalnie)" size="24">'+
      '<select id="lf"><option value="log">.log</option><option value="txt">.txt</option></select>'+
      '<button class="go">szukaj i wyświetl</button>'+
      '<button type="button" class="ghost" id="logs-download" disabled>pobierz wynik</button>'+
      '</form><div id="logs-summary" class="dim"></div><div id="out"></div>';
    $('#flogs').onsubmit=runLogs;
    $('#logs-download').onclick=downloadLogs;
    await runLogs(null);
  },

  log: async el=>{
    // Stary przycisk "log" przekierowuje do zintegrowanego widoku logs.
    switchView("logs");
  }


};
async function runShow(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();

  const out=$('#out');
  if(!out) return false;

  const params={
    field:$('#f')?$('#f').value:'login',
    match:$('#m')?$('#m').value:'',
    limit:$('#n')?$('#n').value:'500',
    sort:$('#sort')?$('#sort').value:'uptime',
    direction:$('#direction')?$('#direction').value:'desc'
  };

  const q=new URLSearchParams(params);
  const rw=$('#rw');
  if(rw&&rw.value.trim()) q.set('router',rw.value.trim());

  if(!out.innerHTML||!out.querySelector('table')){
    out.innerHTML='<p class="dim">ładowanie…</p>';
  }

  try{
    const d=await api('/diag/sessions?'+q.toString());
    const checked=new Set(selectedLogins());
    const rows=d.rows||[];
    const returned=d.returned===undefined?rows.length:d.returned;

    out.innerHTML=
      `<h3>sessions — ${returned} z ${d.count}</h3>`+
      `<p class="dim">sort: ${esc(d.sort)} ${esc(d.direction)} · `+
      `limit: ${esc(d.limit)}</p>`;

    (d.notes||[]).forEach(n=>{
      out.insertAdjacentHTML(
        'beforeend',`<p class="dim">${esc(n)}</p>`
      );
    });

    if(!rows.length){
      out.insertAdjacentHTML(
        'beforeend','<p class="dim">(brak danych)</p>'
      );
      selUpdate();
      return false;
    }

    let html=
      '<table><thead><tr>'+
      '<th class="c"><input type="checkbox" id="chkall"></th>'+
      SESS_COLS.map(c=>`<th>${esc(c[1])}</th>`).join('')+
      '<th class="c">akcje</th></tr></thead><tbody>';

    rows.forEach(r=>{
      const selected=checked.has(r.username)?' checked':'';

      html+=
        `<tr><td class="c">`+
        `<input type="checkbox" class="chk" `+
        `data-login="${esc(r.username)}"${selected}></td>`+
        SESS_COLS.map(c=>`<td>${esc(r[c[0]])}</td>`).join('')+
        `<td class="c">${methodButtons(r)}`+
        `<button class="icon" data-act="client" `+
        `data-ident="${esc(r.username)}" title="diagnostyka">`+
        `${ICON.diag}</button>`+
        `<button class="icon" data-act="timeline" `+
        `data-ident="${esc(r.username)}" title="timeline">`+
        `${ICON.time}</button></td></tr>`;
    });

    out.insertAdjacentHTML('beforeend',html+'</tbody></table>');

    const all=$('#chkall');
    if(all){
      all.onchange=()=>{
        document.querySelectorAll('.chk').forEach(c=>{
          c.checked=all.checked;
        });
        selUpdate();
      };
    }

    document.querySelectorAll('.chk').forEach(c=>{
      c.onchange=selUpdate;
    });

    selUpdate();
  }catch(e){
    out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`;
  }

  return false;
}

function selectedLogins(){
  const logins=new Set();
  document.querySelectorAll('.chk:checked').forEach(c=>{
    if(c.dataset.login) logins.add(c.dataset.login);
  });
  return Array.from(logins);
}

function selUpdate(){
  const visible=Array.from(document.querySelectorAll('.chk'));
  const selected=selectedLogins().length;
  const info=$('#selinfo');
  const button=$('#bulk');
  const all=$('#chkall');

  if(info) info.textContent=`zaznaczono: ${selected} / ${visible.length}`;
  if(button) button.disabled=selected===0;
  if(all) all.checked=visible.length>0&&selected===visible.length;
}

function clientActions(session, ident){
  const kind = String(session.router_kind || '').toLowerCase();
  const login = esc(session.username || ident);
  const ip = esc(session.pppoe_ip || '');

  if(kind === 'accel'){
    return `<button class="icon r" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="telnet"
      title="terminate przez Telnet">${ICON.telnet}</button>
      <button class="ghost" data-act="timeline" data-ident="${login}">timeline</button>`;
  }

  return `<button class="danger" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="radius">RADIUS Disconnect</button>
    <button class="ghost" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="ssh">SSH cut</button>
    <button class="ghost" data-act="timeline" data-ident="${login}">timeline</button>`;
}

async function loadGrafana(login, range){
  const box=$('#gr');
  if(!box) return;
  if(!login){ box.innerHTML=''; return; }
  box.innerHTML='<p class="dim">ładowanie wykresów Grafany…</p>';
  try{
    const d=await api('/grafana/embed/'+encodeURIComponent(login)+
                      '?range='+encodeURIComponent(range||'1d'));
    if(!d || !d.enabled || !(d.panels||[]).length){
      box.innerHTML='<p class="dim">Grafana: brak paneli w konfiguracji '+
        '(GET /grafana/panels pokaże dostępne)</p>';
      return;
    }
    const ranges=d.ranges||['1h','6h','12h','1d','2d','7d'];
    const btns=ranges.map(r=>
      '<button class="ghost'+(r===d.range?' sel':'')+'" data-gr="'+esc(r)+'">'+esc(r)+'</button>'
    ).join('');
    let html='<h3 style="margin-top:14px">Grafana <span class="dim">— '+
      esc(d.login)+' ('+esc(d.range)+')</span></h3>';
    html+='<div class="acts">'+btns+'</div><div class="grid2">';
    d.panels.forEach(p=>{
      html+='<div class="card"><div class="dim" style="margin-bottom:4px">'+
        esc(p.title||p.id)+'</div>'+
        '<iframe src="'+esc(p.iframe)+'" width="'+(p.width||460)+'" height="'+(p.height||210)+'"'+
        ' frameborder="0" loading="lazy"'+
        ' style="max-width:100%;border:1px solid #30363d;border-radius:4px"></iframe></div>';
    });
    html+='</div>';
    box.innerHTML=html;
    box.querySelectorAll('[data-gr]').forEach(btn=>{
      btn.onclick=()=>loadGrafana(login, btn.dataset.gr);
    });
  }catch(e){
    box.innerHTML='<p class="warn">Grafana: '+esc(e.message||e)+'</p>';
  }
}

async function runClient(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const idInput=$('#id'), output=$('#out');
  if(!idInput||!output) return false;

  const ident=idInput.value.trim();
  if(!ident){ output.innerHTML='<p class="warn">Podaj login lub IP.</p>'; return false; }

  const q=new URLSearchParams({
    days: $('#d') ? $('#d').value : '7',
    include_raw: $('#raw') ? String($('#raw').checked) : 'false'
  });

  output.innerHTML='<p class="dim">Ładowanie diagnostyki…</p>';
  try{
    const data=await api('/diag/client/'+encodeURIComponent(ident)+'?'+q.toString());
    output.innerHTML='';
    render(data,output);

    const session=data.session||{};
    const login=session.username||ident;                 /* PRZED loadGrafana() */
    const kind=String(session.router_kind||'').toLowerCase();

    const box=$('#act');
    if(box){
      let html='<div class="acts">';
      if(kind==='accel'){
        html+='<button class="danger" data-act="term" data-login="'+esc(login)+
              '" data-method="telnet">Rozłącz (telnet)</button>';
      }else{
        html+='<button class="danger" data-act="term" data-login="'+esc(login)+
              '" data-method="radius">Disconnect (RADIUS)</button>'+
              '<button class="ghost" data-act="term" data-login="'+esc(login)+
              '" data-method="ssh">cut access-user (SSH)</button>';
      }
      html+='<button class="ghost" data-act="timeline" data-ident="'+esc(login)+'">Timeline</button>'+
            '<button class="ghost" data-act="nat444" data-ip="'+esc(session.pppoe_ip||'')+'">NAT444</button>'+
            '</div>';
      box.innerHTML=html;
    }

    loadGrafana(login);
  }catch(err){
    output.innerHTML='<pre class="err">'+esc(err.message||err)+'</pre>';
  }
  return false;
}


async function runTimeline(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML='<p class="dim">rysowanie…</p>';
  try{
    const d=await api('/diag/timeline/'+encodeURIComponent($('#id').value.trim())+'?days='+$('#d').value);
    out.innerHTML=`<h3>Timeline: ${esc(d.login||d.ident)}${d.ip?(' ('+esc(d.ip)+')'):''} — ${d.days} dni</h3>`;
    drawTimeline(d,out);
    (d.notes||[]).forEach(n=>out.insertAdjacentHTML('beforeend',`<p class="dim">${esc(n)}</p>`));
    if((d.sessions||[]).length){
      render({tables:[{title:'Sesje RADIUS w oknie',
        columns:['start','stop','ip','session_id','cause','duration','rx','tx','nas'],
        align:{duration:'r',rx:'r',tx:'r'},
        rows:d.sessions.map(s=>[s.start,s.stop,s.ip,s.session_id,s.cause,s.duration,s.rx,s.tx,s.nas])}]},out);
    }
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}
const NAT_COLS=[['public_ip','publiczny IP'],['ports','porty'],
  ['framed_ip','FramedIPAddress'],['session_id','Acct-Session-Id'],
  ['start','od'],['stop','do'],['stan','stan'],['minutes','min']];

function natModeSync(){
  const mode=($('#nmode')&&$('#nmode').value)||'client';
  const isPort=(mode==='find'||mode==='lookup');
  const show=(id,on)=>{const e=$('#'+id); if(e) e.style.display=on?'':'none';};
  show('ip',!isPort); show('dlab',!isPort); show('actlab',!isPort);
  show('pip',isPort); show('port',isPort); show('when',isPort);
  const hint=$('#nhint');
  if(hint) hint.textContent = isPort
    ? 'Szuka FramedIPAddress i Acct-Session-Id dla pary publiczny IP + port w podanym momencie ('
      +(mode==='find'?'funkcja MySQL nat444_find':'procedura MySQL nat444_lookup')
      +'). Puste pole czasu = teraz.'
    : 'Wszystkie przypisania publicznego IP i portów dla adresu klienta (FramedIPAddress).';
}

function natRender(el,d){
  el.innerHTML='';
  if(d&&d.error) el.insertAdjacentHTML('beforeend',`<pre class="err">${esc(d.error)}</pre>`);
  ((d&&d.kv)||[]).forEach(b=>el.insertAdjacentHTML('beforeend',
    `<h3>${esc(b.title)}</h3><div class="kv">`+
    (b.items||[]).map(p=>`<div>${esc(p[0])}</div><div>${esc(p[1])}</div>`).join('')+'</div>'));
  const rows=(d&&d.rows)||[];
  el.insertAdjacentHTML('beforeend',
    `<h3>${esc((d&&d.title)||'wynik')} — ${d&&d.count!==undefined?d.count:rows.length}</h3>`);
  if(!rows.length){
    el.insertAdjacentHTML('beforeend','<p class="dim">(brak przypisania w podanym momencie)</p>');
  }else{
    let html='<table><thead><tr>'+
      NAT_COLS.map(c=>`<th${c[0]==='minutes'?' class="r"':''}>${esc(c[1])}</th>`).join('')+
      '<th class="c">akcje</th></tr></thead><tbody>';
    rows.forEach(r=>{
      const stan=r.stan||(r.active?'ACTIVE':'CLOSED');
      html+=`<tr><td>${esc(r.public_ip)}</td><td>${esc(r.ports)}</td>`+
        `<td>${esc(r.framed_ip)}</td><td>${esc(r.session_id)}</td>`+
        `<td>${esc(r.start)}</td><td>${esc(r.stop||'—')}</td>`+
        `<td class="${r.active?'ok':'dim'}">${esc(stan)}</td>`+
        `<td class="r">${esc(r.minutes===null||r.minutes===undefined?'-':r.minutes)}</td>`+
        `<td class="c">`+
        (r.framed_ip?`<button class="icon" data-act="client" data-ident="${esc(r.framed_ip)}" title="client show ${esc(r.framed_ip)}">${ICON.diag}</button>`:'')+
        (r.session_id?`<button class="icon" data-act="natsess" data-id="${esc(r.session_id)}" title="przypisania portów tej sesji">${ICON.time}</button>`:'')+
        `</td></tr>`;
    });
    el.insertAdjacentHTML('beforeend',html+'</tbody></table>');
  }
  ((d&&d.notes)||[]).forEach(n=>el.insertAdjacentHTML('beforeend',`<p class="dim">${esc(n)}</p>`));
}

async function runNat(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); if(!out) return false;
  const mode=($('#nmode')&&$('#nmode').value)||'client';
  out.innerHTML='<p class="dim">ładowanie…</p>';
  try{
    if(mode==='client'){
      const ip=($('#ip').value||'').trim();
      if(!ip){ out.innerHTML='<p class="warn">podaj FramedIPAddress</p>'; return false; }
      const q=new URLSearchParams({ip:ip,days:$('#d').value,
                                   active_only:$('#act').checked});
      const d=await api('/nat444?'+q.toString());
      out.innerHTML=''; render(d,out);
      return false;
    }
    const pip=($('#pip').value||'').trim(), port=($('#port').value||'').trim();
    if(!pip||!port){
      out.innerHTML='<p class="warn">podaj publiczny IP i port</p>';
      return false;
    }
    const q=new URLSearchParams({public_ip:pip,port:port});
    const when=($('#when').value||'').trim();
    if(when) q.set('when',when);
    const d=await api('/nat444/'+(mode==='find'?'find':'lookup')+'?'+q.toString());
    natRender(out,d);
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}

async function runActions(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML='<p class="dim">ładowanie…</p>';
  try{
    const n=$('#n')?$('#n').value:100;
    const d=await api('/actions?limit='+encodeURIComponent(n));
    out.innerHTML=`<h3>actions — ${d.actions.length}</h3>`;
    if(!d.actions.length){ out.insertAdjacentHTML('beforeend','<p class="dim">(brak akcji)</p>'); return false; }
    let html='<table><thead><tr><th>czas</th><th>id</th><th>kind</th><th>login</th><th>ip</th>'+
      '<th>metoda</th><th>status</th><th class="r">ms</th><th>nas</th><th>błąd</th></tr></thead><tbody>';
    d.actions.forEach(a=>{
      const t=a.ts?new Date(a.ts*1000).toLocaleString('pl-PL'):'-';
      html+=`<tr class="click" data-act="action" data-id="${esc(a.id)}"><td>${esc(t)}</td>`+
        `<td>${esc(a.id)}</td><td>${esc(a.kind)}</td><td>${esc(a.login||a.username)}</td>`+
        `<td>${esc(a.ip)}</td><td>${esc(a.method||'-')}</td>`+
        `<td class="${a.status==='ok'?'ok':(a.status==='error'?'err':'warn')}">${esc(a.status)}</td>`+
        `<td class="r">${esc(a.duration_ms)}</td><td>${esc(a.nas||'-')}</td>`+
        `<td>${esc(errText(a))}</td></tr>`;});
    out.insertAdjacentHTML('beforeend',html+'</tbody></table>');
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}

async function runTerm(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const body={field:$('#f').value,match:$('#m').value,method:$('#mth').value,force:$('#fr').checked};
  const rw=$('#rw'); if(rw&&rw.value.trim()) body.router=rw.value.trim();
  await terminateFlow(body,ev?ev.submitter:null);
  return false;
}

async function runLogs(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out');
  if(!out) return false;

  const query=new URLSearchParams({
    start:$('#ls') ? $('#ls').value : '',
    end:$('#le') ? $('#le').value : '',
    pattern:$('#lp') ? $('#lp').value.trim() : '',
    limit:'20000'
  });
  out.innerHTML='<p class="dim">wyszukiwanie logów…</p>';

  try{
    const data=await api('/logs/search?'+query.toString());
    const lines=data.lines||[];
    const summary=$('#logs-summary');
    if(summary) summary.textContent='Znaleziono: '+lines.length+
      (data.truncated?' (wynik ograniczony limitem)':'');

    if(!lines.length){
      out.innerHTML='<p class="dim">brak wpisów dla wybranego zakresu</p>';
    }else{
      // Tekst jest escapowany przed wstawieniem do HTML.
      out.innerHTML='<pre class="log-results">'+esc(lines.join('\n'))+'</pre>';
    }

    const download=$('#logs-download');
    if(download){
      download.disabled=false;
      download.dataset.query=query.toString();
    }
  }catch(err){
    out.innerHTML='<pre class="err">'+esc(err.message||err)+'</pre>';
    const download=$('#logs-download');
    if(download) download.disabled=true;
  }
  return false;
}

function downloadLogs(){
  const button=$('#logs-download');
  if(!button||button.disabled) return;
  const query=button.dataset.query||'';
  // Ten sam endpoint i dokładnie te same filtry, co wyświetlony wynik.
  window.location.href='/logs/download?'+query+
    '&fmt='+encodeURIComponent($('#lf') ? $('#lf').value : 'log');
}

/* ---------------- nawigacja ---------------- */
function gotoView(name){
  const b=document.querySelector(`nav button[data-t="${name}"]`);
  if(b) b.click();
}
function gotoTimeline(ident){ gotoView('timeline'); setTimeout(()=>{$('#id').value=ident;runTimeline(null);},60); }
function gotoNat(ip){ gotoView('nat444'); setTimeout(()=>{
  if($('#nmode')) $('#nmode').value='client';
  if(typeof natModeSync==='function') natModeSync();
  if($('#ip')) $('#ip').value=ip;
  runNat(null);},60); }
function gotoClient(ident){ gotoView('client'); setTimeout(()=>{$('#id').value=ident;runClient(null);},60); }

function bindNav(){
  document.querySelectorAll('nav button').forEach(b=>{
    b.onclick=()=>switchView(b.dataset.t);
  });
}
let CURRENT_VIEW='stats';
function switchView(name){
  CURRENT_VIEW=name||'stats';
  if(window._sessTimer){ clearInterval(window._sessTimer); window._sessTimer=null; }
  document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('on',x.dataset.t===CURRENT_VIEW));
  const el=$('#view'); el.innerHTML='';
  const fn=views[CURRENT_VIEW]||views.stats;
  Promise.resolve().then(()=>fn(el)).catch(err=>{
    el.innerHTML=`<pre class="err">${esc(err.message)}</pre>`;
  });
}

document.addEventListener('click', async ev=>{
  const more=ev.target.closest?ev.target.closest('[data-ifmore]'):null;
  if(more){
    const list=document.querySelector('[data-iflist="'+more.dataset.ifmore+'"]');
    if(list){
      const hidden=list.querySelectorAll('.ifhidden');
      if(hidden.length){                       // rozwin
        hidden.forEach(r=>r.classList.remove('ifhidden'));
        more.textContent='mniej';
      }else{                                   // zwin do 10
        Array.from(list.children).forEach((r,i)=>{
          if(i>=10) r.classList.add('ifhidden');
        });
        more.textContent='więcej';
      }
    }
    return;
  }
  const bar=ev.target.closest?ev.target.closest('.bar2'):null;
  if(bar&&bar.dataset.info){
    try{ const info=JSON.parse(bar.dataset.info);
      openModal(`<h3>${esc(info.lane||'')} — ${esc(info.label||'-')}</h3>`+
        `<div class="kv"><div>od</div><div>${esc(info.from)}</div>`+
        `<div>do</div><div>${esc(info.to)}</div></div>`+
        `<pre>${esc(JSON.stringify(info.meta,null,2))}</pre>`);
    }catch(e){}
    return;
  }
  const el=ev.target.closest?ev.target.closest('[data-act]'):null;
  if(!el) return;
  const act=el.dataset.act;
  if(act==='term'){
    await terminateFlow({field:'login',match:el.dataset.login,
                         method:el.dataset.method||'radius',force:false},
                        el.tagName==='BUTTON'?el:null);
  }else if(act==='client'){ gotoClient(el.dataset.ident); }
  else if(act==='timeline'){ gotoTimeline(el.dataset.ident); }
  else if(act==='nat444'){ gotoNat(el.dataset.ip); }
   else if(act==='natsess'){
    try{
      const d=await api('/nat444/session/'+encodeURIComponent(el.dataset.id));
      const box=document.createElement('div'); natRender(box,d); openModal(box.innerHTML);
    }catch(e){ toast(`<span class="err">${esc(e.message)}</span>`,'err'); }
  }
  else if(act==='action'){ await showAction(el.dataset.id); }
});

/* ---------------- status (cache/jobs) ---------------- */
function setWho(principal){
  if(!principal){ $('#who').textContent=''; return; }
  $('#who').textContent=principal.name+' ('+principal.method+
    (principal.team?(' / '+principal.team):'')+')';
}
async function refreshStatus(){
  try{
    const s=await api('/ui/status');
    $('#hdr-status').innerHTML=
      `sesje <b>${s.sessions}</b> · cache <b>${s.cache_age===null?'-':s.cache_age+'s'}</b>`+
      ` · joby <b>${s.jobs}</b>`+
      (s.blocked?' · <span class="err">LOCKED</span>':'')+
      (s.ppp?` · <span class="dim">${esc(s.ppp)}</span>`:'');
  }catch(e){
    try{
      const d=await api('/sessions?limit=1');
      $('#hdr-status').innerHTML=`sesje <b>${d.count}</b> · cache <b>${d.age===null?'-':d.age+'s'}</b>`;
    }catch(e2){ $('#hdr-status').textContent=''; }
  }
}
function startStatus(){
  if(window._statusTimer) clearInterval(window._statusTimer);
  refreshStatus();
  window._statusTimer=setInterval(refreshStatus,5000);
}

/* ---------------- logowanie / start ---------------- */
function showLogin(){ $('#login').style.display='flex';
  if(document.activeElement!==$('#lu')) $('#lu').focus(); }
function hideLogin(){ $('#login').style.display='none'; }

async function loadRouters(){
  try{ const d=await api('/config/routers'); window._routers=(d&&d.routers)||[]; }
  catch(e){ window._routers=[]; }
}

async function boot(){
  bindNav();
  try{
    const me=await api('/me');
    setWho(me&&me.principal); hideLogin();
  }catch(e){ showLogin(); return; }
  await loadRouters();
  switchView(CURRENT_VIEW);
  startStatus();
}

$('#login-form').onsubmit=async ev=>{
  ev.preventDefault();
  $('#lerr').textContent='';
  const btn=ev.submitter||$('#login-form button');
  if(btn) btn.disabled=true;
  try{
    await api('/ui/login',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({user:$('#lu').value.trim(),password:$('#lp').value})});
    $('#lp').value='';
    await boot();                       // <- od razu laduje widok (bez F5)
    toast('<b>Zalogowano</b>');
  }catch(e){ $('#lerr').textContent=e.message; }
  finally{ if(btn) btn.disabled=false; }
};
$('#btn-refresh').onclick=async function(){
  const btn=this; const label=btn.textContent; btn.disabled=true; btn.textContent='…';
  try{
    const d=await api('/diag/refresh',{method:'POST'});
    const count=(d&&d.count)||0;
    toast(`<b>cache odświeżony:</b> ${count} sesji`);
    refreshStatus();
    if(CURRENT_VIEW==='sessions'||CURRENT_VIEW==='stats') switchView(CURRENT_VIEW);
  }catch(e){ toast(`<span class="err">${esc(e.message)}</span>`,'err'); }
  finally{ btn.disabled=false; btn.textContent=label; }
};

$('#logout').onclick=async()=>{
  try{ await api('/ui/logout',{method:'POST'}); }catch(e){}
  if(window._statusTimer) clearInterval(window._statusTimer);
  if(window._sessTimer) clearInterval(window._sessTimer);
  location.reload();
};

boot();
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