"""Konsola web (HTTPS): tabele, timeline, akcje z modalem, kolejkowane rozlaczanie."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

PAGE = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR console</title>
<style>
:root{--bg:#0f1115;--fg:#d7dbe0;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--err:#f85149;--warn:#d29922;--bd:#30363d;--panel:#161b22}
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,Menlo,monospace;background:var(--bg);color:var(--fg)}
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--bg);z-index:8}
header b{color:var(--acc);letter-spacing:.08em}
nav button{background:none;border:1px solid transparent;color:var(--dim);padding:4px 10px;cursor:pointer;border-radius:4px;font:inherit}
nav button.on{color:var(--fg);border-color:var(--bd);background:var(--panel)}
#key{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;width:150px;font:inherit}
main{padding:14px;max-width:1600px}
h3{color:var(--acc);margin:14px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:12px}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;text-align:left;vertical-align:top;white-space:pre-wrap}
th{color:var(--dim);font-weight:600}td.r,th.r{text-align:right}
tr.click{cursor:pointer}tr.click:hover td,tr:hover td{background:var(--panel)}
form{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 12px;align-items:center}
input,select{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;font:inherit}
button.go{background:#1f6feb;border:0;color:#fff;padding:5px 12px;border-radius:4px;cursor:pointer;font:inherit}
button.ghost{background:var(--panel);border:1px solid var(--bd);color:var(--fg);padding:3px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.danger{background:#8b1e1e;border:1px solid #b62324;color:#fff;padding:3px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.ghost.sel{background:#1f6feb;border-color:#1f6feb;color:#fff}
button:disabled{opacity:.45;cursor:wait}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px;max-height:320px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}.dim{color:var(--dim)}
.kv{display:grid;grid-template-columns:250px 1fr;gap:2px 12px;margin:6px 0 12px}
.kv div:nth-child(odd){color:var(--dim)}
.acts{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}
.tl{margin:8px 0;border:1px solid var(--bd);border-radius:6px;padding:8px;background:#0b0e13}
.axis{position:relative;height:20px;margin-left:170px;border-bottom:1px solid var(--bd)}
.axis span{position:absolute;top:0;font-size:10px;color:var(--dim);white-space:nowrap;border-left:1px solid #30363d;padding-left:3px}
.lane{display:grid;grid-template-columns:162px 1fr;gap:8px;align-items:center;margin:3px 0}
.name{color:var(--dim);font-size:11px;text-align:right;padding-right:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.track{position:relative;height:24px;background:#0d1117;border:1px solid #21262d;border-radius:4px;overflow:hidden}
.grid{position:absolute;top:0;bottom:0;width:1px;background:#1b222b}
.now{position:absolute;top:0;bottom:0;width:1px;background:#f0883e}
.bar{position:absolute;top:3px;height:18px;border-radius:3px;background:#1f6feb;overflow:hidden;font-size:10px;line-height:18px;color:#fff;padding:0 4px;white-space:nowrap;cursor:pointer;min-width:2px}
.bar.sess{background:#238636}.bar.sess.done{background:#2d5a35}
.bar.v4{background:#8957e5}.bar.v6{background:#1f6feb}.bar.v6pd{background:#2f81f7}
.bar.band{background:#0ea5a5}.bar.nat,.bar.nat1n{background:#d29922;color:#0f1115}.bar.active{outline:1px solid #3fb950}
.legend{display:flex;gap:12px;color:var(--dim);font-size:11px;margin:6px 0;flex-wrap:wrap}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
#toast{position:fixed;right:16px;bottom:16px;max-width:660px;background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:10px 14px;display:none;z-index:30;box-shadow:0 6px 24px #0008}
.modal{position:fixed;inset:0;background:#000a;display:none;z-index:40;padding:32px;overflow:auto}
.modal .box{background:var(--bg);border:1px solid var(--bd);border-radius:8px;max-width:1150px;margin:0 auto;padding:16px}
</style></head><body>
<header><b>MPAGR</b>
<nav>
<button data-t="stats" class="on">stats</button><button data-t="sessions">sessions</button>
<button data-t="client">client</button><button data-t="timeline">timeline</button>
<button data-t="nat444">nat444</button><button data-t="actions">actions</button>
<button data-t="terminate">terminate</button><button data-t="log">log</button>
</nav>
<span style="margin-left:auto"><input id="key" placeholder="X-API-Key"><button class="go" onclick="saveKey()">zapisz</button></span>
</header>
<main id="view"></main><div id="toast"></div>
<div class="modal" id="modal"><div class="box"><div id="mbody"></div>
<div style="margin-top:10px"><button class="ghost" onclick="closeModal()">zamknij</button></div></div></div>
<script>
const $=(s,r=document)=>r.querySelector(s);
const KEYV=()=>localStorage.getItem('mpagr_key')||'';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function saveKey(){localStorage.setItem('mpagr_key',$('#key').value.trim());document.querySelector('nav button.on').click();}
$('#key').value=KEYV();

async function api(path,opts){
  opts=opts||{};
  opts.headers=Object.assign({'X-API-Key':KEYV()},opts.headers||{});
  const r=await fetch(path,opts); const txt=await r.text();
  let d; try{d=JSON.parse(txt);}catch(e){d={raw:txt};}
  if(!r.ok) throw new Error(d.detail||d.error||('HTTP '+r.status));
  return d;
}
const esc=v=>(v===null||v===undefined)?'':String(v).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});
function toast(html,kind){const t=$('#toast');t.className=kind||'';t.innerHTML=html;t.style.display='block';
  if(t._h) clearTimeout(t._h); t._h=setTimeout(function(){t.style.display='none';},15000);}
function openModal(html){$('#mbody').innerHTML=html;$('#modal').style.display='block';}
function closeModal(){$('#modal').style.display='none';}

function flatten(obj,prefix){
  const out=[];
  Object.keys(obj||{}).forEach(function(k){
    const v=obj[k]; const n=prefix?prefix+'.'+k:k;
    if(v&&typeof v==='object'&&!Array.isArray(v)){ out.push.apply(out,flatten(v,n)); }
    else if(Array.isArray(v)){ out.push([n,v.join(', ')]); }
    else { out.push([n,v===null?'':v]); }
  });
  return out;
}

function render(data,el){
  if(!data) return;
  if(data.summary){
    const s=data.summary;
    el.insertAdjacentHTML('beforeend','<h3>Podsumowanie okna</h3><div class="kv">'+
      Object.keys(s).map(function(k){return '<div>'+esc(k)+'</div><div>'+esc(s[k])+'</div>';}).join('')+'</div>');
  }
  (data.kv||[]).forEach(function(b){
    el.insertAdjacentHTML('beforeend','<h3>'+esc(b.title)+'</h3><div class="kv">'+
      (b.items||[]).map(function(p){return '<div>'+esc(p[0])+'</div><div>'+esc(p[1])+'</div>';}).join('')+'</div>');
  });
  (data.tables||[]).forEach(function(t){
    const rows=t.rows||[]; const al=t.align||{};
    el.insertAdjacentHTML('beforeend','<h3>'+esc(t.title)+' — '+rows.length+'</h3>');
    if(!rows.length){ el.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); return; }
    el.insertAdjacentHTML('beforeend','<table><thead><tr>'+
      t.columns.map(function(c){return '<th class="'+(al[c]==='r'?'r':'')+'">'+esc(c)+'</th>';}).join('')+'</tr></thead><tbody>'+
      rows.map(function(r){return '<tr>'+r.map(function(v,i){return '<td class="'+(al[t.columns[i]]==='r'?'r':'')+'">'+esc(v)+'</td>';}).join('')+'</tr>';}).join('')+
      (t.footer?'<tr class="dim">'+t.footer.map(function(v){return '<td>'+esc(v)+'</td>';}).join('')+'</tr>':'')+'</tbody></table>');
    if(t.note) el.insertAdjacentHTML('beforeend','<p class="dim">'+esc(t.note)+'</p>');
  });
  (data.notes||[]).forEach(function(n){el.insertAdjacentHTML('beforeend','<p class="dim">'+esc(n)+'</p>');});
  if(data.error) el.insertAdjacentHTML('beforeend','<pre class="err">'+esc(data.error)+'</pre>');
}

const errText=function(x){return (x&&(x.error||x.reason||x.status))||'';};
function resultsHtml(res){
  const rows=(res&&res.results)||[];
  const ok=rows.filter(function(r){return r.status==='ok';}).length;
  const bad=rows.filter(function(r){return r.status!=='ok';});
  let h='<b>'+esc((res&&res.method)||'')+'</b> — <span class="'+(bad.length?'err':'ok')+'">'+ok+'/'+rows.length+' OK</span>';
  if(rows.length){
    h+='<pre>'+esc(rows.map(function(r){
      return (r.login||r.username)+' @ '+r.ip+' → '+r.status+(r.nas?'  nas='+r.nas:'')+
             ((r.status!=='ok'&&errText(r))?'  ['+errText(r)+']':'');
    }).join('\n'))+'</pre>';
  }
  if(res&&res.error) h+='<pre class="warn">'+esc(res.error)+'</pre>';
  return h;
}
function showJobResult(job){
  const res=(job&&job.result)||{};
  const bad=((res.results)||[]).filter(function(r){return r.status!=='ok';});
  toast(resultsHtml(res),bad.length?'err':'');
  const box=document.createElement('div');
  render({
    kv:[{title:'Zadanie '+(job.id||''),items:[['status',job.status],['kind',job.kind],['czas [ms]',job.duration_ms||'-'],['utworzono',job.created?new Date(job.created*1000).toLocaleString('pl-PL'):'-']]}].concat(res.kv||[]),
    tables:res.tables||[],notes:res.notes||[],error:res.error
  },box);
  openModal(box.innerHTML);
}
async function pollJob(id,btn,limitMs){
  const t0=Date.now(); limitMs=limitMs||180000;
  while(true){
    let job;
    try{ job=await api('/jobs/'+encodeURIComponent(id)); }
    catch(e){ if(btn)btn.disabled=false; toast('<span class="err">Blad kolejki: '+esc(e.message)+'</span>','err'); return; }
    if(job.status==='done'||job.status==='error'){ if(btn)btn.disabled=false; showJobResult(job); return; }
    if(Date.now()-t0>limitMs){
      if(btn)btn.disabled=false;
      toast('<span class="warn">Zadanie '+esc(id)+' nadal w kolejce (status: '+esc(job.status||'?')+')</span>','warn');
      return;
    }
    toast('<b>Zakolejkowano:</b> '+esc(id)+'<div class="dim">status: '+esc(job.status||'queued')+' — czekam na wykonanie...</div>');
    await sleep(1200);
  }
}
async function terminateFlow(payload,btn){
  if(!confirm('Rozlaczyc: '+payload.field+'='+payload.match+' ('+payload.method+')?')) return;
  if(btn)btn.disabled=true;
  toast('<b>Wyslano zlecenie rozlaczenia...</b>');
  let res=null;
  try{
    res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify(Object.assign({},payload,{queue:true}))});
  }catch(e){
    if(btn)btn.disabled=false;
    try{
      res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify(payload)});
    }catch(e2){
      toast('<span class="err">Blad: '+esc(e2.message)+'</span>','err'); return;
    }
    const badSyn=((res.results)||[]).filter(function(r){return r.status!=='ok';});
    toast(resultsHtml(res),badSyn.length?'err':'');
    if(res.tables){ const box=document.createElement('div'); render(res,box); openModal(box.innerHTML); }
    return;
  }
  if(res&&res.job_id){ await pollJob(res.job_id,btn); return; }
  if(btn)btn.disabled=false;
  const bad=((res&&res.results)||[]).filter(function(r){return r.status!=='ok';});
  toast(resultsHtml(res),bad.length?'err':'');
}
async function showAction(id){
  let data=null;
  try{ data=await api('/diag/action/'+encodeURIComponent(id)); }
  catch(e){
    try{
      const raw=await api('/actions/'+encodeURIComponent(id));
      data={kv:[{title:'Akcja '+(raw.id||id),items:flatten(raw)}]};
    }catch(e2){ toast('<span class="err">'+esc(e2.message)+'</span>','err'); return; }
  }
  if(!data || (!(data.kv||[]).length && !(data.tables||[]).length)){
    data={kv:[{title:'Akcja '+id,items:flatten(data)}]};
  }
  const box=document.createElement('div'); render(data,box); openModal(box.innerHTML);
}

function axisTicks(from,to){
  const span=to-from; let step=86400000;
  if(span<=86400000) step=3600000;
  else if(span<=3*86400000) step=6*3600000;
  while(span/step>18) step=step*2;
  const out=[]; let t=new Date(from); t.setMinutes(0,0,0);
  while(t.getTime()<=to){ if(t.getTime()>=from) out.push(t.getTime()); t=new Date(t.getTime()+step); }
  return out;
}
function fmtTick(ts,span){
  const d=new Date(ts);
  if(span<=2*86400000) return d.toLocaleString('pl-PL',{hour:'2-digit',minute:'2-digit'});
  return d.toLocaleDateString('pl-PL',{day:'2-digit',month:'2-digit'});
}
function fmtFull(ts){ return new Date(ts*1000).toLocaleString('pl-PL'); }
function drawTimeline(data,el){
  const from=data.from_ts*1000, to=data.to_ts*1000, span=Math.max(1,to-from);
  const pct=function(ts){ return Math.min(100,Math.max(0,((ts*1000)-from)/span*100)); };
  const ticks=axisTicks(from,to);
  let html='<div class="legend">'+
    '<span><i class="bar sess"></i>sesja</span><span><i class="bar v4"></i>IPv4</span>'+
    '<span><i class="bar v6"></i>IPv6 ND</span><span><i class="bar v6pd"></i>IPv6 PD</span>'+
    '<span><i class="bar band"></i>predkosc</span><span><i class="bar nat"></i>NAT444</span>'+
    '<span><i class="bar nat1n"></i>NAT 1:N</span></div>';
  html+='<div class="axis">'+ticks.map(function(t){
    return '<span style="left:'+pct(t/1000)+'%">'+fmtTick(t,span)+'</span>';}).join('')+'</div>';
  (data.lanes||[]).forEach(function(lane){
    html+='<div class="lane"><div class="name">'+esc(lane.label)+'</div><div class="track">';
    html+=ticks.map(function(t){ return '<div class="grid" style="left:'+pct(t/1000)+'%"></div>'; }).join('');
    html+='<div class="now" style="left:'+pct(data.to_ts)+'%" title="teraz"></div>';
    if(!(lane.bars||[]).length){
      html+='<span class="dim" style="position:absolute;left:8px;top:4px;font-size:11px">brak danych</span>';
    }
    (lane.bars||[]).forEach(function(bar){
      const left=pct(bar.from_ts), right=pct(bar.to_ts);
      const w=Math.max(0.35,right-left);
      const info=JSON.stringify({lane:lane.label,label:bar.label,from:fmtFull(bar.from_ts),
                                 to:fmtFull(bar.to_ts),meta:bar.meta||{}});
      html+='<div class="bar '+lane.css+' '+(bar.kind||'')+'" style="left:'+left+'%;width:'+w+'%"'+
            ' data-info="'+esc(info)+'"'+
            ' title="'+esc((bar.label||'')+' | '+fmtFull(bar.from_ts)+' → '+fmtFull(bar.to_ts))+'">'+
            (w>5?esc(bar.label):'')+'</div>';
    });
    html+='</div></div>';
  });
  el.insertAdjacentHTML('beforeend','<div class="tl">'+html+'</div>');
}

const SESS_COLS=[['username','login'],['pppoe_ip','ip'],['pppoe_ip6','ip6 /64'],
  ['pppoe_ip6_dp','ip6 PD'],['user_group','User-Group'],['iface','iface'],['band','band'],['uptime_human','uptime'],
  ['router','router'],['client_id','client_id'],['state','state']];
function routerOptions(){
  return '<select id="rw"><option value="">(wszystkie)</option>'+
    ((window._routers)||[]).map(function(r){
      return '<option value="'+esc(r.name)+'">'+esc(r.name)+' ('+esc(r.host)+')</option>';}).join('')+'</select>';
}

const views={
  stats: async function(el){ render(await api('/diag/stats'),el); },

  sessions: async function(el){
    el.innerHTML='<form id="fsess"><select id="f"><option>login</option><option>ip</option>'+
      '<option>client</option><option>ip6</option><option>pd</option><option>if</option>'+
      '<option>mac</option><option>band</option><option>state</option></select>'+
      '<input id="m" placeholder="fraza (puste = wszystkie)" size="26">'+routerOptions()+
      '<button class="go">szukaj</button></form><div id="out"></div>';
    $('#fsess').onsubmit=runShow;
    return runShow(null);
  },

  client: async function(el){
    el.innerHTML='<form id="fcli"><input id="id" placeholder="IP lub login" size="34" required>'+
      '<label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>'+
      '<label class="dim"><input id="raw" type="checkbox"> RAW z routera</label>'+
      '<button class="go">pokaz</button></form><div id="out"></div><div id="act"></div>';
    $('#fcli').onsubmit=runClient;
  },

  timeline: async function(el){
    el.innerHTML='<form id="fz"><input id="id" placeholder="IP lub login" size="32" required>'+
      '<span id="zoom"><button type="button" class="ghost" data-d="1">1d</button>'+
      '<button type="button" class="ghost" data-d="3">3d</button>'+
      '<button type="button" class="ghost sel" data-d="7">7d</button>'+
      '<button type="button" class="ghost" data-d="30">30d</button></span>'+
      '<input id="d" type="number" value="7" min="1" max="120" style="width:74px">'+
      '<button class="go">rysuj</button></form><div id="out"></div>';
    $('#fz').onsubmit=runTimeline;
  },

  nat444: async function(el){
    el.innerHTML='<form id="fnat"><input id="ip" placeholder="IP klienta (framed)" size="22" required>'+
      '<label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>'+
      '<label class="dim"><input id="act" type="checkbox"> tylko aktywne</label>'+
      '<button class="go">szukaj</button></form><div id="out"></div>';
    $('#fnat').onsubmit=runNat;
  },

  actions: async function(el){
    el.innerHTML='<form id="fact"><label class="dim">limit '+
      '<input id="n" type="number" value="100" min="5" max="500" style="width:80px"></label>'+
      '<button class="go">odswiez</button></form><div id="out"></div>';
    $('#fact').onsubmit=runActions;
    return runActions(null);
  },

  terminate: async function(el){
    el.innerHTML='<form id="fterm"><select id="f"><option>login</option><option>username</option>'+
      '<option>ip</option><option>client</option><option>mac</option></select>'+
      '<input id="m" placeholder="fraza" size="30" required>'+routerOptions()+
      '<select id="mth"><option value="radius">RADIUS Disconnect</option>'+
      '<option value="ssh">SSH cut access-user</option></select>'+
      '<label class="dim"><input id="fr" type="checkbox"> force</label>'+
      '<button class="danger">rozlacz</button></form><div id="out"></div>';
    $('#fterm').onsubmit=runTerm;
  },

  log: async function(el){
    const d=await api('/log?limit=300');
    el.innerHTML='<h3>log ('+d.lines.length+')</h3><pre>'+esc(d.lines.join('\n'))+'</pre>';
  }
};

async function runShow(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); if(!out) return false;
  const q=new URLSearchParams({field:$('#f').value,match:$('#m').value,limit:'500'});
  const rw=$('#rw'); if(rw&&rw.value.trim()) q.set('router',rw.value.trim());
  out.innerHTML='<p class="dim">ladowanie...</p>';
  try{
    const d=await api('/diag/sessions?'+q.toString());
    out.innerHTML='<h3>sessions — '+d.count+'</h3>';
    (d.notes||[]).forEach(function(n){ out.insertAdjacentHTML('beforeend','<p class="dim">'+esc(n)+'</p>'); });
    if(!(d.rows||[]).length){ out.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); return false; }
    let html='<table><thead><tr>'+SESS_COLS.map(function(c){return '<th>'+esc(c[1])+'</th>';}).join('')+
      '<th>akcje</th></tr></thead><tbody>';
    d.rows.forEach(function(r){
      html+='<tr>'+SESS_COLS.map(function(c){return '<td>'+esc(r[c[0]])+'</td>';}).join('')+
        '<td><button class="danger" data-act="term" data-login="'+esc(r.username)+'"'+
        ' data-method="radius" title="Disconnect RADIUS">RADIUS</button> '+
        '<button class="ghost" data-act="term" data-login="'+esc(r.username)+'"'+
        ' data-method="ssh" title="cut access-user">SSH</button> '+
        '<button class="ghost" data-act="client" data-ident="'+esc(r.username)+'">diag</button> '+
        '<button class="ghost" data-act="timeline" data-ident="'+esc(r.username)+'">timeline</button></td></tr>';
    });
    out.insertAdjacentHTML('beforeend',html+'</tbody></table>');
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runClient(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const ident=$('#id').value.trim();
  const q=new URLSearchParams({days:$('#d').value,include_raw:$('#raw').checked});
  const out=$('#out'); out.innerHTML='<p class="dim">ladowanie...</p>';
  try{
    const d=await api('/diag/client/'+encodeURIComponent(ident)+'?'+q.toString());
    out.innerHTML=''; render(d,out);
    const s=d.session||{}; const login=s.username||ident;
    $('#act').innerHTML='<div class="acts">'+
      '<button class="danger" data-act="term" data-login="'+esc(login)+'" data-method="radius">Disconnect (RADIUS)</button>'+
      '<button class="ghost" data-act="term" data-login="'+esc(login)+'" data-method="ssh">cut access-user (SSH)</button>'+
      '<button class="ghost" data-act="timeline" data-ident="'+esc(login)+'">timeline</button>'+
      '<button class="ghost" data-act="nat444" data-ip="'+esc(s.pppoe_ip||'')+'">NAT444</button></div>';
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runTimeline(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML='<p class="dim">rysowanie...</p>';
  try{
    const d=await api('/diag/timeline/'+encodeURIComponent($('#id').value.trim())+'?days='+$('#d').value);
    out.innerHTML='<h3>Timeline: '+esc(d.login||d.ident)+(d.ip?(' ('+esc(d.ip)+')'):'')+' — '+d.days+' dni</h3>';
    drawTimeline(d,out);
    (d.notes||[]).forEach(function(n){ out.insertAdjacentHTML('beforeend','<p class="dim">'+esc(n)+'</p>'); });
    if((d.sessions||[]).length){
      render({tables:[{title:'Sesje RADIUS w oknie',
        columns:['start','stop','ip','session_id','cause','duration','rx','tx','nas'],
        align:{duration:'r',rx:'r',tx:'r'},
        rows:d.sessions.map(function(s){return [s.start,s.stop,s.ip,s.session_id,s.cause,s.duration,s.rx,s.tx,s.nas];})}]},out);
    }
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runNat(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML='<p class="dim">ladowanie...</p>';
  try{
    const q=new URLSearchParams({ip:$('#ip').value.trim(),days:$('#d').value,active_only:$('#act').checked});
    const d=await api('/nat444?'+q.toString());
    out.innerHTML=''; render(d,out);
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runActions(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML='<p class="dim">ladowanie...</p>';
  try{
    const n=$('#n')?$('#n').value:100;
    const d=await api('/actions?limit='+encodeURIComponent(n));
    out.innerHTML='<h3>actions — '+d.actions.length+'</h3>';
    if(!d.actions.length){ out.insertAdjacentHTML('beforeend','<p class="dim">(brak akcji)</p>'); return false; }
    let html='<table><thead><tr><th>czas</th><th>id</th><th>kind</th><th>login</th><th>ip</th>'+
      '<th>metoda</th><th>status</th><th class="r">ms</th><th>nas</th><th>blad</th></tr></thead><tbody>';
    d.actions.forEach(function(a){
      const t=a.ts?new Date(a.ts*1000).toLocaleString('pl-PL'):'-';
      html+='<tr class="click" data-act="action" data-id="'+esc(a.id)+'"><td>'+esc(t)+'</td><td>'+esc(a.id)+'</td>'+
        '<td>'+esc(a.kind)+'</td><td>'+esc(a.login||a.username)+'</td><td>'+esc(a.ip)+'</td>'+
        '<td>'+esc(a.method||'-')+'</td><td class="'+(a.status==='ok'?'ok':(a.status==='error'?'err':'warn'))+'">'+esc(a.status)+'</td>'+
        '<td class="r">'+esc(a.duration_ms)+'</td><td>'+esc(a.nas||'-')+'</td><td>'+esc(errText(a))+'</td></tr>';
    });
    out.insertAdjacentHTML('beforeend',html+'</tbody></table>');
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runTerm(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const body={field:$('#f').value,match:$('#m').value,method:$('#mth').value,force:$('#fr').checked};
  const rw=$('#rw'); if(rw&&rw.value.trim()) body.router=rw.value.trim();
  await terminateFlow(body,ev?ev.submitter:null);
  return false;
}

function gotoView(name){
  const b=document.querySelector('nav button[data-t="'+name+'"]');
  if(b) b.click();
}
function gotoTimeline(ident){ gotoView('timeline'); setTimeout(function(){ $('#id').value=ident; runTimeline(null); },80); }
function gotoNat(ip){ gotoView('nat444'); setTimeout(function(){ $('#ip').value=ip; runNat(null); },80); }
function gotoClient(ident){ gotoView('client'); setTimeout(function(){ $('#id').value=ident; runClient(null); },80); }

document.addEventListener('click', async function(ev){
  const zoom=ev.target.closest ? ev.target.closest('#zoom button') : null;
  if(zoom){
    document.querySelectorAll('#zoom button').forEach(function(b){b.classList.remove('sel');});
    zoom.classList.add('sel');
    if($('#d')) $('#d').value=zoom.dataset.d;
    runTimeline(null);
    return;
  }
  const bar=ev.target.closest ? ev.target.closest('.bar') : null;
  if(bar && bar.dataset.info){
    try{
      const info=JSON.parse(bar.dataset.info);
      openModal('<h3>'+esc(info.lane||'')+' — '+esc(info.label||'-')+'</h3>'+
        '<div class="kv"><div>od</div><div>'+esc(info.from)+'</div>'+
        '<div>do</div><div>'+esc(info.to)+'</div></div>'+
        '<pre>'+esc(JSON.stringify(info.meta,null,2))+'</pre>');
    }catch(e){ /* ignore */ }
    return;
  }
  const el=ev.target.closest ? ev.target.closest('[data-act]') : null;
  if(!el) return;
  const act=el.dataset.act;
  if(act==='term'){
    await terminateFlow({field:'login',match:el.dataset.login,method:el.dataset.method||'radius',force:false},
                        el.tagName==='BUTTON'?el:null);
  }else if(act==='client'){
    gotoClient(el.dataset.ident);
  }else if(act==='timeline'){
    gotoTimeline(el.dataset.ident);
  }else if(act==='nat444'){
    gotoNat(el.dataset.ip);
  }else if(act==='action'){
    await showAction(el.dataset.id);
  }
});

(async function(){
  try{
    const d=await api('/config/routers');
    window._routers=(d&&d.routers)||[];
  }catch(e){ window._routers=[]; }
  document.querySelectorAll('nav button').forEach(function(b){
    b.onclick=async function(){
      document.querySelectorAll('nav button').forEach(function(x){x.classList.remove('on');});
      b.classList.add('on');
      const el=$('#view'); el.innerHTML='';
      const fn=views[b.dataset.t];
      try{ await fn(el); }
      catch(e){ el.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
    };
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

