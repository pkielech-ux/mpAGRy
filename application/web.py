"""Konsola web MPAGR: logowanie, ikony akcji, wykresy, bulk-disconnect, pobieranie logow."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

PAGE = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR console</title>
<style>
:root{--bg:#0f1115;--fg:#d7dbe0;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--err:#f85149;--warn:#d29922;--bd:#30363d;--panel:#161b22}
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--fg)}
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--bg);z-index:8;flex-wrap:wrap}
header b{color:var(--acc);letter-spacing:.08em}
nav button{background:none;border:1px solid transparent;color:var(--dim);padding:4px 10px;cursor:pointer;border-radius:4px;font:inherit}
nav button.on{color:var(--fg);border-color:var(--bd);background:var(--panel)}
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
button:disabled{opacity:.45;cursor:wait}
button.ghost.sel{background:#1f6feb;border-color:#1f6feb;color:#fff}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px;max-height:340px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}.dim{color:var(--dim)}
.kv{display:grid;grid-template-columns:250px 1fr;gap:2px 12px;margin:6px 0 12px}
.kv div:nth-child(odd){color:var(--dim)}
.acts{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0;align-items:center}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px}
.card{border:1px solid var(--bd);border-radius:6px;padding:10px;background:#0b0e13}
.chart .row{display:grid;grid-template-columns:150px 1fr 70px;gap:8px;align-items:center;margin:3px 0;font-size:11px}
.chart .bar{background:#1f6feb;height:12px;border-radius:3px;min-width:2px}
.chart .bar.g{background:#238636}.chart .bar.y{background:#d29922}.chart .bar.p{background:#8957e5}
.chart .lbl{color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chart .val{text-align:right;color:var(--fg)}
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
.who{color:var(--dim);font-size:11px}
</style></head><body>
<header><b>MPAGR</b>
<nav id="nav">
<button data-t="stats" class="on">stats</button><button data-t="sessions">sessions</button>
<button data-t="client">client</button><button data-t="timeline">timeline</button>
<button data-t="nat444">nat444</button><button data-t="actions">actions</button>
<button data-t="terminate">terminate</button><button data-t="logs">logs</button>
<button data-t="log">log</button>
</nav>
<span style="margin-left:auto;display:flex;gap:8px;align-items:center">
<span class="who" id="who"></span>
<button class="ghost" id="logout" title="wyloguj">wyloguj</button>
</span></header>
<main id="view"></main><div id="toast"></div>
<div class="modal" id="modal"><div class="box"><div id="mbody"></div>
<div style="margin-top:10px"><button class="ghost" onclick="closeModal()">zamknij</button></div></div></div>
<div id="login"><div class="card"><h2>MPAGR — logowanie</h2>
<form id="login-form"><input id="lu" placeholder="użytkownik" autocomplete="username">
<input id="lp" type="password" placeholder="hasło" autocomplete="current-password">
<button class="go" style="width:100%">zaloguj</button>
<div id="lerr" class="err" style="margin-top:8px"></div></form></div></div>
<script>
const $=(s,r=document)=>r.querySelector(s);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const esc=v=>(v===null||v===undefined)?'':String(v).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});
const ICON={
  radius:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v9"/><path d="M6.6 6.6a8 8 0 1 0 10.8 0"/></svg>',
  ssh:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M20 4 8.1 15.9M14.5 14.5 20 20M8.1 8.1 12 12"/></svg>',
  diag:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  time:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  dl:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12"/><path d="m7 12 5 5 5-5"/><path d="M5 21h14"/></svg>'
};

/* ---------------- HTTP ---------------- */
async function api(path,opts){
  opts=opts||{};
  opts.headers=Object.assign({},opts.headers||{});
  const r=await fetch(path,opts);
  let d; const txt=await r.text();
  try{d=JSON.parse(txt);}catch(e){d={raw:txt};}
  if(r.status===401){showLogin(); throw new Error('wymagane logowanie');}
  if(!r.ok) throw new Error(d.detail||d.error||('HTTP '+r.status));
  return d;
}
function showLogin(){$('#login').style.display='flex';$('#lu').focus();}
function hideLogin(){$('#login').style.display='none';}
$('#login-form').onsubmit=async function(ev){
  ev.preventDefault();
  $('#lerr').textContent='';
  try{
    const d=await api('/ui/login',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({user:$('#lu').value.trim(),password:$('#lp').value})});
    hideLogin(); $('#who').textContent=d.principal?d.principal.name+' ('+d.principal.method+')':'';
    $('#lp').value='';
    document.querySelector('nav button.on').click();
  }catch(e){ $('#lerr').textContent=e.message; }
};
$('#logout').onclick=async function(){
  try{ await api('/ui/logout',{method:'POST'}); }catch(e){}
  location.reload();
};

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
      t.columns.map(function(c){return '<th class="'+(al[c]==='r'?'r':(al[c]==='c'?'c':''))+'">'+esc(c)+'</th>';}).join('')+'</tr></thead><tbody>'+
      rows.map(function(r){return '<tr>'+r.map(function(v,i){const a=al[t.columns[i]];return '<td class="'+(a==='r'?'r':(a==='c'?'c':''))+'">'+esc(v)+'</td>';}).join('')+'</tr>';}).join('')+
      (t.footer?'<tr class="dim">'+t.footer.map(function(v){return '<td>'+esc(v)+'</td>';}).join('')+'</tr>':'')+'</tbody></table>');
    if(t.note) el.insertAdjacentHTML('beforeend','<p class="dim">'+esc(t.note)+'</p>');
  });
  (data.notes||[]).forEach(function(n){el.insertAdjacentHTML('beforeend','<p class="dim">'+esc(n)+'</p>');});
  if(data.error) el.insertAdjacentHTML('beforeend','<pre class="err">'+esc(data.error)+'</pre>');
}

/* ---------------- wykresy ---------------- */
function chartBars(title,rows,idxLabel,idxValue,cls){
  const values=rows.map(function(r){return parseFloat(r[idxValue])||0;});
  const max=Math.max.apply(null,[1].concat(values));
  let html='<div class="card chart"><h3 style="margin-top:0">'+esc(title)+'</h3>';
  rows.slice(0,12).forEach(function(r){
    const v=parseFloat(r[idxValue])||0;
    const pct=Math.max(1,Math.round(v/max*100));
    html+='<div class="row"><div class="lbl" title="'+esc(r[idxLabel])+'">'+esc(r[idxLabel])+
      '</div><div><div class="bar '+(cls||'')+'" style="width:'+pct+'%"></div></div>'+
      '<div class="val">'+esc(r[idxValue])+'</div></div>';
  });
  return html+'</div>';
}
function chartActions(actions){
  const now=new Date(); const buckets={};
  for(let i=23;i>=0;i--){ const d=new Date(now.getTime()-i*3600000);
    buckets[d.toISOString().slice(0,13)]=0; }
  (actions||[]).forEach(function(a){
    if(!a.ts) return;
    const key=new Date(a.ts*1000).toISOString().slice(0,13);
    if(key in buckets) buckets[key]++;
  });
  const max=Math.max.apply(null,[1].concat(Object.values(buckets)));
  let html='<div class="card chart"><h3 style="margin-top:0">Akcje — 24 h</h3><div class="row">';
  Object.keys(buckets).forEach(function(k){
    const v=buckets[k]; const h=Math.round(v/max*60)+2;
    html+='<div style="flex:1;display:flex;flex-direction:column;justify-content:flex-end">'+
      '<div class="bar '+(v?'g':'')+'" style="height:'+h+'px" title="'+esc(k)+': '+v+'"></div></div>';
  });
  html+='</div><div class="dim" style="font-size:10px;display:flex;justify-content:space-between">'+
    '<span>-24 h</span><span>teraz</span></div></div>';
  return html;
}
async function drawCharts(el,stats){
  const tables=stats.tables||[];
  let html='<div class="grid2">';
  if(tables[0]) html+=chartBars('Sesje per router',tables[0].rows,0,3,'g');
  if(tables[2]) html+=chartBars('Top RX',tables[2].rows,0,2,'');
  if(tables[3]) html+=chartBars('Top TX',tables[3].rows,0,2,'p');
  if(tables[1]) html+=chartBars('Uptime sesji',tables[1].rows,0,1,'y');
  try{
    const a=await api('/actions?limit=500');
    html+=chartActions(a.actions);
  }catch(e){}
  el.insertAdjacentHTML('afterbegin',html+'</div>');
}

/* ---------------- rozlaczanie ---------------- */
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
  render({kv:[{title:'Zadanie '+(job.id||''),items:[['status',job.status],['kind',job.kind],['czas [ms]',job.duration_ms||'-']]}].concat(res.kv||[]),
          tables:res.tables||[],notes:res.notes||[],error:res.error},box);
  openModal(box.innerHTML);
}
async function pollJob(id,btn,quiet){
  const t0=Date.now();
  while(true){
    let job;
    try{ job=await api('/jobs/'+encodeURIComponent(id)); }
    catch(e){ if(btn)btn.disabled=false; if(!quiet) toast('<span class="err">'+esc(e.message)+'</span>','err'); return false; }
    if(job.status==='done'||job.status==='error'){
      if(btn)btn.disabled=false;
      if(!quiet) showJobResult(job);
      return job;
    }
    if(Date.now()-t0>180000){ if(btn)btn.disabled=false;
      if(!quiet) toast('<span class="warn">Zadanie '+esc(id)+' nadal w kolejce</span>','warn'); return null; }
    await sleep(1000);
  }
}
async function terminateFlow(payload,btn){
  if(!confirm('Rozlaczyc: '+payload.field+'='+payload.match+' ('+payload.method+')?')) return;
  if(btn)btn.disabled=true;
  toast('<b>Wyslano zlecenie rozlaczenia...</b>');
  let res;
  try{
    res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify(Object.assign({},payload,{queue:true}))});
  }catch(e){
    try{
      res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify(payload)});
    }catch(e2){if(btn)btn.disabled=false;toast('<span class="err">'+esc(e2.message)+'</span>','err');return;}
    if(btn)btn.disabled=false;
    toast(resultsHtml(res),'');
    return;
  }
  if(res&&res.job_id){ await pollJob(res.job_id,btn); return; }
  if(btn)btn.disabled=false;
  toast(resultsHtml(res),'');
}
async function bulkTerminate(logins,btn){
  if(!logins.length){ toast('<span class="warn">nie zaznaczono sesji</span>','warn'); return; }
  if(!confirm('Rozlaczyc '+logins.length+' sesji przez RADIUS?')) return;
  if(btn)btn.disabled=true;
  toast('<b>Zakolejkowano '+logins.length+' zadan...</b>');
  let res;
  try{
    res=await api('/diag/terminate/bulk',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({logins:logins,method:'radius'})});
  }catch(e){ if(btn)btn.disabled=false; toast('<span class="err">'+esc(e.message)+'</span>','err'); return; }
  const ids=res.jobs||[]; let done=0, failed=0;
  for(const id of ids){
    const job=await pollJob(id,null,true);
    if(!job) break;
    done++;
    const rows=((job.result||{}).results)||[];
    if(rows.some(function(r){return r.status!=='ok';})) failed++;
    toast('<b>Bulk terminate:</b> '+done+'/'+ids.length+
          (failed?(' <span class="err">(błędy: '+failed+')</span>'):'') );
  }
  if(btn)btn.disabled=false;
  toast('<b>Bulk terminate zakonczony:</b> '+done+'/'+ids.length+' OK'+
        (failed?(' <span class="err">błędy: '+failed+'</span>'):''),failed?'err':'');
  runShow(null);
}
async function showAction(id){
  let data=null;
  try{ data=await api('/diag/action/'+encodeURIComponent(id)); }
  catch(e){
    try{ const raw=await api('/actions/'+encodeURIComponent(id));
      data={kv:[{title:'Akcja '+(raw.id||id),items:flatten(raw)}]}; }
    catch(e2){ toast('<span class="err">'+esc(e2.message)+'</span>','err'); return; }
  }
  const box=document.createElement('div'); render(data,box); openModal(box.innerHTML);
}

/* ---------------- timeline ---------------- */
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
    '<span><i class="bar2 sess"></i>sesja</span><span><i class="bar2 v4"></i>IPv4</span>'+
    '<span><i class="bar2 v6"></i>IPv6 ND</span><span><i class="bar2 v6pd"></i>IPv6 PD</span>'+
    '<span><i class="bar2 band"></i>predkosc</span><span><i class="bar2 nat"></i>NAT444</span></div>';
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
      html+='<div class="bar2 '+lane.css+' '+(bar.kind||'')+'" style="left:'+left+'%;width:'+w+'%"'+
            ' data-info="'+esc(info)+'"'+
            ' title="'+esc((bar.label||'')+' | '+fmtFull(bar.from_ts)+' → '+fmtFull(bar.to_ts))+'">'+
            (w>5?esc(bar.label):'')+'</div>';
    });
    html+='</div></div>';
  });
  el.insertAdjacentHTML('beforeend','<div class="tl">'+html+'</div>');
}

/* v8-views */
const SESS_COLS=[['username','login'],['pppoe_ip','ip'],['pppoe_ip6','ip6 /64'],
  ['pppoe_ip6_dp','ip6 PD'],['user_group','User-Group'],['iface','iface'],['band','band'],
  ['uptime_human','uptime'],['router','router'],['client_id','client_id'],['state','state']];
function routerOptions(){
  return '<select id="rw"><option value="">(wszystkie)</option>'+
    ((window._routers)||[]).map(function(r){
      return '<option value="'+esc(r.name)+'">'+esc(r.name)+' ('+esc(r.host)+')</option>';}).join('')+
    '</select>';
}
function iconBtn(kind,login,ip,method,title){
  const cls = kind==='radius' ? 'r' : (kind==='ssh' ? 's' : '');
  return '<button class="icon '+cls+'" data-act="term" data-login="'+esc(login)+'"'+
    ' data-ip="'+esc(ip)+'" data-method="'+esc(method)+'" title="'+esc(title)+'">'+
    ICON[kind]+'</button>';
}
const views={
  stats: async function(el){ const d=await api('/diag/stats'); render(d,el); await drawCharts(el,d); },

  sessions: async function(el){
    el.innerHTML='<form id="fsess"><select id="f"><option>login</option><option>ip</option>'+
      '<option>client</option><option>ip6</option><option>pd</option><option>if</option>'+
      '<option>mac</option><option>band</option><option>state</option></select>'+
      '<input id="m" placeholder="fraza (puste = wszystkie)" size="26">'+routerOptions()+
      '<button class="go">szukaj</button></form>'+
      '<div class="acts"><button class="danger" id="bulk" disabled>rozłącz zaznaczone (RADIUS)</button>'+
      '<span class="dim" id="selinfo">zaznaczono: 0</span></div><div id="out"></div>';
    $('#fsess').onsubmit=runShow;
    $('#bulk').onclick=function(){ bulkTerminate(selectedLogins(), this); };
    return runShow(null);
  },

  client: async function(el){
    el.innerHTML='<form id="fcli"><input id="id" placeholder="IP lub login" size="34" required>'+
      '<label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>'+
      '<label class="dim"><input id="raw" type="checkbox"> RAW z routera</label>'+
      '<button class="go">pokaż</button></form><div id="out"></div><div id="act"></div>';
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
      '<button class="go">odśwież</button></form><div id="out"></div>';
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
      '<button class="danger">rozłącz</button></form><div id="out"></div>';
    $('#fterm').onsubmit=runTerm;
  },

  logs: async function(el){
    const now=new Date(); const ago=new Date(now.getTime()-3600000);
    const iso=function(d){ return d.toISOString().slice(0,16); };
    el.innerHTML='<form id="flogs"><label class="dim">od <input id="ls" type="datetime-local" value="'+
      iso(ago)+'"></label><label class="dim">do <input id="le" type="datetime-local" value="'+iso(now)+'"></label>'+
      '<input id="lp" placeholder="filtr tekstowy (opcjonalnie)" size="24">'+
      '<select id="lf"><option value="log">.log</option><option value="txt">.txt</option></select>'+
      '<button class="go">pobierz</button></form>'+
      '<div id="out"></div>';
    $('#flogs').onsubmit=runLogs;
    let meta=null;
    try{ meta=await api('/logs/meta'); }catch(e){}
    if(meta&&meta.files){
      const box=document.createElement('div');
      render({tables:[{title:'Pliki logow ('+esc(meta.dir)+')',
        columns:['name','size','modified'],
        rows:meta.files.map(function(f){return [f.name,f.size,f.modified];})}]},box);
      $('#out').innerHTML=box.innerHTML;
    }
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
    if(!(d.rows||[]).length){ out.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>'); selUpdate(); return false; }
    let html='<table><thead><tr><th class="c"><input type="checkbox" id="chkall"></th>'+
      SESS_COLS.map(function(c){return '<th>'+esc(c[1])+'</th>';}).join('')+
      '<th class="c">akcje</th></tr></thead><tbody>';
    d.rows.forEach(function(r){
      html+='<tr><td class="c"><input type="checkbox" class="chk" data-login="'+esc(r.username)+'"></td>'+
        SESS_COLS.map(function(c){return '<td>'+esc(r[c[0]])+'</td>';}).join('')+
        '<td class="c">'+iconBtn('radius',r.username,r.pppoe_ip,'radius','Disconnect RADIUS')+
        iconBtn('ssh',r.username,r.pppoe_ip,'ssh','cut access-user (SSH)')+
        '<button class="icon" data-act="client" data-ident="'+esc(r.username)+'" title="diagnostyka">'+ICON.diag+'</button>'+
        '<button class="icon" data-act="timeline" data-ident="'+esc(r.username)+'" title="timeline">'+ICON.time+'</button>'+
        '</td></tr>';
    });
    out.insertAdjacentHTML('beforeend',html+'</tbody></table>');
    const all=$('#chkall');
    if(all) all.onchange=function(){
      document.querySelectorAll('.chk').forEach(function(c){ c.checked=all.checked; });
      selUpdate();
    };
    document.querySelectorAll('.chk').forEach(function(c){ c.onchange=selUpdate; });
    selUpdate();
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}
function selectedLogins(){
  const out=[];
  document.querySelectorAll('.chk').forEach(function(c){ if(c.checked) out.push(c.dataset.login); });
  return out;
}
function selUpdate(){
  const n=selectedLogins().length;
  const info=$('#selinfo'); const btn=$('#bulk');
  if(info) info.textContent='zaznaczono: '+n;
  if(btn) btn.disabled = n===0;
}
async function bulkTerminate(logins,btn){
  if(!logins.length){ toast('<span class="warn">nie zaznaczono sesji</span>','warn'); return; }
  if(!confirm('Rozłączyć '+logins.length+' sesji przez RADIUS?')) return;
  if(btn) btn.disabled=true;
  let res;
  try{
    res=await api('/diag/terminate/bulk',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({logins:logins,method:'radius'})});
  }catch(e){ if(btn)btn.disabled=false; toast('<span class="err">'+esc(e.message)+'</span>','err'); return; }
  const ids=res.jobs||[]; let done=0, failed=0;
  for(const id of ids){
    const job=await pollJob(id,null,true);
    if(!job) break;
    done++;
    if((((job.result||{}).results)||[]).some(function(r){return r.status!=='ok';})) failed++;
    toast('<b>bulk terminate:</b> '+done+'/'+ids.length+
          (failed?(' <span class="err">błędy: '+failed+'</span>'):''));
  }
  if(btn) btn.disabled=false;
  toast('<b>bulk terminate zakończony:</b> '+done+'/'+ids.length+' OK'+
        (failed?(' <span class="err">błędy: '+failed+'</span>'):''), failed?'err':'');
  runShow(null);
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
      '<button class="danger" data-act="term" data-login="'+esc(login)+'" data-method="radius">'+
      'Disconnect (RADIUS)</button>'+
      '<button class="ghost" data-act="term" data-login="'+esc(login)+'" data-method="ssh">'+
      'cut access-user (SSH)</button>'+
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
    out.innerHTML='<h3>Timeline: '+esc(d.login||d.ident)+(d.ip?(' ('+esc(d.ip)+')'):'')+
      ' — '+d.days+' dni</h3>';
    drawTimeline(d,out);
    (d.notes||[]).forEach(function(n){ out.insertAdjacentHTML('beforeend','<p class="dim">'+esc(n)+'</p>'); });
    if((d.sessions||[]).length){
      render({tables:[{title:'Sesje RADIUS w oknie',
        columns:['start','stop','ip','session_id','cause','duration','rx','tx','nas'],
        align:{duration:'r',rx:'r',tx:'r'},
        rows:d.sessions.map(function(s){
          return [s.start,s.stop,s.ip,s.session_id,s.cause,s.duration,s.rx,s.tx,s.nas];})}]},out);
    }
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runNat(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML='<p class="dim">ladowanie...</p>';
  try{
    const q=new URLSearchParams({ip:$('#ip').value.trim(),days:$('#d').value,
                                 active_only:$('#act').checked});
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
      '<th>metoda</th><th>status</th><th class="r">ms</th><th>nas</th><th>błąd</th></tr></thead><tbody>';
    d.actions.forEach(function(a){
      const t=a.ts?new Date(a.ts*1000).toLocaleString('pl-PL'):'-';
      html+='<tr class="click" data-act="action" data-id="'+esc(a.id)+'"><td>'+esc(t)+'</td>'+
        '<td>'+esc(a.id)+'</td><td>'+esc(a.kind)+'</td><td>'+esc(a.login||a.username)+'</td>'+
        '<td>'+esc(a.ip)+'</td><td>'+esc(a.method||'-')+'</td>'+
        '<td class="'+(a.status==='ok'?'ok':(a.status==='error'?'err':'warn'))+'">'+esc(a.status)+'</td>'+
        '<td class="r">'+esc(a.duration_ms)+'</td><td>'+esc(a.nas||'-')+'</td>'+
        '<td>'+esc(errText(a))+'</td></tr>';
    });
    out.insertAdjacentHTML('beforeend',html+'</tbody></table>');
  }catch(e){ out.innerHTML='<pre class="err">'+esc(e.message)+'</pre>'; }
  return false;
}

async function runTerm(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const body={field:$('#f').value,match:$('#m').value,method:$('#mth').value,
              force:$('#fr').checked};
  const rw=$('#rw'); if(rw&&rw.value.trim()) body.router=rw.value.trim();
  await terminateFlow(body,ev?ev.submitter:null);
  return false;
}

function runLogs(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const q=new URLSearchParams({start:$('#ls').value,end:$('#le').value,
                               pattern:$('#lp').value,fmt:$('#lf').value});
  const link=document.createElement('a');
  link.href='/logs/download?'+q.toString();
  link.download='';
  document.body.appendChild(link); link.click(); link.remove();
  toast('<b>pobieranie logu:</b> '+esc(q.toString()));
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
  const bar=ev.target.closest ? ev.target.closest('.bar2, .bar') : null;
  if(bar && bar.dataset.info){
    try{
      const info=JSON.parse(bar.dataset.info);
      openModal('<h3>'+esc(info.lane||'')+' — '+esc(info.label||'-')+'</h3>'+
        '<div class="kv"><div>od</div><div>'+esc(info.from)+'</div>'+
        '<div>do</div><div>'+esc(info.to)+'</div></div>'+
        '<pre>'+esc(JSON.stringify(info.meta,null,2))+'</pre>');
    }catch(e){}
    return;
  }
  const el=ev.target.closest ? ev.target.closest('[data-act]') : null;
  if(!el) return;
  const act=el.dataset.act;
  if(act==='term'){
    await terminateFlow({field:'login',match:el.dataset.login,
                         method:el.dataset.method||'radius',force:false},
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
    const me=await api('/me');
    if(me&&me.principal){
      $('#who').textContent=me.principal.name+' ('+me.principal.method+
        (me.principal.team?(' / '+me.principal.team):'')+')';
      window._scopes=me.principal.scopes||[];
    }
    hideLogin();
  }catch(e){ showLogin(); return; }
  try{ const d=await api('/config/routers'); window._routers=(d&&d.routers)||[]; }
  catch(e){ window._routers=[]; }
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
# POWYZSZY STRING JEST UZUPELNIANY DALEJ (patrz fix_v8.py krok 3) - patrz uwaga nizej


# --- fix_v9: fabryka routera konsoli web (brakowalo jej w paczce v8) ---
from fastapi import APIRouter as _V9APIRouter                    # noqa: E402
from fastapi.responses import HTMLResponse as _V9HTMLResponse     # noqa: E402


def create_web_router(ctx) -> _V9APIRouter:
    """Router z konsola /ui (+ /) - montowany w api.create_app()."""
    router = _V9APIRouter()

    @router.get("/ui", response_class=_V9HTMLResponse, include_in_schema=False)
    def ui():
        return PAGE

    @router.get("/", include_in_schema=False)
    def root():
        return {"service": "mpagr", "ui": "/ui", "docs": "/docs"}

    return router
