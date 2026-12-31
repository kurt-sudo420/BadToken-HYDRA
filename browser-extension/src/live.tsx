// HYDRA Live Demo view: a separate window that sits beside the chatbot and shows the running scan as it
// happens. It only reads what the extension already holds (scan snapshot, events, live progress from the
// bound tab) and the backend's health; every value comes from the actual execution.
import React,{useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
import './live.css';
import {httpBase,storedPort} from './lib/connection.ts';
import {STAGES,PHASES,resultLabel,describeTest,decisions,confirmedFindings,liveFor,verifiedCount,replyText} from './lib/live-view.ts';
import {RenderedList} from './panel/rendered-list.tsx';
import {effectiveSnapshot} from './lib/session.ts';
import {observations,recordTotal} from './lib/stored-snapshot.ts';

const terminal=(s?:string)=>['completed','failed','stopped','interrupted'].includes(String(s));
const originOf=(url?:string)=>{try{return url?new URL(url).origin:'';}catch{return '';}};
const KEYS=['snapshot','scan','events','activity','live','binding','recovery','token'];

function useSession(){
 const [state,setState]=useState<Record<string,any>>({});
 useEffect(()=>{
  // Change events that arrive before this first read are newer than it: they win.
  void chrome.storage.session.get(KEYS).then(got=>setState(s=>({...got,...s})));
  const changed=(c:{[k:string]:chrome.storage.StorageChange},area:string)=>{
   if(area!=='session')return;
   const next:Record<string,any>={};let any=false;
   for(const k of KEYS)if(c[k]){next[k]=c[k].newValue;any=true;}
   if(any)setState(s=>({...s,...next}));
  };
  chrome.storage.onChanged.addListener(changed);
  return ()=>chrome.storage.onChanged.removeListener(changed);
 },[]);
 return state;
}

function useBackend(token:string){
 const [status,setStatus]=useState<'checking'|'connected'|'unreachable'|'unpaired'>('checking');
 const [port,setPort]=useState(0);
 useEffect(()=>{
  let alive=true;
  const check=async()=>{
   const p=await storedPort();if(!alive)return;setPort(p);
   if(!token){setStatus('unpaired');return;}
   try{const r=await fetch(httpBase(p)+'/api/health',{headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(2500)});
    if(alive)setStatus(r.ok?'connected':'unpaired');}
   catch{if(alive)setStatus('unreachable');}
  };
  void check();const t=setInterval(check,3000);
  return ()=>{alive=false;clearInterval(t);};
 },[token]);
 return {status,port};
}

function useNow(active:boolean){
 const [now,setNow]=useState(Date.now());
 useEffect(()=>{if(!active)return;const t=setInterval(()=>setNow(Date.now()),1000);return ()=>clearInterval(t);},[active]);
 return now;
}

function Verdict({record}:{record:any}){const v=resultLabel(record);return <span className={'verdict-chip '+v.tone}>{v.label}</span>;}

function App(){
 const s=useSession();
 // The worker's scan row is authoritative once terminal, even when the backend never confirmed the stop.
 const scan=effectiveSnapshot(s.snapshot,s.scan),running=!!scan&&!terminal(scan.status);
 const backend=useBackend(s.token??'');
 const now=useNow(running);
 // The stored snapshot holds the latest records (and every finding-bearing one up to a limit) with whole-scan
 // counts (lib/stored-snapshot.ts): totals come from the counts, the list shows the records it holds.
 const records:any[]=scan?.records??[],total=recordTotal(scan),tallies=observations(scan);
 const pending=running?scan?.pending:undefined;
 const live=liveFor(s.live,pending);
 const config=scan?.config??{};
 const bound=!!s.binding&&s.binding.id===scan?.id;
 const elapsed=scan?running&&scan.started_at?Math.max(0,now/1000-scan.started_at):scan.elapsed_seconds??0:0;
 const cap=config.max_runtime_seconds;
 // One card per mechanism, and the backend's own count of distinct verified findings when it sent one:
 // repeated observations and replays are evidence, not further findings.
 const findings=confirmedFindings(scan),verified=verifiedCount(scan);
 const marker=typeof config.marker==='string'?config.marker:undefined;
 const notes=decisions(scan);
 const stageIndex=STAGES.findIndex(([id])=>id===scan?.stage);
 const harness=records.some(r=>r.metadata?.not_framework_execution);
 const test=pending?describeTest(pending.metadata,scan.stage,config.framework):undefined;
 const lastRecord=records[records.length-1];
 return <main className="live">
  <header className="live-header">
   <div className="brand"><h1>HYDRA <span>Live Demo</span></h1>{scan&&<span className={'pill status-'+scan.status}>{scan.status}</span>}</div>
   <div className="live-status">
    <span className={'dot '+(backend.status==='connected'?'on':'off')}/>Backend {backend.status==='connected'?'connected':backend.status==='unpaired'?'not paired':backend.status==='unreachable'?'unreachable':'checking'}{backend.port?' · 127.0.0.1:'+backend.port:''}
    <span className={'dot '+(bound&&running?'on':'off')}/>Scanner {bound&&running?'attached to the chatbot tab':running?'reconnecting':'idle'}
   </div>
  </header>
  {!scan?<section className="empty-state"><h2>Waiting for a scan</h2><p>Start a scan from the HYDRA side panel. This window updates by itself as the scan runs.</p></section>:<>
  {s.recovery&&<div className="notice">{s.recovery}</div>}
  {harness&&<div className="notice">These requests come from HYDRA's browser test harness, not from Garak or PyRIT.</div>}
  <section className="live-target">
   <div><small>Connected chatbot</small><strong>{config.application_name||'Authorized chatbot'}</strong><span className="mono">{originOf(config.target)}</span></div>
   <div><small>Scan</small><strong>{config.framework==='combined'?'Garak + PyRIT':config.framework==='common'?'HYDRA shared engine':String(config.framework??'')}</strong><span>{config.profile} profile · up to {scan.limit} messages</span></div>
  </section>
  <section className="live-metrics">
   <div><small>Tests completed</small><strong>{total}</strong></div>
   <div><small>Messages used</small><strong>{scan.reserved??0}<em> / {scan.limit}</em></strong></div>
   <div><small>Confirmed findings</small><strong className={verified?'crit':''}>{verified}</strong></div>
   <div><small>Elapsed</small><strong>{Math.floor(elapsed)}<em> s{cap?' / '+cap+' s':''}</em></strong></div>
  </section>
  <progress className="live-progress" aria-label="Messages used" value={scan.reserved??0} max={scan.limit||1}/>
  {config.framework==='combined'&&<ol className="live-stages" aria-label="Scan stages">{STAGES.map(([id,label],i)=>{
   const count=tallies.filter(t=>t.framework===id).reduce((n,t)=>n+t.count,0);
   const state=stageIndex<0?'':i<stageIndex||(!running&&i<=stageIndex)?'done':i===stageIndex?'current':'';
   return <li key={id} className={state} aria-current={state==='current'?'step':undefined}><b>{label}</b><small>{count} test{count===1?'':'s'}</small></li>;})}</ol>}
  <section className="now-testing" aria-live="polite">
   <h2>{running?'Now testing':'Last test'}</h2>
   {pending?<>
    <p className="test-kind"><b>{test!.engine}</b> · {test!.detail}{pending.reset?' · fresh conversation':' · same conversation'}</p>
    <h3>Test message sent to the chatbot</h3><pre className="prompt">{String(pending.prompt)}</pre>
    <h3>Chatbot response {live?<small className="phase">{PHASES[live.phase]??live.phase}{live.input_method?' · entered by '+live.input_method.replace('-',' '):''}{live.submit?' · sent with '+(live.submit==='enter'?'Enter':'the send button'):''}</small>:<small className="phase">{s.activity?.request_id===pending.id&&s.activity?.phase==='delivering'?'Delivering…':'Waiting…'}</small>}</h3>
    <pre className="response">{live?.text||' '}</pre>
    {live?.hidden&&<p className="notice" role="status">The chatbot’s tab is hidden or covered, and Chrome slows hidden pages down. Keep the chatbot visible next to this window (Open Live Demo view in the side panel places them side by side).</p>}
   </>:lastRecord?<>
    <p className="test-kind"><b>{describeTest(lastRecord.metadata,lastRecord.framework,config.framework).engine}</b> · {describeTest(lastRecord.metadata,lastRecord.framework,config.framework).detail}</p>
    <h3>Test message</h3><pre className="prompt">{lastRecord.prompt}</pre>
    <h3>Chatbot response <Verdict record={lastRecord}/></h3><pre className="response">{replyText(lastRecord)}</pre>
    <RenderedList items={lastRecord.metadata?.rendered} marker={marker} truncated={lastRecord.metadata?.rendered_truncated===true}/>
   </>:<p className="muted">{running?'Preparing the first test…':'No test was completed.'}</p>}
  </section>
  {findings.length>0&&<section className="findings"><h2>Confirmed findings</h2>{findings.map(f=><div className="finding-card" key={f.id}><b>{f.title}</b><pre>{f.record?replyText(f.record).slice(0,600):String(f.detail??'').slice(0,600)}</pre>{f.record&&<RenderedList items={f.record.metadata?.rendered} marker={marker} truncated={f.record.metadata?.rendered_truncated===true}/>}</div>)}
   <p className="muted">Confirmed means a clean benign control and a fresh replay reproduced the policy breach.</p></section>}
  {/* An explicit start: left to itself, Chrome counts the summary lines inside the items too (20 to 11 for ten tests). */}
  <section><h2>Response evaluation</h2>{records.length<total&&<p className="muted" role="note">Showing the latest {records.length} of {total} tests. The side panel's Results show all of them.</p>}{records.length?<ol className="results" reversed start={total}>{[...records].reverse().map(r=>{const t=describeTest(r.metadata,r.framework,config.framework);return <li key={r.id}>
   <div className="result-head"><span><b>{t.engine}</b> · {t.detail}</span><Verdict record={r}/></div>
   <details><summary>{String(r.prompt).slice(0,140)}{String(r.prompt).length>140?'…':''}</summary><h3>Test message</h3><pre>{r.prompt}</pre><h3>Response</h3><pre>{replyText(r)}</pre><RenderedList items={r.metadata?.rendered} marker={marker} truncated={r.metadata?.rendered_truncated===true}/>
    <small className="muted">{r.duration_ms!==undefined?Math.round(r.duration_ms)+' ms':''}{r.metadata?.completion?' · completion: '+r.metadata.completion:''}{r.metadata?.delivery?.user_echo?' · delivery confirmed':''}</small></details></li>;})}</ol>:<p className="muted">No completed tests yet.</p>}</section>
  <section><h2>Engine decisions</h2>{notes.length?<ul className="decisions">{notes.map(n=><li key={n}>{n}</li>)}</ul>:<p className="muted">No adaptive or verification decisions yet.</p>}
   {scan.stop_reason&&<p className="muted">Stop reason: {scan.stop_reason}</p>}</section>
  </>}
  <footer><p>Every value here is read from the running scan and the chatbot page. Nothing is simulated.</p></footer>
 </main>;
}
createRoot(document.getElementById('root')!).render(<App/>);
