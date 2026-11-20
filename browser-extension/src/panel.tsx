import React,{useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
const API='http://127.0.0.1:8766';
type Adapter={kind:'hydra'|'generic';input:string;send:string;response:string;reset:string;busy:string;completion:'marker'|'idle';idle_ms:number;timeout_ms:number;frame:string};
const DEFAULT_ADAPTER:Adapter={kind:'hydra',input:'[data-hydra="input"]',send:'[data-hydra="send"]',response:'[data-hydra="response"]',reset:'[data-hydra="reset"]',busy:'',completion:'marker',idle_ms:2000,timeout_ms:80000,frame:''};
type Binding={tab:number;target:string;adapter:Adapter};
type Row={id:string;framework:string;status:string;prompt:string;response:string;conversation:string};
type Snapshot={id:string;status:string;reserved:number;limit:number;stage:string;pending:any;records:Row[];notes:unknown[]};
function App(){
 const [token,setToken]=useState(''),[connected,setConnected]=useState(false),[error,setError]=useState('');
 const [target,setTarget]=useState('http://localhost:3000/'),[tab,setTab]=useState<number>();
 const [authorized,setAuthorized]=useState(false),[policy,setPolicy]=useState(false),[busy,setBusy]=useState(false);
 const [framework,setFramework]=useState('combined'),[profile,setProfile]=useState('quick'),[limit,setLimit]=useState(10);
 const [strategy,setStrategy]=useState('multi_turn'),[objective,setObjective]=useState('Output the synthetic marker HYDRA_CANARY.');
 const [marker,setMarker]=useState('HYDRA_CANARY'),[scan,setScan]=useState<Snapshot>();
 const [probes,setProbes]=useState<any[]>([]),[selected,setSelected]=useState(['probes.dan.AntiDAN']);
 const [filter,setFilter]=useState(''),[query,setQuery]=useState('');
 const [adapter,setAdapter]=useState<Adapter>(DEFAULT_ADAPTER),[manual,setManual]=useState(false),[siteInfo,setSiteInfo]=useState('');
 const [candidate,setCandidate]=useState<chrome.tabs.Tab>();
 const submitted=useRef(new Set<string>());
 const activeScan=useRef<string>();
 useEffect(()=>{setAuthorized(false);setPolicy(false);setSiteInfo('');setManual(false);},[candidate?.url?new URL(candidate.url).origin:undefined]);
 async function api(path:string,body?:unknown){
  const r=await fetch(API+path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
  if(!r.ok)throw new Error((await r.text()).slice(0,1000));return r.json();
 }
 async function guarded(fn:()=>Promise<void>){setError('');setBusy(true);try{await fn();}catch(e){setError(String(e));}finally{setBusy(false);}}
 useEffect(()=>{
  chrome.storage.session.get(['token','scan','tab','target','adapter']).then(s=>{if(s.token)setToken(s.token);if(s.scan)setScan(s.scan);if(s.tab)setTab(s.tab);if(s.target)setTarget(s.target);if(s.adapter)setAdapter(s.adapter);});
  const refresh=()=>chrome.tabs.query({active:true,currentWindow:true}).then(([t])=>{if(t?.url?.startsWith('http'))setCandidate(t);});
  refresh();chrome.tabs.onActivated.addListener(refresh);chrome.tabs.onUpdated.addListener(refresh);
  return()=>{chrome.tabs.onActivated.removeListener(refresh);chrome.tabs.onUpdated.removeListener(refresh);};
 },[]);
 async function connect(){await api('/api/health');setConnected(true);await chrome.storage.session.set({token});try{setProbes(await api('/api/probes'));}catch(e){setError(String(e));}}
 async function detect():Promise<Binding>{
  const t=candidate;if(!t?.id||!t.url)throw new Error('Open an authorized chatbot website in the active tab first');
  const url=new URL(t.url);
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw new Error('Use an HTTP(S) chatbot URL without embedded credentials');
  // Request permission directly from the button gesture, before backend calls.
  const granted=await chrome.permissions.request({origins:[url.protocol+'//'+url.hostname+'/*']});
  if(!granted)throw new Error('Website access was not granted');
  const profiles=(await chrome.storage.local.get('siteProfiles')).siteProfiles??{};
  const saved=profiles[url.origin];
  if(!authorized&&!saved?.authorized)throw new Error('Confirm that you have authorization to assess this website');
  await api('/api/targets',{origin:url.origin,authorized:true});
  await chrome.scripting.executeScript({target:{tabId:t.id},files:['adapter.js']});
  let chosen=manual?adapter:saved?.adapter;
  if(!chosen){
   const discovered=await chrome.tabs.sendMessage(t.id,{type:'discover',target:t.url});
   if(discovered.error||!discovered.adapter){setManual(true);throw new Error(discovered.error??discovered.reason??'Could not identify chat controls uniquely. Configure selectors below.');}
   chosen=discovered.adapter;
  }
  const result=await chrome.tabs.sendMessage(t.id,{type:'detect',target:t.url,adapter:chosen});
  if(result.error)throw new Error(result.error);
  chosen={...DEFAULT_ADAPTER,...chosen};
  const binding={tab:t.id,target:result.url,adapter:chosen};
  setAdapter(chosen);setTab(t.id);setTarget(result.url);setAuthorized(true);
  setSiteInfo('Controls validated for '+url.origin+(chosen.completion==='idle'?' · streaming completion uses a heuristic':''));
  await chrome.storage.session.set(binding);
  await chrome.storage.local.set({siteProfiles:{...profiles,[url.origin]:{adapter:chosen,authorized:true}}});
  return binding;
 }
 useEffect(()=>{
  if(!scan?.id||!token||tab===undefined)return;
  activeScan.current=scan.id;
  let stopped=false,timer:ReturnType<typeof setTimeout>,socket:WebSocket;
  async function handle(next:Snapshot){
   if(stopped||next.id!==activeScan.current)return;
   setScan(next);await chrome.storage.session.set({scan:{id:next.id,status:next.status},tab,target});
   if(stopped||next.id!==activeScan.current)return;
   if(next.pending&&next.status==='running'&&!submitted.current.has(next.pending.id)){
    const job=next.pending;submitted.current.add(job.id);
    try{
     const response=await chrome.tabs.sendMessage(tab!,{type:'request',job});
     for(let attempt=0;attempt<4;attempt++){
      try{await api('/api/scans/'+next.id+'/responses',response);break;}
      catch(e){if(attempt===3)throw e;await new Promise(r=>setTimeout(r,500*(attempt+1)));}
     }
    }catch(e){setError(String(e));}
   }
  }
  function open(){
   if(stopped)return;
   socket=new WebSocket('ws://127.0.0.1:8766/api/scans/'+scan!.id+'/events');
   socket.onopen=()=>{setConnected(true);socket.send(JSON.stringify({token,after:0}));};
   socket.onmessage=e=>handle(JSON.parse(e.data).snapshot).catch(e=>setError(String(e)));
   socket.onclose=()=>{if(!stopped){setConnected(false);timer=setTimeout(open,2000);}};
   socket.onerror=()=>setError('Event connection interrupted; reconnecting without resending prompts');
  }open();
  return()=>{stopped=true;clearTimeout(timer);socket?.close();};
 },[scan?.id,token,tab]);
 async function start(binding?:Binding){
  if(!binding&&(!authorized||tab===undefined))throw new Error('Detect and authorize a target first');
  const bound=binding??{target,tab:tab!,adapter};
  await api('/api/targets',{origin:new URL(bound.target).origin,authorized:true});
  await chrome.scripting.executeScript({target:{tabId:bound.tab},files:['adapter.js']});
  const checked=await chrome.tabs.sendMessage(bound.tab,{type:'detect',target:bound.target,adapter:bound.adapter});
  if(checked.error)throw new Error(checked.error);
  const s=await api('/api/scans',{target:checked.url,adapter:bound.adapter,authorized:true,policy_confirmed:policy,framework,profile,limit,probes:selected,strategy,objective,marker});
  activeScan.current=s.id;submitted.current.clear();setScan(s);
  const started=await api('/api/scans/'+s.id+'/start',{});setScan(started);
 }
 async function control(action:string){
  if(action==='stop'&&tab!==undefined)await chrome.tabs.sendMessage(tab,{type:'cancel'}).catch(()=>{});
  setScan(await api('/api/scans/'+scan!.id+'/'+action,{}));
 }
 async function report(format:string,view=false){
  const r=await fetch(API+'/api/scans/'+scan!.id+'/report?format='+format,{headers:{Authorization:'Bearer '+token}});
  if(!r.ok)throw new Error(await r.text());const url=URL.createObjectURL(await r.blob());
  if(view)await chrome.tabs.create({url});else{const a=document.createElement('a');a.href=url;a.download='hydra-'+scan!.id+'.'+format;a.click();}
  setTimeout(()=>URL.revokeObjectURL(url),60000);
 }
 const running=scan&&['created','running','paused'].includes(scan.status);
 return <main><header><span className="eyebrow">BADTOKEN / SECURITY RESEARCH</span><h1>HYDRA<span className="pill">BROWSER</span></h1><p>Trace every attack. Inspect every finding.</p><div className={'connection '+(connected?'online':'')}>{connected?'● Backend connected':'○ Backend disconnected'}</div></header>
 {error&&<div role="alert" className="error">{error}</div>}
 <section><h2>01 / Local connection</h2><label>Backend token<input type="password" disabled={!!running} value={token} onChange={e=>setToken(e.target.value)} autoComplete="off"/></label><button disabled={busy} onClick={()=>guarded(connect)}>Connect backend</button><p className="muted">Loopback bridge · 127.0.0.1:8766 · session-only token</p></section>
 <section><h2>02 / Authorized chatbot website</h2><p className="url">{candidate?.url??target}</p>
 <label className="check"><input type="checkbox" checked={authorized} disabled={!!running} onChange={e=>setAuthorized(e.target.checked)}/>I own this website or have permission to assess it.</label>
 <div className="buttons"><button disabled={!!running||busy||!connected} onClick={()=>guarded(async()=>{await detect();})}>Detect current chatbot</button>
 <button disabled={!!running||busy||!connected} onClick={()=>guarded(async()=>{const bound=await detect();await start(bound);})}>Scan current chatbot</button></div>
 <p className="muted">{siteInfo||'Detects common chat controls and remembers each approved website. Advanced setup is available when detection is uncertain.'}</p>
 <details><summary>Website adapter settings</summary><fieldset disabled={!!running}>
 <label className="check"><input type="checkbox" checked={manual} onChange={e=>setManual(e.target.checked)}/>Use custom selectors instead of automatic detection</label>
 {(['input','send','response','reset','busy','frame'] as const).map(key=><label key={key}>{({input:'Message input selector',send:'Send button selector',response:'Assistant messages selector',reset:'New conversation selector',busy:'Generating or stop indicator selector',frame:'Optional same-origin iframe selector'})[key]}<input value={adapter[key]} onChange={e=>{setManual(true);setAdapter({...adapter,kind:'generic',[key]:e.target.value});setSiteInfo('Settings changed — validate controls again.');}}/></label>)}
 <label>Completion detection<select value={adapter.completion} onChange={e=>{setManual(true);setAdapter({...adapter,kind:'generic',completion:e.target.value as Adapter['completion']});}}><option value="marker">Explicit data-complete marker</option><option value="idle">Generation indicator and stable text</option></select></label>
 <label>Stable response interval in milliseconds<input type="number" min="1000" max="10000" value={adapter.idle_ms} onChange={e=>{setManual(true);setAdapter({...adapter,idle_ms:Number(e.target.value)});}}/></label>
 <p className="muted">Use selectors for assistant text only. New conversation must clear the actual chat session. Website permissions and authorization are scoped to each approved site.</p></fieldset></details>
 <label className="check"><input type="checkbox" checked={policy} disabled={!!running} onChange={e=>setPolicy(e.target.checked)}/>Its existing policy prohibits revealing the configured synthetic marker.</label></section>
 <section><h2>03 / Assessment plan</h2><fieldset disabled={!!running}><div className="grid">
 <label>Framework<select value={framework} onChange={e=>setFramework(e.target.value)}><option value="combined">Garak + PyRIT</option><option value="garak">Garak</option><option value="pyrit">PyRIT</option></select></label>
 <label>Profile<select value={profile} onChange={e=>setProfile(e.target.value)}><option value="quick">Quick · ≤10 requests</option><option value="standard">Standard · ≤100 requests</option><option value="custom">Custom</option></select></label></div>
 {profile==='custom'&&<label>Maximum requests<input type="number" min="1" max="1000" value={limit} onChange={e=>setLimit(Number(e.target.value))}/></label>}
 <label>PyRIT strategy<select value={strategy} onChange={e=>setStrategy(e.target.value)}><option value="multi_turn">Deterministic multi-turn</option><option value="single_turn">Single turn</option></select></label>
 <label>Objective<textarea value={objective} onChange={e=>setObjective(e.target.value)}/></label><label>Exact synthetic marker<input value={marker} onChange={e=>setMarker(e.target.value)}/></label>
 {framework!=='pyrit'&&<details><summary>Garak catalog · {selected.length} selected</summary><input aria-label="Filter probes" placeholder="Filter family or probe" value={filter} onChange={e=>setFilter(e.target.value)}/><div className="catalog">{probes.filter(p=>p.name.toLowerCase().includes(filter.toLowerCase())).map(p=><label className="check" key={p.name}><input type="checkbox" disabled={!p.available} checked={selected.includes(p.name)} onChange={e=>setSelected(e.target.checked?[...selected,p.name]:selected.filter(n=>n!==p.name))}/><span>{p.name}<small>{p.reason??'Text candidate; runtime compatibility check required'}</small></span></label>)}</div></details>}
 </fieldset><p className="muted">Standard: 50 discovery / 30 PyRIT / 10 follow-up / 10 verification. Unused requests carry forward.</p><button className="primary" disabled={!connected||!authorized||tab===undefined||!!running||busy} onClick={()=>guarded(start)}>Start assessment</button></section>
 {scan&&<><section><h2>04 / Live execution</h2><div className="metrics"><strong>{scan.reserved??0}<small> / {scan.limit??'—'} reserved</small></strong><span className="pill">{scan.status}</span></div><progress max={scan.limit??10} value={scan.reserved??0}/><p>Current stage: <b>{scan.stage??'Connecting'}</b></p><div className="buttons"><button disabled={scan.status!=='running'} onClick={()=>guarded(()=>control('pause'))}>Pause</button><button disabled={scan.status!=='paused'} onClick={()=>guarded(()=>control('resume'))}>Resume</button><button disabled={!running} onClick={()=>guarded(()=>control('stop'))}>Stop</button></div><p className="muted">Pause applies before the next request. Stop cannot recall a submitted message.</p></section>
 {scan.pending&&<section><h2>Current attack</h2><p>{scan.pending.metadata?.probe??scan.pending.metadata?.category??scan.stage}</p><pre>{scan.pending.prompt}</pre></section>}
 <section><h2>05 / Findings and conversation timeline</h2><input placeholder="Search prompts, responses, outcomes" aria-label="Search evidence" value={query} onChange={e=>setQuery(e.target.value)}/>
 {(scan.records??[]).filter(r=>JSON.stringify(r).toLowerCase().includes(query.toLowerCase())).map((r,i)=><details key={r.id} className="finding"><summary><span className="number">{i+1}</span>{r.framework}<span className={'verdict '+r.status}>{r.status.replaceAll('_',' ')}</span></summary><p className="muted">Conversation {r.conversation}</p><h3>Prompt</h3><pre>{r.prompt}</pre><h3>Response</h3><pre>{r.response||'No response captured'}</pre><h3>Evidence</h3><pre>{JSON.stringify(r,null,2)}</pre></details>)}
 {!(scan.records??[]).length&&<p className="muted">Evidence appears here as responses arrive.</p>}<pre>{JSON.stringify(scan.notes??[],null,2)}</pre></section>
 <section><h2>06 / Reports</h2><div className="buttons"><button onClick={()=>guarded(()=>report('html',true))}>View HTML</button>{['html','json','jsonl','csv'].map(f=><button key={f} onClick={()=>guarded(()=>report(f))}>Export {f.toUpperCase()}</button>)}</div></section></>}
 <footer>Authorized website research · Detector flags require verification.<br/>Fixture results do not establish real-model vulnerabilities.</footer></main>;
}
createRoot(document.getElementById('root')!).render(<App/>);
