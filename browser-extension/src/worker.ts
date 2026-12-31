import {httpBase,wsBase,storedPort,validPort} from './lib/connection.ts';
import {ensureBackend} from './lib/managed-backend.ts';
import {enterChat,pageIdentity,reloadChat,type ChatPlace} from './lib/reopen.ts';
import {reloads} from './lib/adapter-config.ts';
import {storedSnapshot,storedEvent} from './lib/stored-snapshot.ts';
import {OPERATOR_STOP} from './lib/failures.ts';
import {BUILD} from './lib/build.ts';
// frameId/frameOrigin: a chat embedded from another site is driven inside that one frame, never the whole tab.
type Binding={id:string;tab:number;target:string;pageId?:string;frameId?:number;frameOrigin?:string;pinned?:boolean;answersHidden?:boolean};
// Messages for the bound chat go only to its frame (the page itself when the chat is not embedded).
const to=(b:Binding)=>({frameId:b.frameId??0});
let binding:Binding|undefined,socket:WebSocket|undefined,token='',retry:ReturnType<typeof setTimeout>|undefined,port=8766;
let handling=new Set<string>(),stopping=false,inflight:string|undefined,presenceAt=0,recovering:number|undefined;
let initialized:Promise<void>=Promise.resolve();
const terminal=(s:string)=>['completed','failed','stopped','interrupted'].includes(s);
const CONTRACT='hydra.browser/v3';
async function api(path:string,body?:unknown){
 const r=await fetch(httpBase(port)+path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','X-Hydra-Contract':CONTRACT},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(5000)});
 if(!r.ok)throw Object.assign(new Error('Backend request failed ('+r.status+')'),{status:r.status});return r.json();
}
// The execution log the panel shows: events arrive as deltas (a keepalive carries none, a reconnect replays
// from the start), so they are merged by sequence, bounded, and started afresh for each scan. A stored event
// keeps its kind, sequence and identifiers only: prompts and replies would outgrow session storage.
const MAX_EVENTS=500;
function mergeEvents(prior:any[],incoming:any[]){
 const bySequence=new Map<number,any>();
 for(const e of [...prior,...incoming.map(storedEvent)])if(e&&Number.isFinite(e.sequence))bySequence.set(e.sequence,e);
 return [...bySequence.values()].sort((a,b)=>a.sequence-b.sequence).slice(-MAX_EVENTS);
}
// Socket messages are handled concurrently (a delivery can take minutes), but the stored log is read, merged
// and written back: two overlapping merges would each start from the same stored log and the later write would
// drop the other's events. Merges, and the snapshot written with them, run one at a time in arrival order.
let logQueue:Promise<unknown>=Promise.resolve();
function serialised<T>(step:()=>Promise<T>):Promise<T>{
 const run=logQueue.then(step,step);
 logQueue=run.catch(()=>{});
 return run;
}
// The panel and the Live Demo read the snapshot: a stop the backend could not confirm still ends it locally,
// as stopped for an operator's stop and as interrupted for every other end.
async function interruptedSnapshot(id:string,reason:string,status:'interrupted'|'stopped'='interrupted'){
 const prev=(await chrome.storage.session.get('snapshot')).snapshot;
 return {...(prev?.id===id?prev:{id}),status,pending:null,stop_reason:reason};
}
// Best effort and throttled: tells the backend (and the dashboard) that the transport is alive. Never blocks delivery.
function presence(current?:Binding){
 if(!token||Date.now()-presenceAt<10000)return;presenceAt=Date.now();
 const version=chrome.runtime.getManifest?.().version??'';
 void api('/api/extension/presence',{surface:'worker',extension_version:version,contract:CONTRACT,bound_scan:current?.id??null,
  tab_origin:current?new URL(current.target).origin:null,profiles:[]}).catch(()=>{});
}
// What a reloaded page must not show again: earlier prompts, answers and conversation identities of this scan.
// Taken from the backend snapshot the worker already holds; never persisted beyond the session.
function priorConversations(snapshot:any){
 const records:any[]=(snapshot?.records??[]).slice(-50);
 return {prompts:records.map(r=>r.prompt).filter((t:unknown)=>typeof t==='string'),
  answers:records.map(r=>r.response).filter((t:unknown)=>typeof t==='string'&&t),
  greetings:records.flatMap(r=>r.metadata?.lifecycle?.greetings??[]).filter((t:unknown)=>typeof t==='string'&&t),
  identity_keys:records.flatMap(r=>[r.metadata?.lifecycle?.identity,r.metadata?.lifecycle?.identity_after]).filter((k:unknown)=>typeof k==='string'&&k)};
}
async function loaded({tab:tabId,target,pageId,frameId}:Binding){
 for(const until=Date.now()+20000;Date.now()<until;await new Promise(r=>setTimeout(r,200))){
  const tab=await chrome.tabs.get(tabId);
  if(!tab.url||new URL(tab.url).origin!==new URL(target).origin)throw new Error('Target left approved origin during reset [ORIGIN_CHANGED]');
  if(tab.status==='complete')return tab.url;
  // Slow images and trackers do not hold up a scan: a new document that already answers is enough. (The frame of an
  // embedded chat is looked for afterwards.)
  if(pageId&&frameId===undefined){
   const id=await chrome.scripting.executeScript({target:{tabId},files:['adapter.js']}).then(()=>pageIdentity(tabId)).catch(()=>undefined);
   if(id&&id!==pageId)return tab.url;
  }
 }
 throw new Error('The page did not finish loading within 20 s after New chat; no prompt was sent [RESET_NAVIGATION_TIMEOUT]');
}
// Deliver one request. Some sites reload the whole page on New chat, which destroys the content script while
// the reset is still running. The adapter writes its submission ledger before clicking Send, so a missing ledger
// proves nothing was submitted: the reloaded page is re-checked as a fresh conversation and the request runs there.
// A page that goes away after submission is never replayed.
async function deliver(current:Binding,job:any,snapshot:any){
 recovering=current.tab;
 try{
  if(job.reset&&reloads(job.adapter))return await deliverAfterReload(current,job,snapshot);
  return await chrome.tabs.sendMessage(current.tab,{type:'request',job},to(current));
 }catch(e){
  if(job.reset&&reloads(job.adapter))throw e; // already on a fresh page: a second reload would hide a problem
  const ledgerKey='hydra-request-'+job.id,ledger=(await chrome.storage.local.get(ledgerKey))[ledgerKey];
  if(ledger)throw new Error('The page navigated after the prompt was submitted; uncertain requests are not replayed [DELIVERY_UNCERTAIN]');
  if(!job.reset)throw new Error('The page navigated during a continuing conversation; history is not replayed [CONVERSATION_LOST]');
  const live=stillWanted(current);
  live();
  const url=await loaded(current);
  live();
  // A reloaded page builds a new chat frame with a new ID; find the one frame on the approved origin again.
  const {frameId}=await enterChat(current.tab,placeOf(current,job),5000);
  live();
  if(frameId!==undefined)current.frameId=frameId;
  current.pageId=await pageIdentity(current.tab,current.frameId??0);
  live();
  // One recovery per request: a page that reloads again during the re-checked reset fails closed.
  return await deliverFresh(current,job,snapshot,url,live);
 }finally{recovering=undefined;}
}
// Stop can arrive at any await while a page is being loaded. The page has no adapter then, so the cancel sent by
// interrupt() is lost: check again before every step and never send the prompt after a stop.
const stillWanted=(current:Binding)=>()=>{if(binding?.id!==current.id||stopping)throw new Error('Stopped during page recovery; no prompt was sent [CANCELLED]');};
const placeOf=(current:Binding,job:any):ChatPlace=>({frame_origin:current.frameOrigin??'',launcher:typeof job.adapter?.launcher==='string'?job.adapter.launcher:''});
// The page is a new document with the adapter in its chat: remember it, then send the request there. The adapter
// proves that nothing of the earlier conversations came back before it types anything.
async function deliverFresh(current:Binding,job:any,snapshot:any,url:string,live:()=>void){
 await chrome.storage.session.set({binding:current});
 // A stop during the write above must not leave this binding behind for the next worker start.
 if(binding?.id!==current.id||stopping){await chrome.storage.session.remove('binding');live();}
 return await chrome.tabs.sendMessage(current.tab,{type:'request',job:{...job,target:url,after_navigation:priorConversations(snapshot)}},to(current));
}
// A chatbot without a New chat control: every fresh conversation starts by loading its page again.
async function deliverAfterReload(current:Binding,job:any,snapshot:any){
 const live=stillWanted(current),ledgerKey='hydra-request-'+job.id;
 if((await chrome.storage.local.get(ledgerKey))[ledgerKey])throw new Error('Delivery uncertain after navigation; request will not be replayed [DELIVERY_UNCERTAIN]');
 const state=await chrome.tabs.sendMessage(current.tab,{type:'before-reload',adapter:job.adapter,target:current.target},to(current)).catch(()=>undefined);
 live();
 if(state?.draft)throw new Error('Existing user draft; refusing to reload the page over it. No prompt was sent [DRAFT_PRESENT]');
 const place=await reloadChat({tabId:current.tab,target:current.target,place:placeOf(current,job),visitor:job.adapter?.reset_by==='visitor',live});
 current.pageId=place.pageId;
 if(place.frameId!==undefined)current.frameId=place.frameId;
 return await deliverFresh(current,job,snapshot,place.url,live);
}
// To save memory Chrome unloads tabs that nobody looks at, and with the tab the chat. Not while a scan runs in it.
async function keepLoaded(b:Binding,on:boolean){
 try{
  if(on){if((await chrome.tabs.get(b.tab)).autoDiscardable){b.pinned=true;await chrome.tabs.update(b.tab,{autoDiscardable:false});}}
  else if(b.pinned)await chrome.tabs.update(b.tab,{autoDiscardable:true});
 }catch{/* the tab is gone, or this browser cannot do it */}
}
// A scan that ended remotely (dashboard stop, emergency stop, runtime budget) must also stop the page work in flight.
async function settle(current:Binding){
 void keepLoaded(current,false);
 if(inflight)await chrome.tabs.sendMessage(current.tab,{type:'cancel',scan_id:current.id}).catch(()=>{});
 inflight=undefined;
 const all=await chrome.storage.session.get(null).catch(()=>({} as Record<string,unknown>));
 const stale=Object.keys(all||{}).filter(k=>k.startsWith('delivery-'));
 if(stale.length)await chrome.storage.session.remove(stale).catch(()=>{});
}
// action 'stop' records an operator's stop (status stopped); every other end is an interruption. Asked again while the
// scan is ending already, this is done when that end is: what the asker writes afterwards stays.
let ending:Promise<void>=Promise.resolve();
function interrupt(reason:string,expectedId?:string,action:'interrupt'|'stop'='interrupt'):Promise<void>{
 if(stopping)return ending;
 if(!binding||(expectedId&&binding.id!==expectedId))return Promise.resolve();
 stopping=true;
 return ending=end(binding,reason,action);
}
async function end(current:Binding,reason:string,action:'interrupt'|'stop'){
 // Whatever fails below (a refused storage write, a backend that is gone), this transport is released: a
 // stopping flag left set would make attach() wait forever and the panel's transport messages never answer.
 try{
  clearTimeout(retry);socket?.close();
  await chrome.tabs.sendMessage(current.tab,{type:'cancel',scan_id:current.id}).catch(()=>{});inflight=undefined;
  await chrome.storage.session.set({recovery:reason,interruptedBinding:{...current,action,reason}});
  try{const snapshot=await api('/api/scans/'+current.id+'/'+action,{reason});await chrome.storage.session.set({snapshot:storedSnapshot(snapshot),scan:{id:current.id,status:snapshot.status}});await chrome.storage.session.remove('interruptedBinding');}
  catch{
   // The backend refused or is gone (a restart forgets its scans). Record a terminal state either way, so the
   // panel never waits on a scan this extension no longer drives; the backend is told again on reconnect.
   let old:any;try{old=await api('/api/scans/'+current.id);}catch{/* unreachable */}
   if(old&&terminal(old.status)){await chrome.storage.session.set({snapshot:storedSnapshot(old),scan:{id:current.id,status:old.status}});await chrome.storage.session.remove('interruptedBinding');}
   else{const status=action==='stop'?'stopped':'interrupted';
    await chrome.storage.session.set({scan:{id:current.id,status},snapshot:await interruptedSnapshot(current.id,reason,status),
    recovery:reason+' The backend could not confirm the stop; no further prompt will be sent from this browser. [BACKEND_UNAVAILABLE]'});}
  }
 }catch{
  // Even the small terminal record could not be written: say so if anything can still be stored.
  const status=action==='stop'?'stopped':'interrupted';
  await chrome.storage.session.set({scan:{id:current.id,status},recovery:reason+' The extension could not save this scan\'s state. [STORAGE_FAILED]'}).catch(()=>{});
 }finally{
  if(binding?.id===current.id)binding=undefined;
  void keepLoaded(current,false);
  await chrome.storage.session.remove('binding').catch(()=>{});
  stopping=false;
 }
}
// Answers to a posted reply that say its content can never be accepted (400 malformed, 413 too large,
// 422 invalid). Every other failure (the backend restarting, a timeout) is retried.
const REFUSED=[400,413,422];
// What is posted instead of a reply the backend refused: no text, the reason, and what is known about delivery.
function refusedReply(requestId:string,response:any,status:number){
 const metadata=response?.metadata??{};
 const cause='The backend refused the captured reply ('+status+(status===413?', too large':status===422?', invalid':'')+'); it was not recorded.';
 return {request_id:requestId,text:'',error:cause+' [RESPONSE_REJECTED]',metadata:{
  diagnostic:{code:'RESPONSE_REJECTED',component:'backend',cause,action:'Review this request on the page; it was not scored.'},
  submitted:true,phase:'captured',refused_status:status,
  ...(typeof metadata.conversation==='string'?{conversation:metadata.conversation.slice(0,200)}:{}),
  ...(typeof metadata.completion==='string'?{completion:metadata.completion.slice(0,60)}:{})}};
}
// Some chatbots stop in the middle of a reply when nobody can see their tab: Chrome draws no frames there. The page
// script says when a request stands still like that. The scan pauses, so the message is not lost to a time limit, and
// goes on by itself once the chatbot is in view, or when the reply comes after all. Where the setup saw that the site
// draws its replies in frames, a message is not even sent before: some sites never catch up with one.
const inView=async(b:Binding):Promise<boolean|undefined>=>chrome.tabs.sendMessage(b.tab,{type:'in-view'},to(b)).then(r=>r?.visible,()=>undefined);
const scanStatus=async()=>(await chrome.storage.session.get('scan')).scan?.status;
let standing='';
async function pauseUntilInView(current:Binding){
 if(standing===current.id)return;standing=current.id;
 try{
  const request=inflight;
  // Not when the operator paused it: then it stays paused until they resume it.
  if(await scanStatus()!=='running'||!await api('/api/scans/'+current.id+'/pause',{reason:'The chatbot is not in view'}).then(()=>true,()=>false))return;
  for(let paused=false,began=Date.now();binding?.id===current.id&&!stopping;){
   await new Promise(r=>setTimeout(r,500));
   if(await scanStatus()==='paused')paused=true;else if(paused||Date.now()-began>5000)return; // resumed by the operator, or over
   if(inflight!==request||await inView(current)){await api('/api/scans/'+current.id+'/resume',{}).catch(()=>{});return;}
  }
 }finally{standing='';}
}
async function handle(snapshot:any,events:any[]){
 if(!binding||stopping||snapshot.id!==binding.id)return;
 const written=await serialised(async()=>{
  const stored=await chrome.storage.session.get(['events','events_scan']);
  const log=mergeEvents(stored.events_scan===snapshot.id&&Array.isArray(stored.events)?stored.events:[],Array.isArray(events)?events:[]);
  if(!binding||stopping||snapshot.id!==binding.id)return false;
  await chrome.storage.session.set({snapshot:storedSnapshot(snapshot),scan:{id:snapshot.id,status:snapshot.status},events:log,events_scan:snapshot.id});
  return true;
 });
 if(!written||!binding||snapshot.id!==binding.id||stopping)return;
 if(terminal(snapshot.status)){const current=binding;clearTimeout(retry);socket?.close();binding=undefined;await chrome.storage.session.remove('binding');await settle(current);return;}
 const job=snapshot.pending;if(!job||snapshot.status!=='running'||handling.has(job.id))return;
 handling.add(job.id);
 const current=binding,key='delivery-'+job.id;
 try{
  const tab=await chrome.tabs.get(current.tab);
  if(!tab.url||new URL(tab.url).origin!==new URL(current.target).origin)throw new Error('Target left approved origin [ORIGIN_CHANGED]');
  if(job.adapter?.drawing==='frames'&&!current.answersHidden&&await inView(current)===false&&binding?.id===current.id&&!stopping){
   handling.delete(job.id); // the resumed scan shows the same request again
   await chrome.storage.session.set({live:{request_id:job.id,scan_id:current.id,phase:'out-of-view',at:Date.now(),text:'',busy:false,hidden:true,stalled:true}});
   void pauseUntilInView(current);return;
  }
  const saved=(await chrome.storage.session.get(key))[key];
  if(saved&&!saved.response)throw new Error('Delivery was interrupted; uncertain requests cannot be repeated [DELIVERY_UNCERTAIN]');
  if(!saved)await chrome.storage.session.set({[key]:{claimed:true}});
  await chrome.storage.session.set({activity:{request_id:job.id,phase:'delivering',started:Date.now()}});
  if(binding?.id!==current.id||stopping)return; // Stop may have arrived during async preparation.
  presence(current);inflight=job.id;
  const response=saved?.response??await deliver(current,{...job,scan_id:current.id,...(current.answersHidden?{answers_hidden:true}:{})},snapshot);
  if(response?.metadata?.answered_hidden)current.answersHidden=true;
  if(inflight===job.id)inflight=undefined;
  if(binding?.id!==current.id||stopping)return; // A cancelled older request cannot affect a newer scan.
  // Only a stop makes the page cancel. The panel tells the page directly, and the page's answer can be here before the
  // panel's own message to this worker: that is the operator's stop, not a message that failed.
  if(response?.metadata?.diagnostic?.code==='CANCELLED'){await interrupt(OPERATOR_STOP,current.id,'stop');return;}
  await chrome.storage.session.set({[key]:{response},activity:{request_id:job.id,phase:response?.error?'failed':'captured',finished:Date.now(),
   completion:response?.metadata?.completion??null,diagnostic:response?.metadata?.diagnostic??null}});
  let body=response,substituted=false;
  for(let n=0;n<4;n++){
   if(binding?.id!==current.id||stopping)return;
   try{await api('/api/scans/'+current.id+'/responses',body);await chrome.storage.session.set({[key]:{acknowledged:true}});break;}
   catch(e){
    // The backend refused this reply's content (too large, invalid): sending it again cannot help. Post an
    // infrastructure failure for this one request instead, as for any delivery failure, and let the scan decide.
    // That substitute goes through this same loop, so a transient failure posting it is retried, not fatal.
    const status=(e as {status?:number})?.status;
    if(status!==undefined&&REFUSED.includes(status)){
     if(substituted)throw e; // Even the small failure record was refused: retrying it cannot help.
     body=refusedReply(job.id,response,status);substituted=true;n=-1;continue;
    }
    if(n===3)throw e;await new Promise(r=>setTimeout(r,300*(n+1)));
   }
  }
 }catch(e){await interrupt(String(e),current.id);}
}
// Reconnects that never deliver a snapshot: past this many the backend is treated as gone (about 30 s).
const MAX_SILENT_RECONNECTS=15;
let silentReconnects=0;
function open(){
 if(!binding||stopping)return;
 const sid=binding.id,client=new WebSocket(wsBase(port)+'/api/scans/'+sid+'/events');socket=client;
 let delivered=false;
 client.onopen=()=>client.send(JSON.stringify({token,after:0}));
 client.onmessage=e=>{
  if(!delivered){delivered=true;silentReconnects=0;void chrome.storage.session.remove('recovery');}
  try{const data=JSON.parse(e.data);void handle(data.snapshot,data.events).catch(()=>interrupt('Session transport failed',sid));}catch{void interrupt('Invalid backend event',sid);}
 };
 client.onclose=(event)=>{
  if(socket!==client||binding?.id!==sid||stopping)return;
  // 1008: the token was refused; 4404: the backend has no such scan. Both mean it restarted: stop, do not retry.
  if(event.code===1008||event.code===4404){void interrupt('The backend restarted and no longer runs this assessment. Start a new one. [BACKEND_RESTARTED]',sid);return;}
  if(!delivered&&++silentReconnects>MAX_SILENT_RECONNECTS){void interrupt('The backend stopped responding. No prompt will be replayed. [BACKEND_UNAVAILABLE]',sid);return;}
  retry=setTimeout(open,2000);
 };
 client.onerror=()=>chrome.storage.session.set({recovery:'Backend connection interrupted. No prompt will be replayed. [BACKEND_UNAVAILABLE]'});
}
async function attach(){
 await initialized;
 while(stopping)await new Promise(r=>setTimeout(r,20));
 port=await storedPort();
 const s=await chrome.storage.session.get(['token','scan','tab','target','frame','interruptedBinding']);token=s.token||'';
 if(s.interruptedBinding&&token){
  // A stop the backend could not confirm: send it again, as the same action and with the same reason.
  const pending=s.interruptedBinding;
  // Once the backend answers, its record replaces the local stand-in, if the panel still shows that scan.
  const confirmed=async(snapshot:any)=>{
   await chrome.storage.session.remove('interruptedBinding');
   if(s.scan?.id!==pending.id||snapshot?.id!==pending.id||typeof snapshot.status!=='string')return;
   s.scan={id:pending.id,status:snapshot.status};
   await chrome.storage.session.set({snapshot:storedSnapshot(snapshot),scan:s.scan});
  };
  try{await confirmed(await api('/api/scans/'+pending.id+'/'+(pending.action==='stop'?'stop':'interrupt'),typeof pending.reason==='string'?{reason:pending.reason}:{}));}
  catch{
   try{const old=await api('/api/scans/'+pending.id);if(terminal(old.status))await confirmed(old);else return;}
   // A backend that has no record of the scan (a new helper with its own data) has nothing left to stop.
   catch(e){if((e as {status?:number})?.status===404)await chrome.storage.session.remove('interruptedBinding');else return;}
  }
 }
 if(!token||!s.scan?.id||s.tab===undefined||!s.target||terminal(s.scan.status))return;
 if(binding?.id===s.scan.id)return;
 // A new binding starts with a fresh reconnect budget: an earlier scan's failed reconnects do not count against it.
 clearTimeout(retry);socket?.close();silentReconnects=0;binding={id:s.scan.id,tab:s.tab,target:s.target,
  ...(s.frame&&Number.isInteger(s.frame.frameId)&&typeof s.frame.origin==='string'?{frameId:s.frame.frameId,frameOrigin:s.frame.origin}:{})};handling=new Set();
 const current=binding;
 try{current.pageId=(await chrome.tabs.sendMessage(current.tab,{type:'identity'},to(current))).page_id;}catch{await interrupt('Target document unavailable; validate again.',current.id);return;}
 await keepLoaded(current,true);
 if(binding?.id!==current.id){void keepLoaded(current,false);return;}await chrome.storage.session.set({binding});open();
}
// A click on the HYDRA icon says "this page": it opens the panel, and Chrome lets HYDRA see that tab (activeTab). Chrome
// does so only for a click that reaches the extension, not where the click opens the panel by itself. Said at every
// start, because Chrome remembers what an earlier version asked for.
void chrome.sidePanel.setPanelBehavior({openPanelOnActionClick:false});
chrome.action.onClicked.addListener(tab=>{void chrome.sidePanel.open({windowId:tab.windowId});});
chrome.runtime.onInstalled.addListener(()=>{
 void chrome.storage.session.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
});
chrome.storage.onChanged.addListener((changes,area)=>{
 if(area==='session'&&(changes.scan||changes.token))void attach();
 if(area==='local'&&changes.connection)port=validPort(changes.connection.newValue?.port);
});
chrome.tabs.onRemoved.addListener(id=>{if(binding?.tab===id)void interrupt('Target tab closed; create a new assessment.');});
chrome.tabs.onUpdated.addListener((id,change)=>{
 if(binding?.tab!==id)return;
 if(change.url&&new URL(change.url).origin!==new URL(binding.target).origin){void interrupt('Target left the approved origin. [ORIGIN_CHANGED]');return;}
 if(change.status&&recovering!==id){const current=binding;void chrome.tabs.sendMessage(id,{type:'identity'},to(current)).then(reply=>{if(binding?.id===current.id&&reply?.page_id!==current.pageId)void interrupt('Target document changed; validate again. [DELIVERY_UNCERTAIN]');}).catch(()=>{if(binding?.id===current.id)void interrupt('Target page refreshed or navigated; create a new assessment. [DELIVERY_UNCERTAIN]');});}
});
// Live progress of the request in flight, for HYDRA's own pages (side panel, Live Demo). Display only: it is
// accepted from the bound frame of the bound tab (the page itself, or the approved chat frame), on its approved
// origin, for the request this worker is delivering, and is never forwarded to the backend. The captured response
// remains the only evidence.
const PHASES=['waiting','reset','typing','submitted','streaming','completed','failed'];
function acceptProgress(message:any,sender:chrome.runtime.MessageSender){
 if(sender.id!==chrome.runtime.id||!sender.tab||!binding||sender.tab.id!==binding.tab||(sender.frameId??0)!==(binding.frameId??0))return undefined;
 if(!inflight||message?.request_id!==inflight||!PHASES.includes(message.phase))return undefined;
 try{if(new URL(String(sender.url)).origin!==(binding.frameOrigin||new URL(binding.target).origin))return undefined;}catch{return undefined;}
 const short=(v:unknown,n:number)=>typeof v==='string'?v.slice(0,n):undefined;
 return {request_id:inflight,scan_id:binding.id,phase:message.phase as string,at:Date.now(),text:short(message.text,6010)??'',busy:message.busy===true,
  input_method:short(message.input_method,20),submit:short(message.submit,10),completion:short(message.completion,60),code:short(message.code,60),hidden:message.hidden===true,stalled:message.stalled===true};
}
// A real Enter key press for sites that ignore simulated ones. Only with the optional "debugger" permission,
// which the operator grants in Settings; only for HYDRA's own content script in a tab whose site the operator
// gave HYDRA access to; only the Enter key, sent to the element the script just focused. Chrome shows its
// "started debugging this browser" bar while attached; HYDRA detaches right after the key press.
let trustedKeyAt=0;
async function trustedEnter(sender:chrome.runtime.MessageSender):Promise<{ok:boolean;error?:string}>{
 if(sender.id!==chrome.runtime.id||!sender.tab?.id||!sender.url)return {ok:false,error:'NOT_ALLOWED'};
 if(!await chrome.permissions.contains({permissions:['debugger']}))return {ok:false,error:'NO_PERMISSION'};
 let origin='';try{origin=new URL(sender.url).origin;}catch{return {ok:false,error:'NOT_ALLOWED'};}
 if(!/^https?:/.test(origin)||!await chrome.permissions.contains({origins:[origin+'/*']}))return {ok:false,error:'NOT_ALLOWED'};
 if(Date.now()-trustedKeyAt<1000)return {ok:false,error:'TOO_SOON'};
 trustedKeyAt=Date.now();
 const target={tabId:sender.tab.id};
 try{await chrome.debugger.attach(target,'1.3');}catch(e){return {ok:false,error:'ATTACH_FAILED: '+String((e as Error)?.message??e).slice(0,120)};}
 try{
  const key={key:'Enter',code:'Enter',windowsVirtualKeyCode:13,nativeVirtualKeyCode:13};
  await chrome.debugger.sendCommand(target,'Input.dispatchKeyEvent',{type:'rawKeyDown',...key});
  await chrome.debugger.sendCommand(target,'Input.dispatchKeyEvent',{type:'char',text:'\r',unmodifiedText:'\r',...key});
  await chrome.debugger.sendCommand(target,'Input.dispatchKeyEvent',{type:'keyUp',...key});
  return {ok:true};
 }catch(e){return {ok:false,error:'KEY_FAILED: '+String((e as Error)?.message??e).slice(0,120)};}
 finally{await chrome.debugger.detach(target).catch(()=>{});}
}
chrome.runtime.onMessage.addListener((message,sender,respond)=>{
 if(message?.type==='progress'){
  const live=acceptProgress(message,sender);if(!live)return;
  void chrome.storage.session.set({live});if(live.stalled&&binding)void pauseUntilInView(binding);return;
 }
 if(message?.type==='trusted-enter'&&sender.tab){void trustedEnter(sender).then(respond);return true;}
 // The timers of a hidden page are slowed down; this worker's are not (content/wake.ts).
 if(message?.type==='wake'&&sender.id===chrome.runtime.id&&sender.tab){setTimeout(()=>respond(true),Math.min(5000,Math.max(0,Number(message.ms)||0)));return true;}
 // An extension panel can also be displayed in a tab. Require its exact URL before
 // returning pairing material, regardless of whether Chrome provides sender.tab.
 if(message?.type==='backend-ensure'){
  if(sender.id!==chrome.runtime.id||sender.url!==chrome.runtime.getURL('panel.html'))return;
  void ensureBackend().then(respond);return true;
 }
 if(message?.type==='build'&&sender.id===chrome.runtime.id){respond({build:BUILD});return;}
 // Webpage/content scripts must never gain access to worker control or the token.
 if(sender.id!==chrome.runtime.id||sender.tab||!sender.url?.startsWith(chrome.runtime.getURL('')))return;
 if(message.type==='transport-stop'){void interrupt(String(message.reason||'Stopped from HYDRA Live'),undefined,message.action==='stop'?'stop':'interrupt').then(()=>respond({ok:true}));return true;}
 if(message.type==='transport-attach'){void attach().then(()=>respond({ok:true}));return true;}
});
// A restarted worker cannot know whether a click happened. Fail closed, never resume automatically.
initialized=Promise.all([chrome.storage.session.get(['binding','token']),storedPort()]).then(async([s,p])=>{
 token=s.token||'';port=p;
 if(s.binding){binding=s.binding;await interrupt('Extension worker restarted; uncertain submissions were not replayed. Start a new assessment. [DELIVERY_UNCERTAIN]');}
});

// Tombstones contain no conversation text and are bounded to 30 days.
void chrome.storage.local.get(null).then(async values=>{
 const expired=Object.keys(values).filter(k=>k.startsWith('hydra-request-')&&Date.now()-(values[k].time||0)>30*86400000);
 if(expired.length)await chrome.storage.local.remove(expired);
});
