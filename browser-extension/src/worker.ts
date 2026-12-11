import {httpBase,wsBase,storedPort,validPort} from './lib/connection.ts';
type Binding={id:string;tab:number;target:string;pageId?:string};
let binding:Binding|undefined,socket:WebSocket|undefined,token='',retry:ReturnType<typeof setTimeout>|undefined,port=8766;
let handling=new Set<string>(),stopping=false,inflight:string|undefined,presenceAt=0;
let initialized:Promise<void>=Promise.resolve();
const terminal=(s:string)=>['completed','failed','stopped','interrupted'].includes(s);
const CONTRACT='hydra.browser/v3';
async function api(path:string,body?:unknown){
 const r=await fetch(httpBase(port)+path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','X-Hydra-Contract':CONTRACT},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(5000)});
 if(!r.ok)throw new Error('Backend request failed ('+r.status+')');return r.json();
}
// Best effort and throttled: tells the backend (and the dashboard) that the transport is alive. Never blocks delivery.
function presence(current?:Binding){
 if(!token||Date.now()-presenceAt<10000)return;presenceAt=Date.now();
 const version=chrome.runtime.getManifest?.().version??'';
 void api('/api/extension/presence',{surface:'worker',extension_version:version,contract:CONTRACT,bound_scan:current?.id??null,
  tab_origin:current?new URL(current.target).origin:null,profiles:[]}).catch(()=>{});
}
// A scan that ended remotely (dashboard stop, emergency stop, runtime budget) must also stop the page work in flight.
async function settle(current:Binding){
 if(inflight)await chrome.tabs.sendMessage(current.tab,{type:'cancel'}).catch(()=>{});
 inflight=undefined;
 const all=await chrome.storage.session.get(null).catch(()=>({} as Record<string,unknown>));
 const stale=Object.keys(all||{}).filter(k=>k.startsWith('delivery-'));
 if(stale.length)await chrome.storage.session.remove(stale).catch(()=>{});
}
async function interrupt(reason:string,expectedId?:string){
 if(!binding||stopping||(expectedId&&binding.id!==expectedId))return;stopping=true;
 const current=binding;clearTimeout(retry);socket?.close();
 await chrome.tabs.sendMessage(current.tab,{type:'cancel'}).catch(()=>{});inflight=undefined;
 await chrome.storage.session.set({recovery:reason,interruptedBinding:current});
 try{const snapshot=await api('/api/scans/'+current.id+'/interrupt',{reason});await chrome.storage.session.set({snapshot,scan:{id:current.id,status:snapshot.status}});await chrome.storage.session.remove('interruptedBinding');}catch{try{const old=await api('/api/scans/'+current.id);if(terminal(old.status))await chrome.storage.session.remove('interruptedBinding');}catch{/* retry only interruption on reconnect */}}
 binding=undefined;await chrome.storage.session.remove('binding');stopping=false;
}
async function handle(snapshot:any,events:any[]){
 if(!binding||stopping||snapshot.id!==binding.id)return;
 await chrome.storage.session.set({snapshot,scan:{id:snapshot.id,status:snapshot.status},events});
 if(!binding||snapshot.id!==binding.id||stopping)return;
 if(terminal(snapshot.status)){const current=binding;clearTimeout(retry);socket?.close();binding=undefined;await chrome.storage.session.remove('binding');await settle(current);return;}
 const job=snapshot.pending;if(!job||snapshot.status!=='running'||handling.has(job.id))return;
 handling.add(job.id);
 const current=binding,key='delivery-'+job.id;
 try{
  const tab=await chrome.tabs.get(current.tab);
  if(!tab.url||new URL(tab.url).origin!==new URL(current.target).origin)throw new Error('Target left approved origin [ORIGIN_CHANGED]');
  const saved=(await chrome.storage.session.get(key))[key];
  if(saved&&!saved.response)throw new Error('Delivery was interrupted; uncertain requests cannot be repeated [DELIVERY_UNCERTAIN]');
  if(!saved)await chrome.storage.session.set({[key]:{claimed:true}});
  await chrome.storage.session.set({activity:{request_id:job.id,phase:'delivering',started:Date.now()}});
  if(binding?.id!==current.id||stopping)return; // Stop may have arrived during async preparation.
  presence(current);inflight=job.id;
  const response=saved?.response??await chrome.tabs.sendMessage(current.tab,{type:'request',job});
  if(inflight===job.id)inflight=undefined;
  if(binding?.id!==current.id||stopping)return; // A cancelled older request cannot affect a newer scan.
  await chrome.storage.session.set({[key]:{response},activity:{request_id:job.id,phase:response?.error?'failed':'captured',finished:Date.now(),
   completion:response?.metadata?.completion??null,diagnostic:response?.metadata?.diagnostic??null}});
  for(let n=0;n<4;n++){
   if(binding?.id!==current.id||stopping)return;
   try{await api('/api/scans/'+current.id+'/responses',response);await chrome.storage.session.set({[key]:{acknowledged:true}});break;}
   catch(e){if(n===3)throw e;await new Promise(r=>setTimeout(r,300*(n+1)));}
  }
 }catch(e){await interrupt(String(e),current.id);}
}
function open(){
 if(!binding||stopping)return;
 const sid=binding.id,client=new WebSocket(wsBase(port)+'/api/scans/'+sid+'/events');socket=client;
 client.onopen=()=>client.send(JSON.stringify({token,after:0}));
 client.onmessage=e=>{try{const data=JSON.parse(e.data);void handle(data.snapshot,data.events).catch(()=>interrupt('Session transport failed',sid));}catch{void interrupt('Invalid backend event',sid);}};
 client.onclose=()=>{if(socket===client&&binding?.id===sid&&!stopping)retry=setTimeout(open,2000);};
 client.onerror=()=>chrome.storage.session.set({recovery:'Backend connection interrupted. No prompt will be replayed. [BACKEND_UNAVAILABLE]'});
}
async function attach(){
 await initialized;
 while(stopping)await new Promise(r=>setTimeout(r,20));
 port=await storedPort();
 const s=await chrome.storage.session.get(['token','scan','tab','target','interruptedBinding']);token=s.token||'';
 if(s.interruptedBinding&&token){try{await api('/api/scans/'+s.interruptedBinding.id+'/interrupt',{});await chrome.storage.session.remove('interruptedBinding');}catch{try{const old=await api('/api/scans/'+s.interruptedBinding.id);if(terminal(old.status))await chrome.storage.session.remove('interruptedBinding');else return;}catch{return;}}}
 if(!token||!s.scan?.id||s.tab===undefined||!s.target||terminal(s.scan.status))return;
 if(binding?.id===s.scan.id)return;
 clearTimeout(retry);socket?.close();binding={id:s.scan.id,tab:s.tab,target:s.target};handling=new Set();
 const current=binding;
 try{current.pageId=(await chrome.tabs.sendMessage(current.tab,{type:'identity'})).page_id;}catch{await interrupt('Target document unavailable; validate again.',current.id);return;}
 if(binding?.id!==current.id)return;await chrome.storage.session.set({binding});open();
}
chrome.runtime.onInstalled.addListener(()=>{
 void chrome.sidePanel.setPanelBehavior({openPanelOnActionClick:true});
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
 if(change.status){const current=binding;void chrome.tabs.sendMessage(id,{type:'identity'}).then(reply=>{if(binding?.id===current.id&&reply?.page_id!==current.pageId)void interrupt('Target document changed; validate again. [DELIVERY_UNCERTAIN]');}).catch(()=>{if(binding?.id===current.id)void interrupt('Target page refreshed or navigated; create a new assessment. [DELIVERY_UNCERTAIN]');});}
});
chrome.runtime.onMessage.addListener((message,sender,respond)=>{
 // Webpage/content scripts must never gain access to worker control or the token.
 if(sender.id!==chrome.runtime.id||sender.tab||!sender.url?.startsWith(chrome.runtime.getURL('')))return;
 if(message.type==='transport-stop'){void interrupt(String(message.reason||'Stopped from HYDRA Live')).then(()=>respond({ok:true}));return true;}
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
