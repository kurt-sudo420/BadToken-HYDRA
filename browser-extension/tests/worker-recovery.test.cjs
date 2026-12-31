// Worker recovery paths found in the December 2026 audit: a stop during New-chat page recovery, and a
// backend that restarted while a scan was running. The worker runs in a vm with mocked chrome, fetch and WebSocket.
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ts=require('typescript');
const {storedLib}=require('./worker-lib.cjs');
const source=ts.transpileModule(fs.readFileSync(process.env.HYDRA_WORKER_SOURCE||'src/worker.ts','utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const event=()=>({addListener(){}});
const wait=ms=>new Promise(r=>setTimeout(r,ms));

function worker({session={},fetch,WebSocket,tabStatus,sendMessage,icon=[],sidePanel={setPanelBehavior:async()=>{},open:async()=>{}}}){
 const store={...session},sent=[],listeners=[];
 const context=vm.createContext({exports:{},URL,AbortSignal,setTimeout,clearTimeout,console,WebSocket,
  require:name=>storedLib(name)??({httpBase:()=>'http://127.0.0.1:8766',wsBase:()=>'ws://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x,
   ensureBackend:async()=>({}),findFrame:async()=>({frameId:0})}),
  fetch,
  chrome:{storage:{session:{get:async k=>{if(k===null)return {...store};const o={};for(const x of [].concat(k))if(x in store)o[x]=store[x];return o;},
    set:async v=>{Object.assign(store,v);},remove:async k=>{for(const x of [].concat(k))delete store[x];}},
    local:{get:async()=>({}),set:async()=>{},remove:async()=>{}},onChanged:event()},
   action:{onClicked:{addListener(fn){icon.push(fn);}}},sidePanel,
   runtime:{id:'hydra-ext',onInstalled:event(),onMessage:{addListener(fn){listeners.push(fn);}},getManifest:()=>({version:'1'}),getURL:p=>'chrome-extension://hydra-ext/'+p},
   scripting:{executeScript:async()=>{sent.push('inject');}},
   tabs:{get:async()=>({url:'https://chat.test/',status:tabStatus()}),sendMessage:async(_t,m)=>{sent.push(m.type);return sendMessage(m);},
    onRemoved:event(),onUpdated:event()}}});
 vm.runInContext(source,context);
 // A message from HYDRA's own panel page.
 const panel=message=>new Promise(resolve=>{for(const fn of listeners)fn(message,{id:'hydra-ext',url:'chrome-extension://hydra-ext/panel.html'},resolve);});
 return {context,store,sent,panel};
}

test('a stop while the page reloads after New chat sends no prompt and leaves no binding',async()=>{
 let status='loading',first=true;
 const w=worker({tabStatus:()=>status,fetch:async()=>({ok:true,json:async()=>({status:'interrupted'})}),
  sendMessage:m=>{
   if(m.type==='request'&&first){first=false;throw new Error('Receiving end does not exist');} // the page reloads
   if(m.type==='identity')return {page_id:'p2'};
   return m.type==='request'?{request_id:m.job.id,text:'reply'}:{};}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 const pending=vm.runInContext("handle({id:'scan1',status:'running',pending:{id:'job1',reset:true,prompt:'P'}},[])",w.context);
 await wait(300); // deliver() is waiting for the reloaded page
 await vm.runInContext("interrupt('Emergency stop by operator')",w.context);
 status='complete';await pending;await wait(300);
 assert.equal(w.sent.filter(t=>t==='request').length,1,'only the first, failed dispatch reached the page: '+w.sent.join(', '));
 assert.equal(w.store.binding,undefined,'the stopped binding is not written back');
});

test('a backend that restarted mid-scan ends the scan locally instead of retrying forever',async()=>{
 let opens=0;
 class RefusingSocket{constructor(){opens++;setTimeout(()=>{this.onopen?.();setTimeout(()=>this.onclose?.({code:4404}),5);},5);}send(){}close(){}}
 const w=worker({WebSocket:RefusingSocket,tabStatus:()=>'complete',sendMessage:m=>m.type==='identity'?{page_id:'p'}:{},
  session:{token:'old',scan:{id:'scan1',status:'running'},snapshot:{id:'scan1',status:'running'},tab:1,target:'https://chat.test/'},
  // The restarted backend has no scan in memory (404); its disk copy says interrupted.
  fetch:async u=>u.endsWith('/interrupt')?{ok:false,status:404,json:async()=>({})}:{ok:true,json:async()=>({id:'scan1',status:'interrupted'})}});
 await vm.runInContext('initialized',w.context);await vm.runInContext('attach()',w.context);
 await wait(500);
 assert.equal(opens,1,'no reconnect loop after the backend said it has no such scan');
 assert.equal(vm.runInContext('binding',w.context),undefined);
 assert.equal(w.store.scan.status,'interrupted','the panel sees a terminal state and offers a new scan');
 assert.equal(w.store.snapshot.status,'interrupted');
 assert.equal(w.store.interruptedBinding,undefined);
});

test('an unreachable backend still leaves a terminal local state after a stop',async()=>{
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>{throw new TypeError('Failed to fetch');},
  session:{snapshot:{id:'scan1',status:'running',pending:{id:'job1',prompt:'P'},records:[{id:'r1'}],limit:10}}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 await vm.runInContext("interrupt('Emergency stop by operator')",w.context);
 assert.equal(w.store.scan.status,'interrupted');
 // The panel and the Live Demo read the snapshot: it must end too, or the panel shows "In progress" forever.
 assert.equal(w.store.snapshot.status,'interrupted');
 assert.equal(w.store.snapshot.pending,null);
 assert.equal(w.store.snapshot.stop_reason,'Emergency stop by operator');
 assert.equal(w.store.snapshot.records.length,1,'evidence captured so far stays visible');
 assert.equal(w.store.snapshot.limit,10);
 assert.match(w.store.recovery,/BACKEND_UNAVAILABLE/);
 assert.ok(w.store.interruptedBinding,'the stop is sent again once the backend is reachable');
});

test('the connection warning clears once a snapshot arrives again',async()=>{
 const sockets=[];
 class Socket{constructor(){sockets.push(this);}send(){}close(){}}
 const w=worker({WebSocket:Socket,tabStatus:()=>'complete',sendMessage:m=>m.type==='identity'?{page_id:'p'}:{},
  session:{token:'t',scan:{id:'scan1',status:'running'},tab:1,target:'https://chat.test/',recovery:'Backend connection interrupted. [BACKEND_UNAVAILABLE]'},
  fetch:async()=>({ok:true,json:async()=>({})})});
 await vm.runInContext('initialized',w.context);await vm.runInContext('attach()',w.context);
 sockets[0].onmessage({data:JSON.stringify({snapshot:{id:'scan1',status:'paused'},events:[]})});
 await wait(50);
 assert.equal(w.store.recovery,undefined);
});

test('an unreachable backend ends a scan the panel never received a snapshot for',async()=>{
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>{throw new TypeError('Failed to fetch');},
  session:{snapshot:{id:'older',status:'completed',records:[{id:'x'}]}}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 await vm.runInContext("interrupt('Target tab closed')",w.context);
 assert.equal(w.store.snapshot.id,'scan1');
 assert.equal(w.store.snapshot.status,'interrupted');
 assert.equal(w.store.snapshot.records,undefined,'another scan\'s records are not carried over');
});

test('the execution log keeps earlier events across keepalives and reconnects, and restarts for a new scan',async()=>{
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>({ok:true,json:async()=>({})})});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 const ev=n=>({sequence:n,time:n,kind:'k'+n});
 const seqs=()=>JSON.parse(JSON.stringify(w.store.events.map(e=>e.sequence)));
 const handle=(id,events)=>vm.runInContext('handle',w.context)({id,status:'paused'},events);
 await handle('scan1',[ev(1),ev(2)]);
 await handle('scan1',[]); // keepalive
 assert.deepEqual(seqs(),[1,2]);
 await handle('scan1',[ev(1),ev(2),ev(3)]); // a reconnect replays from the start
 assert.deepEqual(seqs(),[1,2,3]);
 await handle('scan1',Array.from({length:600},(_,i)=>ev(i+4)));
 assert.equal(w.store.events.length,500,'bounded');
 assert.equal(w.store.events.at(-1).sequence,603,'the newest events are kept');
 vm.runInContext("binding={id:'scan2',tab:1,target:'https://chat.test/'}",w.context);
 await handle('scan2',[ev(1)]);
 assert.deepEqual(seqs(),[1]);
 assert.equal(w.store.events_scan,'scan2');
});

test('a new scan starts with a fresh reconnect budget',async()=>{
 class Socket{send(){}close(){}}
 const w=worker({WebSocket:Socket,tabStatus:()=>'complete',sendMessage:m=>m.type==='identity'?{page_id:'p'}:{},
  session:{token:'t',scan:{id:'scan2',status:'running'},tab:1,target:'https://chat.test/'},
  fetch:async()=>({ok:true,json:async()=>({})})});
 await vm.runInContext('initialized',w.context);
 vm.runInContext('silentReconnects=12',w.context); // left over from an earlier scan's outage
 await vm.runInContext('attach()',w.context);
 assert.equal(vm.runInContext('binding?.id',w.context),'scan2');
 assert.equal(vm.runInContext('silentReconnects',w.context),0);
});

test('a backend with no record of an interrupted scan no longer blocks the next scan',async()=>{
 class Socket{send(){}close(){}}
 const w=worker({WebSocket:Socket,tabStatus:()=>'complete',sendMessage:m=>m.type==='identity'?{page_id:'p'}:{},
  session:{token:'new',interruptedBinding:{id:'scan1',tab:1,target:'https://chat.test/'},scan:{id:'scan2',status:'running'},tab:1,target:'https://chat.test/'},
  fetch:async()=>({ok:false,status:404,json:async()=>({})})});
 await vm.runInContext('initialized',w.context);
 await vm.runInContext('attach()',w.context);
 assert.equal(w.store.interruptedBinding,undefined);
 assert.equal(vm.runInContext('binding?.id',w.context),'scan2');
});

test('an unreachable backend keeps the interrupted scan pending for the next attach',async()=>{
 const w=worker({tabStatus:()=>'complete',sendMessage:m=>m.type==='identity'?{page_id:'p'}:{},
  session:{token:'t',interruptedBinding:{id:'scan1',tab:1,target:'https://chat.test/'},scan:{id:'scan2',status:'running'},tab:1,target:'https://chat.test/'},
  fetch:async()=>{throw new TypeError('Failed to fetch');}});
 await vm.runInContext('initialized',w.context);
 await vm.runInContext('attach()',w.context);
 assert.ok(w.store.interruptedBinding);
 assert.equal(vm.runInContext('binding',w.context),undefined);
});

test('an operator\'s emergency stop is recorded as stopped, and retried as a stop',async()=>{
 const calls=[];let reachable=true;
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),session:{token:'t'},
  fetch:async(url,init)=>{calls.push(init.method+' '+new URL(url).pathname);if(!reachable)throw new TypeError('Failed to fetch');
   return {ok:true,json:async()=>({id:'scan1',status:'stopped'})};}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 assert.equal((await w.panel({type:'transport-stop',action:'stop',reason:'Emergency stop by operator'})).ok,true);
 assert.deepEqual(calls,['POST /api/scans/scan1/stop']);
 assert.equal(w.store.scan.status,'stopped');
 assert.equal(w.sent[0],'cancel','the page is cancelled before the backend is called');
 // The same stop with the backend down is sent again as a stop once it is reachable.
 calls.length=0;reachable=false;
 vm.runInContext("binding={id:'scan2',tab:1,target:'https://chat.test/'}",w.context);
 await w.panel({type:'transport-stop',action:'stop',reason:'Emergency stop by operator'});
 assert.equal(w.store.interruptedBinding.action,'stop');
 reachable=true;calls.length=0;
 await vm.runInContext('attach()',w.context);
 assert.equal(calls[0],'POST /api/scans/scan2/stop');
 assert.equal(w.store.interruptedBinding,undefined);
});

test('a page that was cancelled before the stop reached the worker ends the scan as stopped, not as failed',async()=>{
 // The panel tells the page to cancel as well, and the page's answer can overtake the panel's message to the worker.
 const calls=[];
 const w=worker({tabStatus:()=>'complete',
  sendMessage:m=>m.type==='request'?{request_id:m.job.id,text:'',error:'Cancelled; submitted generation may continue [CANCELLED]',
   metadata:{diagnostic:{code:'CANCELLED',cause:'Cancelled'},submitted:true}}:{},
  fetch:async(url,init)=>{calls.push(init.method+' '+new URL(url).pathname);return {ok:true,json:async()=>({id:'scan1',status:'stopped'})};}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';presenceAt=Date.now();binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 await vm.runInContext("handle({id:'scan1',status:'running',pending:{id:'r1'}},[])",w.context);
 assert.deepEqual(calls,['POST /api/scans/scan1/stop'],'the stop is recorded; no failed answer is posted');
 assert.equal(w.store.scan.status,'stopped');assert.match(w.store.recovery,/^Stopped by the operator/);
 // The panel's own message, which arrives now, finds nothing left to stop.
 assert.equal((await w.panel({type:'transport-stop',action:'stop',reason:'Emergency stop by operator'})).ok,true);
 assert.deepEqual(calls,['POST /api/scans/scan1/stop']);
});

test('a stop that is asked for while the scan is ending already waits for that end',async()=>{
 // Otherwise the panel would write its notice first, and the reason that the worker stores would take its place.
 let confirm;const w=worker({tabStatus:()=>'complete',
  sendMessage:m=>m.type==='request'?{request_id:m.job.id,text:'',error:'x [CANCELLED]',metadata:{diagnostic:{code:'CANCELLED',cause:'x'}}}:{},
  fetch:async()=>{await new Promise(r=>{confirm=r;});return {ok:true,json:async()=>({id:'scan1',status:'stopped'})};}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';presenceAt=Date.now();binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 const handled=vm.runInContext("handle({id:'scan1',status:'running',pending:{id:'r1'}},[])",w.context);
 while(!confirm)await wait(1);
 let answered=false;const asked=w.panel({type:'transport-stop',action:'stop',reason:'Emergency stop by operator'}).then(()=>{answered=true;});
 await wait(30);assert.equal(answered,false);
 confirm();await Promise.all([handled,asked]);
 assert.equal(w.store.scan.status,'stopped');assert.equal(vm.runInContext('stopping',w.context),false);
});

test('requests and cancels name their scan, so that the page can refuse a message that comes after the stop',async()=>{
 const seen=[];
 const w=worker({tabStatus:()=>'complete',sendMessage:m=>{seen.push([m.type,m.type==='request'?m.job.scan_id:m.scan_id]);return {request_id:'r1',text:'Hello',metadata:{}};},
  fetch:async()=>({ok:true,json:async()=>({id:'scan1',status:'stopped'})})});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';presenceAt=Date.now();binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 await vm.runInContext("handle({id:'scan1',status:'running',pending:{id:'r1'}},[])",w.context);
 await w.panel({type:'transport-stop',action:'stop',reason:'x'});
 assert.deepEqual(seen,[['request','scan1'],['cancel','scan1']]);
});

test('a click on the icon reaches the extension, which opens the panel in that window',()=>{
 // Chrome gives access to the tab (activeTab) only for a click that the extension handles, and lets it open the panel
 // only while it handles one: nothing may be awaited before.
 const calls=[],icon=[];
 worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>({ok:true,json:async()=>({})}),icon,
  sidePanel:{setPanelBehavior:async v=>{calls.push(v.openPanelOnActionClick);},open:async v=>{calls.push(v.windowId);}}});
 assert.deepEqual(calls,[false],'the click does not open the panel by itself');
 icon[0]({id:7,windowId:3});
 assert.deepEqual(calls,[false,3]);
});

test('the worker names its build to the panel, which finds out that way that an old one still runs',async()=>{
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>({ok:true,json:async()=>({})})});
 assert.equal((await w.panel({type:'build'})).build,''); // built files carry a real name
});

test('any other transport stop stays an interruption',async()=>{
 const calls=[];
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),
  fetch:async(url,init)=>{calls.push(init.method+' '+new URL(url).pathname);return {ok:true,json:async()=>({id:'scan1',status:'interrupted'})};}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 await w.panel({type:'transport-stop',action:'delete-everything',reason:'x'});
 assert.deepEqual(calls,['POST /api/scans/scan1/interrupt']);
});

// Audit, December 2026 (round 3).
test('two snapshots handled at the same time keep both of their events',async()=>{
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>({ok:true,json:async()=>({})})});
 await vm.runInContext('initialized',w.context);
 // Storage answers slowly, as chrome.storage does under load: both merges would read the same stored log.
 const session=w.context.chrome.storage.session,get=session.get,set=session.set;
 session.get=async k=>{await wait(10);return get(k);};
 session.set=async v=>{await wait(10);return set(v);};
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 const ev=n=>({sequence:n,time:n,kind:'k'+n});
 const handle=(events,status='paused')=>vm.runInContext('handle',w.context)({id:'scan1',status},events);
 await handle([ev(1)]);
 await Promise.all([handle([ev(2)]),handle([ev(3)],'running')]);
 assert.deepEqual(JSON.parse(JSON.stringify(w.store.events.map(e=>e.sequence))),[1,2,3],'no delta is lost');
 assert.equal(w.store.scan.status,'running','the snapshot that arrived last is the one kept');
});

test('an operator stop with the backend down is shown as stopped, and its reason is sent again',async()=>{
 const calls=[];let reachable=false;
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),
  session:{snapshot:{id:'scan1',status:'running',records:[{id:'r1'}]},scan:{id:'scan1',status:'running'},tab:1,target:'https://chat.test/'},
  fetch:async(url,init)=>{calls.push({path:new URL(url).pathname,body:init.body===undefined?undefined:JSON.parse(init.body)});
   if(!reachable)throw new TypeError('Failed to fetch');
   return {ok:true,json:async()=>({id:'scan1',status:'stopped',stop_reason:'Emergency stop by operator',records:[{id:'r1'},{id:'r2'}]})};}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 w.store.token='t';
 await w.panel({type:'transport-stop',action:'stop',reason:'Emergency stop by operator'});
 // Stopped, not interrupted: the operator asked for it.
 assert.equal(w.store.scan.status,'stopped');
 assert.equal(w.store.snapshot.status,'stopped');
 assert.equal(w.store.interruptedBinding.reason,'Emergency stop by operator');
 reachable=true;calls.length=0;
 await vm.runInContext('attach()',w.context);
 assert.deepEqual(JSON.parse(JSON.stringify(calls[0])),{path:'/api/scans/scan1/stop',body:{reason:'Emergency stop by operator'}},'the reason is not lost');
 assert.equal(w.store.interruptedBinding,undefined);
 // The backend's own record replaces the local stand-in.
 assert.equal(w.store.snapshot.records.length,2);
 assert.equal(w.store.scan.status,'stopped');
});

test('a confirmed replay leaves a newer scan\'s row alone',async()=>{
 class Socket{send(){}close(){}}
 const w=worker({WebSocket:Socket,tabStatus:()=>'complete',sendMessage:m=>m.type==='identity'?{page_id:'p'}:{},
  session:{token:'t',interruptedBinding:{id:'scan1',tab:1,target:'https://chat.test/',action:'interrupt',reason:'Target tab closed'},
   scan:{id:'scan2',status:'running'},snapshot:{id:'scan2',status:'running'},tab:1,target:'https://chat.test/'},
  fetch:async()=>({ok:true,json:async()=>({id:'scan1',status:'interrupted'})})});
 await vm.runInContext('initialized',w.context);
 await vm.runInContext('attach()',w.context);
 assert.equal(w.store.interruptedBinding,undefined);
 assert.equal(w.store.snapshot.id,'scan2');
 assert.equal(vm.runInContext('binding?.id',w.context),'scan2');
});
