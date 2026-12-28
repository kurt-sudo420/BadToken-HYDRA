// Worker recovery paths found in the December 2026 audit: a stop during New-chat page recovery, and a
// backend that restarted while a scan was running. The worker runs in a vm with mocked chrome, fetch and WebSocket.
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ts=require('typescript');
const source=ts.transpileModule(fs.readFileSync(process.env.HYDRA_WORKER_SOURCE||'src/worker.ts','utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const event=()=>({addListener(){}});
const wait=ms=>new Promise(r=>setTimeout(r,ms));

function worker({session={},fetch,WebSocket,tabStatus,sendMessage}){
 const store={...session},sent=[];
 const context=vm.createContext({exports:{},URL,AbortSignal,setTimeout,clearTimeout,console,WebSocket,
  require:()=>({httpBase:()=>'http://127.0.0.1:8766',wsBase:()=>'ws://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x,
   ensureBackend:async()=>({}),findFrame:async()=>({frameId:0})}),
  fetch,
  chrome:{storage:{session:{get:async k=>{if(k===null)return {...store};const o={};for(const x of [].concat(k))if(x in store)o[x]=store[x];return o;},
    set:async v=>{Object.assign(store,v);},remove:async k=>{for(const x of [].concat(k))delete store[x];}},
    local:{get:async()=>({}),set:async()=>{},remove:async()=>{}},onChanged:event()},
   runtime:{id:'hydra-ext',onInstalled:event(),onMessage:event(),getManifest:()=>({version:'1'})},
   scripting:{executeScript:async()=>{sent.push('inject');}},
   tabs:{get:async()=>({url:'https://chat.test/',status:tabStatus()}),sendMessage:async(_t,m)=>{sent.push(m.type);return sendMessage(m);},
    onRemoved:event(),onUpdated:event()}}});
 vm.runInContext(source,context);
 return {context,store,sent};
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
 const w=worker({tabStatus:()=>'complete',sendMessage:()=>({}),fetch:async()=>{throw new TypeError('Failed to fetch');}});
 await vm.runInContext('initialized',w.context);
 vm.runInContext("token='t';binding={id:'scan1',tab:1,target:'https://chat.test/'}",w.context);
 await vm.runInContext("interrupt('Emergency stop by operator')",w.context);
 assert.equal(w.store.scan.status,'interrupted');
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
