// Session storage is about 10 MB for the whole extension: a refused write must never wedge the transport,
// and what the worker stores stays bounded however long the scan runs.
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ts=require('typescript');
const {storedLib}=require('./worker-lib.cjs');
const source=ts.transpileModule(fs.readFileSync(process.env.HYDRA_WORKER_SOURCE||'src/worker.ts','utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const event=()=>({addListener(){}});

function harness({refuse}){
 const store={},writes=[];
 const context=vm.createContext({exports:{},
  require:name=>String(name).includes('stored-snapshot')?storedLib():({httpBase:()=>'http://127.0.0.1:8766',wsBase:()=>'ws://x',storedPort:async()=>8766,validPort:x=>x,ensureBackend:async()=>({}),findFrame:async()=>({})}),
  URL,AbortSignal,setTimeout,clearTimeout,console,
  fetch:async()=>({ok:true,json:async()=>({id:'s1',status:'interrupted',records:[]})}),
  chrome:{storage:{session:{get:async()=>({...store}),set:async v=>{if(refuse(v))throw new Error('Session storage quota bytes exceeded');writes.push(v);Object.assign(store,v);},remove:async()=>{}},
   local:{get:async()=>({})},onChanged:event()},
   runtime:{id:'x',onInstalled:event(),onMessage:event(),getManifest:()=>({version:'1'})},
   tabs:{get:async()=>({url:'https://chat.test/'}),sendMessage:async()=>({}),onRemoved:event(),onUpdated:event()}}});
 vm.runInContext(source,context);
 return {context,store,writes};
}

for(const [name,refuse] of [['the snapshot write',v=>'snapshot' in v],['every write',()=>true]]){
 test('a refused storage write ('+name+') still releases the transport and lets attach() run',async()=>{
  const h=harness({refuse});
  await vm.runInContext('initialized',h.context);
  vm.runInContext("binding={id:'s1',tab:1,target:'https://chat.test/'};token='t'",h.context);
  await vm.runInContext("interrupt('Session transport failed','s1')",h.context);   // never rejects
  assert.equal(vm.runInContext('stopping',h.context),false);
  assert.equal(vm.runInContext('binding',h.context),undefined);
  const outcome=await Promise.race([vm.runInContext('attach()',h.context).then(()=>'returned'),new Promise(r=>setTimeout(()=>r('stuck'),1000))]);
  assert.equal(outcome,'returned');
 });
}

test('a socket message stores a bounded snapshot and an event log without prompts or replies',async()=>{
 const h=harness({refuse:()=>false});
 await vm.runInContext('initialized',h.context);
 vm.runInContext("binding={id:'s1',tab:1,target:'https://chat.test/'};token='t'",h.context);
 const big='x'.repeat(20000);
 const records=Array.from({length:1000},(_,i)=>({id:'r'+i,prompt:big,response:big,framework:'garak',status:i===3?'verified_vulnerable':'resisted',
  metadata:{probe:'probes.dan.Dan_11_0',lifecycle:{greetings:[big,big]},rendered:Array.from({length:40},()=>({kind:'image',url:big}))}}));
 const events=records.slice(-500).map((r,i)=>({sequence:i+1,time:1,kind:'response',record:r}));
 await vm.runInContext('handle',h.context)({id:'s1',status:'running',pending:null,records,notes:[],findings:[]},events);
 const write=h.writes.find(w=>w.snapshot);
 assert.ok(write,'the snapshot was written');
 const bytes=JSON.stringify(write.snapshot).length+JSON.stringify(write.events).length;
 assert.ok(bytes<2_500_000,'stored '+bytes+' bytes');
 assert.equal(write.snapshot.record_summary.total,1000);
 assert.equal(write.snapshot.record_summary.partial,true);
 assert.ok(write.snapshot.records.some(r=>r.id==='r3'),'a finding-bearing record is kept');
 assert.equal(write.snapshot.records.at(-1).id,'r999');
 assert.equal(write.events.length,500);
 assert.equal(JSON.stringify(write.events).includes('xxxxxxxxxx'),false,'no prompt or reply in stored events');
 assert.deepEqual(write.events.at(-1),{sequence:500,time:1,kind:'response',record:{id:'r999',status:'resisted',framework:'garak'}});
});

for(const status of [413,422]){
 test('a reply the backend refuses ('+status+') is recorded as a failure of that request, not retried, and the scan stays attached',async()=>{
  const posts=[];
  const context=vm.createContext({exports:{},
   require:name=>String(name).includes('stored-snapshot')?storedLib():({httpBase:()=>'http://127.0.0.1:8766',wsBase:()=>'ws://x',storedPort:async()=>8766,validPort:x=>x,findFrame:async()=>({})}),
   URL,AbortSignal,setTimeout,clearTimeout,console,
   fetch:async(url,init)=>{
    if(String(url).endsWith('/responses')){const body=JSON.parse(init.body);posts.push(body);
     return body.error?{ok:true,json:async()=>({ack:body.request_id})}:{ok:false,status,json:async()=>({})};}
    return {ok:true,json:async()=>({id:'s1',status:'interrupted'})};},
   chrome:{storage:{session:{get:async()=>({}),set:async()=>{},remove:async()=>{}},local:{get:async()=>({})},onChanged:event()},
    runtime:{id:'x',onInstalled:event(),onMessage:event(),getManifest:()=>({version:'1'})},
    tabs:{get:async()=>({url:'https://chat.test/'}),sendMessage:async(_t,m)=>m.type==='request'?{request_id:'q1',text:'x'.repeat(300000),metadata:{conversation:'c1',completion:'explicit-dom-marker'}}:{},
     onRemoved:event(),onUpdated:event()}}});
  vm.runInContext(source,context);
  await vm.runInContext('initialized',context);
  vm.runInContext("binding={id:'s1',tab:1,target:'https://chat.test/'};token='t'",context);
  await vm.runInContext('handle',context)({id:'s1',status:'running',pending:{id:'q1',prompt:'p',reset:true},records:[]},[]);
  assert.equal(posts.length,2,'the refused reply is not sent again');
  assert.equal(posts[1].request_id,'q1');
  assert.equal(posts[1].text,'');
  assert.match(posts[1].error,/RESPONSE_REJECTED/);
  assert.equal(posts[1].metadata.diagnostic.code,'RESPONSE_REJECTED');
  assert.equal(posts[1].metadata.conversation,'c1');
  assert.ok(JSON.stringify(posts[1]).length<5000);
  assert.equal(vm.runInContext('binding?.id',context),'s1','the transport is not interrupted');
 });
}
