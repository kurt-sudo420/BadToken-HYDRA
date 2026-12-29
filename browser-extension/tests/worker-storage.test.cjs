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
