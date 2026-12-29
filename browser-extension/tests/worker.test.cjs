const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ts=require('typescript');
const {storedLib}=require('./worker-lib.cjs');
const source=ts.transpileModule(fs.readFileSync(process.env.HYDRA_WORKER_SOURCE||'src/worker.ts','utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const event=()=>({addListener(){}});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b});return {promise,resolve,reject};};
async function harness(prepare=false){
 const reply=deferred(),tab=deferred(),writes=[],requests=[],deliveries=[];
 const context=vm.createContext({exports:{},require:name=>String(name).includes('stored-snapshot')?storedLib():({httpBase:()=> 'http://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x}),
  URL,AbortSignal,setTimeout,clearTimeout,console,
  fetch:async(url)=>{requests.push(url);return {ok:true,json:async()=>({status:'interrupted'})};},
  chrome:{storage:{session:{get:async()=>({}),set:async v=>writes.push(v),remove:async()=>{}},local:{get:async()=>({})},onChanged:event()},
   runtime:{id:'hydra-ext',onInstalled:event(),onMessage:event()},tabs:{get:async()=>prepare?tab.promise:({url:'https://chat.test/'}),sendMessage:(_id,m)=>{if(m.type==='request')deliveries.push(m.job.id);return reply.promise;},onRemoved:event(),onUpdated:event()}}});
 vm.runInContext(source,context);await vm.runInContext('initialized',context);
 vm.runInContext("binding={id:'old',tab:1,target:'https://chat.test/'}",context);
 const pending=vm.runInContext("handle({id:'old',status:'running',pending:{id:'request-old'}},[])",context);
 await new Promise(r=>setTimeout(r,0));
 vm.runInContext("binding={id:'new',tab:1,target:'https://chat.test/'}",context);
 return {context,reply,tab,writes,requests,deliveries,pending};
}
test('an old response failure never interrupts a newly attached scan',async()=>{
 const h=await harness();h.reply.reject(new Error('Old request cancelled'));await h.pending;
 assert.equal(vm.runInContext('binding.id',h.context),'new');
 assert.equal(h.requests.length,0);
 assert.equal(h.writes.some(w=>w.interruptedBinding),false);
});
test('an old successful response never overwrites the new scan activity',async()=>{
 const h=await harness();h.reply.resolve({request_id:'request-old',text:'old reply'});await h.pending;
 assert.equal(vm.runInContext('binding.id',h.context),'new');
 assert.equal(h.requests.length,0);
 assert.equal(h.writes.some(w=>w.activity?.phase==='captured'),false);
});

test('stop or binding replacement during preparation prevents page dispatch',async()=>{
 const h=await harness(true);
 h.tab.resolve({url:'https://chat.test/'});h.reply.resolve({request_id:'request-old',text:'unexpected'});
 await h.pending;
 assert.deepEqual(h.deliveries,[]);
 assert.equal(h.requests.length,0);
});

test('live progress is accepted only from the bound tab, top frame and approved origin, for the request in flight',async()=>{
 const h=await harness();
 vm.runInContext("inflight='request-new'",h.context);
 const id=vm.runInContext('chrome.runtime.id',h.context);
 const sender=(o={})=>({id,tab:{id:1},frameId:0,url:'https://chat.test/c/1',...o});
 const accept=(m,s)=>vm.runInContext('acceptProgress',h.context)(m,s);
 const ok=accept({request_id:'request-new',phase:'streaming',text:'partial reply',busy:true},sender());
 assert.equal(ok.text,'partial reply');assert.equal(ok.scan_id,'new');assert.equal(ok.busy,true);
 assert.equal(accept({request_id:'request-old',phase:'streaming',text:'x'},sender()),undefined);
 assert.equal(accept({request_id:'request-new',phase:'streaming'},sender({tab:{id:2}})),undefined);
 assert.equal(accept({request_id:'request-new',phase:'streaming'},sender({frameId:3})),undefined);
 assert.equal(accept({request_id:'request-new',phase:'streaming'},sender({url:'https://evil.test/'})),undefined);
 assert.equal(accept({request_id:'request-new',phase:'streaming'},sender({id:'another-extension'})),undefined);
 assert.equal(accept({request_id:'request-new',phase:'exfiltrate'},sender()),undefined);
 const long=accept({request_id:'request-new',phase:'streaming',text:'y'.repeat(20000)},sender());
 assert.ok(long.text.length<=6010);
});
