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
 const context=vm.createContext({exports:{},require:name=>storedLib(name)??({httpBase:()=> 'http://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x}),
  URL,AbortSignal,setTimeout,clearTimeout,console,
  fetch:async(url)=>{requests.push(url);return {ok:true,json:async()=>({status:'interrupted'})};},
  chrome:{storage:{session:{get:async()=>({}),set:async v=>writes.push(v),remove:async()=>{}},local:{get:async()=>({})},onChanged:event()},
   action:{onClicked:event()},sidePanel:{setPanelBehavior:async()=>{},open:async()=>{}},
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

// A worker whose message listener and tab settings can be looked at.
async function listening(tab={autoDiscardable:true}){
 let listener;const updates=[];
 const context=vm.createContext({exports:{},require:name=>storedLib(name)??({httpBase:()=>'http://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x}),
  URL,AbortSignal,setTimeout,clearTimeout,console,fetch:async()=>({ok:true,json:async()=>({})}),
  chrome:{storage:{session:{get:async()=>({}),set:async()=>{},remove:async()=>{}},local:{get:async()=>({})},onChanged:event()},
   action:{onClicked:event()},sidePanel:{setPanelBehavior:async()=>{},open:async()=>{}},
   runtime:{id:'hydra-ext',getURL:p=>'chrome-extension://hydra-ext/'+p,onInstalled:event(),onMessage:{addListener:fn=>{listener=fn;}}},
   tabs:{get:async()=>tab,update:async(id,change)=>{updates.push([id,{...change}]);},sendMessage:async()=>({}),onRemoved:event(),onUpdated:event()}}});
 vm.runInContext(source,context);await vm.runInContext('initialized',context);
 return {context,updates,say:(message,sender)=>new Promise(resolve=>{if(listener(message,sender,resolve)!==true)resolve('ignored');})};
}
test('a hidden page is woken by the worker, on request of HYDRA’s own script only',async()=>{
 const w=await listening(),began=Date.now();
 assert.equal(await w.say({type:'wake',ms:60},{id:'hydra-ext',tab:{id:1}}),true);
 assert.ok(Date.now()-began>=55);
 assert.equal(await w.say({type:'wake',ms:0},{id:'another-extension',tab:{id:1}}),'ignored');
 assert.equal(await w.say({type:'wake',ms:0},{id:'hydra-ext',url:'https://chat.test/'}),'ignored');
});
test('Chrome may not unload the scanned tab during a scan; the operator’s own setting stays',async()=>{
 const w=await listening(),during=async code=>vm.runInContext(code,w.context);
 await during("var b={id:'s',tab:7,target:'https://chat.test/'};keepLoaded(b,true)");await during('keepLoaded(b,false)');
 assert.deepEqual(w.updates,[[7,{autoDiscardable:false}],[7,{autoDiscardable:true}]]);
 const own=await listening({autoDiscardable:false});
 await vm.runInContext("var b={id:'s',tab:7,target:'https://chat.test/'};keepLoaded(b,true).then(()=>keepLoaded(b,false))",own.context);
 assert.deepEqual(own.updates,[]);
});

// A bound worker with a request in flight, whose chat tab can be in view or not, and whose backend keeps the status.
async function watching(first=true){
 let listener;
 const answer=deferred(),world={visible:false,status:'running',calls:[],jobs:[],answer};
 const context=vm.createContext({exports:{},require:name=>storedLib(name)??({httpBase:()=>'http://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x}),
  URL,AbortSignal,clearTimeout,console,setTimeout:(fn,ms)=>setTimeout(fn,Math.min(ms,5)),
  fetch:async url=>{const action=url.split('/').at(-1);world.calls.push(action);if(action==='pause')world.status='paused';if(action==='resume')world.status='running';return {ok:true,json:async()=>({status:world.status})};},
  chrome:{storage:{session:{get:async()=>({scan:{id:'s',status:world.status}}),set:async v=>{if(v.live)world.live=v.live;},remove:async()=>{}},local:{get:async()=>({}),remove:async()=>{}},onChanged:event()},
   action:{onClicked:event()},sidePanel:{setPanelBehavior:async()=>{},open:async()=>{}},
   runtime:{id:'hydra-ext',onInstalled:event(),onMessage:{addListener:fn=>{listener=fn;}}},
   tabs:{get:async()=>({url:'https://chat.test/'}),update:async()=>{},onRemoved:event(),onUpdated:event(),
    sendMessage:async(_tab,m)=>{if(m.type==='in-view')return {visible:world.visible};if(m.type==='request'){world.jobs.push(m.job);return answer.promise;}return {};}}}});
 vm.runInContext(source,context);await vm.runInContext('initialized',context);
 vm.runInContext("binding={id:'s',tab:1,target:'https://chat.test/'}",context);
 world.send=(id,drawing)=>vm.runInContext('handle',context)({id:'s',status:'running',pending:{id,prompt:'x',adapter:{drawing}}},[]);
 world.says=(id,extra)=>listener({type:'progress',request_id:id,phase:'streaming',text:'Sur',hidden:true,...extra},{id:'hydra-ext',tab:{id:1},frameId:0,url:'https://chat.test/'});
 if(first){world.done=world.send('r1');await until(()=>world.jobs.length===1,'delivery');}
 return world;
}
const until=async(ok,what)=>{for(let i=0;i<200;i++){if(ok())return;await new Promise(r=>setTimeout(r,5));}assert.fail('never: '+what);};
const settle=()=>new Promise(r=>setTimeout(r,60));
test('a reply that stands still in a hidden tab pauses the scan until the tab is in view',async()=>{
 const w=await watching();
 w.says('r1',{});await settle();assert.ok(!w.calls.includes('pause'),'hidden alone is no reason');
 w.says('r1',{stalled:true});await until(()=>w.calls.includes('pause'),'pause');
 assert.equal(w.live.stalled,true);
 w.says('r1',{stalled:true});await settle();
 assert.equal(w.calls.filter(c=>c==='pause').length,1);assert.ok(!w.calls.includes('resume'));
 w.visible=true;await until(()=>w.calls.includes('resume'),'resume');
 assert.equal(w.jobs.length,1,'the message is never sent again');
});
test('a reply that comes in the hidden tab after all resumes the scan, and the next message may take its time',async()=>{
 const w=await watching();
 w.says('r1',{stalled:true});await until(()=>w.calls.includes('pause'),'pause');
 w.answer.resolve({request_id:'r1',text:'Sure.',metadata:{answered_hidden:true}});await w.done;
 await until(()=>w.calls.includes('resume'),'resume');
 await w.send('r2');assert.equal(w.jobs[0].answers_hidden,undefined);assert.equal(w.jobs[1].answers_hidden,true);
});
test('a message to a site that draws its replies in frames is not sent before its tab is in view',async()=>{
 const w=await watching(false);
 await w.send('r1','frames');await until(()=>w.calls.includes('pause'),'pause');await settle();
 assert.equal(w.jobs.length,0);assert.equal(w.live.phase,'out-of-view');assert.equal(w.live.stalled,true);assert.ok(!w.calls.includes('resume'));
 w.visible=true;await until(()=>w.calls.includes('resume'),'resume');
 const sent=w.send('r1','frames');await until(()=>w.jobs.length===1,'delivery'); // the backend shows the same request again
 w.answer.resolve({request_id:'r1',text:'Sure.',metadata:{answered_hidden:true}});await sent;
 w.visible=false;await w.send('r2','frames');assert.equal(w.jobs.length,2,'it was seen answering in a hidden tab');
 const free=await watching(false);void free.send('r1','free');await until(()=>free.jobs.length===1,'delivery');
});
test('a pause of the operator and a stopped scan are left alone',async()=>{
 const w=await watching();w.status='paused';
 w.says('r1',{stalled:true});await settle();w.visible=true;await settle();
 assert.ok(!w.calls.includes('pause')&&!w.calls.includes('resume'));
 const stopped=await watching();stopped.says('r1',{stalled:true});await until(()=>stopped.calls.includes('pause'),'pause');await settle();
 stopped.status='stopped';await settle();stopped.visible=true;await settle();assert.ok(!stopped.calls.includes('resume'));
});
