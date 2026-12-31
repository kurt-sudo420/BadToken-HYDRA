const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ts=require('typescript');

const id='a'.repeat(32),base='chrome-extension://'+id+'/',panel={id,url:base+'panel.html'};
const reply={ok:true,port:8768,token:Buffer.alloc(32,253).toString('base64url')};
const event=()=>{let listener;return {addListener:fn=>{listener=fn;},emit:(...args)=>listener(...args)};};
const compile=name=>new vm.Script('(function(exports,require){'+ts.transpileModule(
 fs.readFileSync('src/'+name+'.ts','utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}
).outputText+'\n})');
const connection=compile('lib/connection'),managed=compile('lib/managed-backend'),worker=compile('worker');

function harness(){
 const hosts=[],notifications=[],timers=new Map(),writes=[];
 const runtime={id,getURL:path=>base+path,onInstalled:event(),onMessage:event(),
  sendMessage:async data=>{notifications.push({...data});},
  connectNative(name){
   const host={name,posted:[],onDisconnect:event(),onMessage:event(),closed:false,
    postMessage(data){this.posted.push({...data});},disconnect(){this.closed=true;}};
   hosts.push(host);return host;
  }};
 const storage={get:async()=>({}),set:async data=>writes.push(data),setAccessLevel:async()=>{}};
 const context=vm.createContext({
  setTimeout:(fn,ms)=>{timers.set(fn,ms);return fn;},clearTimeout:fn=>timers.delete(fn),
  chrome:{runtime,action:{onClicked:event()},sidePanel:{setPanelBehavior(){}},storage:{session:storage,local:storage,onChanged:event()},
   tabs:{onRemoved:event(),onUpdated:event()}}
 });
 const modules={};
 function load(script,path){
  const exports={};
  script.runInContext(context)(exports,dep=>modules[dep.replace('./lib/','./')]);modules[path]=exports;
 }
 load(connection,'./connection.ts');load(managed,'./managed-backend.ts');load(worker,'./worker.ts');
 const send=(sender,respond)=>runtime.onMessage.emit({type:'backend-ensure'},sender,respond);
 const ensure=(sender=panel)=>new Promise(resolve=>{
  assert.equal(send(sender,value=>resolve({...value})),true);
 });
 return {runtime,hosts,notifications,timers,writes,send,ensure};
}

test('only the HYDRA panel can start the local helper or receive its credentials',async()=>{
 const h=harness();h.runtime.onInstalled.emit();
 const denied=[{...panel,id:'other'},{id,url:base+'dashboard.html'},{id,url:base+'panel.html?extra'},
  {id,url:'https://example.test/',tab:{id:1}},{id}];
 for(const sender of denied)assert.equal(h.send(sender,assert.fail),undefined);
 assert.equal(h.hosts.length,0);
 const first=h.ensure(),second=h.ensure({...panel,tab:{id:1}});
 assert.equal(h.hosts.length,1);
 const host=h.hosts[0];
 assert.equal(host.name,'org.badtoken.hydra_live');
 assert.deepEqual(host.posted,[{type:'ensure',version:1}]);
 host.onMessage.emit({...reply,extra:'not forwarded'});
 assert.deepEqual(await first,reply);assert.deepEqual(await second,reply);
 for(const sender of denied)assert.equal(h.send(sender,assert.fail),undefined);
 assert.deepEqual(await h.ensure(),reply);
 assert.equal(h.hosts.length,1);assert.equal(host.closed,false);assert.equal(h.timers.size,0);
 assert.deepEqual(h.writes,[]);
 host.onDisconnect.emit();
 assert.deepEqual(h.notifications,[{type:'managed-backend-disconnected',port:8768}]);
 assert.equal(h.hosts.length,1);
 const next=h.ensure();assert.equal(h.hosts.length,2);
 h.hosts[1].onDisconnect.emit();assert.deepEqual(await next,{ok:false,error:'unavailable'});
});

test('startup failures and invalid native replies never expose tokens or host details',async()=>{
 const h=harness();
 for(const value of [null,{...reply,port:'8768'},{...reply,port:8750},{...reply,token:'x'.repeat(42)},
  {...reply,token:'*'.repeat(43)},{ok:false,error:'raw host error',token:reply.token}]){
  const result=h.ensure(),host=h.hosts.at(-1);
  host.onMessage.emit(value);
  assert.deepEqual(await result,{ok:false,error:'BACKEND_UNAVAILABLE'});assert.equal(host.closed,true);
 }
 const busy=h.ensure();
 h.hosts.at(-1).onMessage.emit({ok:false,error:'BACKEND_BUSY',token:reply.token});
 assert.deepEqual(await busy,{ok:false,error:'BACKEND_BUSY'});
 h.runtime.connectNative=()=>{throw new Error('private path');};
 assert.deepEqual(await h.ensure(),{ok:false,error:'unavailable'});
 assert.equal(h.timers.size,0);assert.deepEqual(h.notifications,[]);
});

test('a startup timeout releases all waiting panels and stale events cannot replace the next port',async()=>{
 const h=harness(),first=h.ensure(),second=h.ensure();
 const [[timeout,ms]]=h.timers;assert.ok(ms>0&&ms<=25000);timeout();
 assert.equal(h.hosts[0].closed,true);
 for(const result of [first,second])assert.deepEqual(await result,{ok:false,error:'BACKEND_UNAVAILABLE'});
 const next=h.ensure();
 h.hosts[0].onMessage.emit(reply);h.hosts[0].onDisconnect.emit();
 h.hosts[1].onMessage.emit({...reply,port:8767});
 assert.deepEqual(await next,{...reply,port:8767});assert.deepEqual(h.notifications,[]);
});
