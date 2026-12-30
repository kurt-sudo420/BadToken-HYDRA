// A scan that ends remotely (dashboard stop, emergency stop, runtime budget) must cancel the page work in
// flight and clear per-request delivery state, and every backend call must carry the contract version.
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const ts=require('typescript');
const {storedLib}=require('./worker-lib.cjs');
const source=ts.transpileModule(fs.readFileSync('src/worker.ts','utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const event=()=>({addListener(){}});
function harness(){
 let reply;const messages=[],removed=[],headers=[],session={'delivery-old':{acknowledged:true},'delivery-x':{claimed:true},token:'t'};
 const context=vm.createContext({exports:{},require:name=>storedLib(name)??({httpBase:()=>'http://127.0.0.1:8766',storedPort:async()=>8766,validPort:x=>x}),
  URL,AbortSignal,setTimeout,clearTimeout,console,Date,
  fetch:async(url,init)=>{headers.push(init?.headers);return {ok:true,json:async()=>({})};},
  chrome:{storage:{session:{get:async k=>k===null?{...session}:{},set:async v=>Object.assign(session,v),remove:async k=>{removed.push(...[].concat(k));}},local:{get:async()=>({})},onChanged:event()},
   action:{onClicked:event()},sidePanel:{setPanelBehavior:async()=>{},open:async()=>{}},
   runtime:{onInstalled:event(),onMessage:event(),getManifest:()=>({version:'0.5.0'})},
   tabs:{get:async()=>({url:'https://chat.test/'}),sendMessage:(_id,m)=>{messages.push(m.type);if(m.type==='request')return new Promise(r=>{reply=r;});return Promise.resolve({});},onRemoved:event(),onUpdated:event()}}});
 vm.runInContext(source,context);
 return {context,messages,removed,headers,session,reply:v=>reply(v)};
}
test('a remote terminal status cancels the in-flight page request and clears delivery state',async()=>{
 const h=harness();await vm.runInContext('initialized',h.context);
 vm.runInContext("token='t';binding={id:'s1',tab:1,target:'https://chat.test/'}",h.context);
 const pending=vm.runInContext("handle({id:'s1',status:'running',pending:{id:'r1'}},[])",h.context);
 for(let i=0;i<20&&!h.messages.includes('request');i++)await new Promise(r=>setTimeout(r,1));
 assert.ok(h.messages.includes('request'));
 await vm.runInContext("handle({id:'s1',status:'stopped',pending:null},[])",h.context);
 assert.ok(h.messages.includes('cancel'),'cancel sent to the page');
 assert.ok(h.removed.includes('delivery-old')&&h.removed.includes('delivery-x'),'delivery keys removed');
 assert.equal(vm.runInContext('binding',h.context),undefined);
 h.reply({request_id:'r1',text:'late'});await pending;
 assert.equal(h.headers.filter(x=>x&&!('X-Hydra-Contract' in x)).length,0,'every backend call carries the contract header');
});
test('a terminal status with nothing in flight does not message the page',async()=>{
 const h=harness();await vm.runInContext('initialized',h.context);
 vm.runInContext("binding={id:'s2',tab:1,target:'https://chat.test/'}",h.context);
 await vm.runInContext("handle({id:'s2',status:'completed',pending:null},[])",h.context);
 assert.deepEqual(h.messages,[]);
});
