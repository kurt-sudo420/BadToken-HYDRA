import test from 'node:test';
import assert from 'node:assert/strict';

// A page nobody can see, whose own timers Chrome does not run by itself; runTimers() gives them a turn.
function page({state='hidden',timersRun=false,worker=async()=>true}={}){
 const real=setTimeout,sent=[],due=[];
 globalThis.document={visibilityState:state};
 globalThis.window={};
 globalThis.chrome={runtime:{sendMessage:message=>{sent.push(message);return worker(message);}}};
 globalThis.setTimeout=(fn,ms)=>timersRun?real(fn,ms):due.push(fn);
 return {sent,runTimers:()=>{for(const fn of due.splice(0))fn();},restore:()=>{globalThis.setTimeout=real;delete globalThis.document;delete globalThis.window;delete globalThis.chrome;}};
}
const {sleep}=await import('../src/content/wake.ts');

test('in a hidden page the worker ends a wait that the page itself never would',async()=>{
 const p=page();
 try{await sleep(20);assert.deepEqual(p.sent,[{type:'wake',ms:100}]);}finally{p.restore();}
});

test('a page in view waits by itself, and so does a hidden one whose worker does not answer',async()=>{
 let p=page({state:'visible',timersRun:true});
 try{await sleep(5);assert.equal(p.sent.length,0);}finally{p.restore();}
 for(const worker of [async()=>{throw new Error('no receiver');},()=>{throw new Error('Extension context invalidated.');}]){
  p=page({timersRun:true,worker});
  try{await sleep(5);assert.equal(p.sent.length,1);}finally{p.restore();}
 }
});

test('in a hidden page quiet counts only after timers as old as the page’s own had another turn',async()=>{
 const {sleep,quietSince}=await import('../src/content/wake.ts?quiet');
 const p=page(),realNow=Date.now;let now=1_000_000;Date.now=()=>now;
 const turn=async()=>{now+=1000;p.runTimers();await sleep(20);};
 try{
  await sleep(20);
  let changed=now;                                 // the last piece of a reply that the page types out
  for(let i=0;i<6;i++)await turn();
  now+=500;assert.equal(quietSince(changed),0,'Chrome lets a new series of timers run on while it holds back the page’s');
  await turn();changed=now;                        // they had a turn, and the page typed the next piece in it
  for(let i=0;i<10;i++){now+=3000;await sleep(20);}
  assert.equal(quietSince(changed),0,'nothing ran since');
  await turn();assert.equal(quietSince(changed),0,'the page may still be drawing in this same turn');
  now+=200;assert.equal(quietSince(changed),31200);
  document.visibilityState='visible';assert.equal(quietSince(now-10),10,'in view the plain time counts');
 }finally{Date.now=realNow;p.restore();}
});

test('a page that Chrome holds back is kept going by a change of its title that nobody sees',async()=>{
 const {sleep,keepsGoing}=await import('../src/content/wake.ts?title');
 const p=page(),realNow=Date.now;let now=1_000_000;Date.now=()=>now;
 const set=[],title={nodeType:3,text:'My chat',get nodeValue(){return this.text;},set nodeValue(v){this.text=v;set.push(v);}};
 document.head={querySelector:()=>({firstChild:title})};window.top=window;
 try{
  await sleep(20);assert.deepEqual(set,[],'its timers may still run');
  now+=3000;await sleep(20);assert.deepEqual(set,['My chat\u200b','My chat']);
  now+=1000;await sleep(20);assert.equal(set.length,2,'no more often than needed');
  now+=1500;await sleep(20);assert.equal(set.length,4);assert.equal(title.text,'My chat');
  keepsGoing(false);now+=9000;await sleep(20);assert.equal(set.length,4,'a site that needs frames is left alone');keepsGoing(true);
  document.visibilityState='visible';now+=3000;globalThis.setTimeout=fn=>{fn();return 0;};await sleep(20);assert.equal(set.length,4,'never while the page is in view');
 }finally{Date.now=realNow;p.restore();}
});
