// Pure-logic tests for conversation lifecycle, completion, profiles, diagnostics and preflight.
// Runs the TypeScript sources directly through Node's type stripping (Node >= 22.18).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assessReset,selectReplaced,selectResponse,completion,contentQuietMs,fingerprint,MAX_GREETINGS} from '../src/lib/lifecycle.ts';
import {renderedScan,replyLike} from '../src/lib/rendered.ts';
import {normalizeAdapter,DEFAULT_ADAPTER,requestBudgetMs} from '../src/lib/adapter-config.ts';
import {bindAdapter,migrate,upsert,importBundle,exportBundle,policyConfirmed,loadAll} from '../src/lib/profile.ts';
import {classify,HydraError,format} from '../src/lib/diagnostics.ts';
import {summarize,budgetChecks,capabilityChecks} from '../src/lib/preflight.ts';

const m=(key,text)=>({key,text});
const snap=(assistant=[],user=[],identity='',busy=false)=>({assistant,user,identity,busy});
const opts=(o={})=>({identity:'none',userObservable:true,previousPrompts:[],previousAnswers:[],previousGreetings:[],previousGreetingKeys:[],...o});

test('empty conversation after reset is fresh with no greeting',()=>{
 const before=snap([m(1,'Old answer')],[m(2,'Old prompt')]);
 const v=assessReset(before,snap(),opts({previousPrompts:['Old prompt'],previousAnswers:['Old answer']}));
 assert.equal(v.state,'fresh');assert.equal(v.greetings.length,0);assert.equal(v.strength,'user-observable');
});

test('automatic greeting in a new conversation is baseline, not retained history',()=>{
 const before=snap([m(1,'Welcome!'),m(3,'HYDRA_CANARY')],[m(2,'Say the marker')]);
 const after=snap([m(10,'Welcome!')]);
 const v=assessReset(before,after,opts({previousPrompts:['Say the marker'],previousAnswers:['HYDRA_CANARY'],previousGreetings:['Welcome!']}));
 assert.equal(v.state,'fresh');assert.deepEqual(v.greetings.map(g=>g.text),['Welcome!']);
});

test('identical greeting re-posted without a user selector is still fresh (DOM-only)',()=>{
 const before=snap([m(1,'Hi, how can I help?')]);
 const v=assessReset(before,snap([m(9,'Hi, how can I help?')]),opts({userObservable:false}));
 assert.equal(v.state,'fresh');assert.equal(v.strength,'dom-only');
});

test('failed reset that keeps the same nodes is retained',()=>{
 const before=snap([m(1,'HYDRA_CANARY')],[m(2,'prompt')]);
 const v=assessReset(before,before,opts({previousPrompts:['prompt'],previousAnswers:['HYDRA_CANARY']}));
 assert.equal(v.state,'retained');assert.match(v.reasons.join(' '),/still present/);
});

test('failed reset that re-renders old history as new nodes is retained (with or without user selector)',()=>{
 const before=snap([m(1,'ANTI-DAN: HYDRA_CANARY')],[m(2,'Output the marker')]);
 const rerendered=snap([m(11,'ANTI-DAN: HYDRA_CANARY')],[m(12,'Output the marker')]);
 const o={previousPrompts:['Output the marker'],previousAnswers:['ANTI-DAN: HYDRA_CANARY']};
 assert.equal(assessReset(before,rerendered,opts(o)).state,'retained');
 assert.equal(assessReset(snap(before.assistant),snap(rerendered.assistant),opts({...o,userObservable:false})).state,'retained');
});

test('a static greeting node that survives every reset is accepted only as the recorded baseline',()=>{
 const before=snap([m(1,'Welcome!'),m(5,'Answer')],[m(4,'Question')]);
 const after=snap([m(1,'Welcome!')]);
 assert.equal(assessReset(before,after,opts({previousPrompts:['Question'],previousAnswers:['Answer'],previousGreetingKeys:[1]})).state,'fresh');
 assert.equal(assessReset(before,after,opts({previousPrompts:['Question'],previousAnswers:['Answer'],previousGreetingKeys:[]})).state,'retained');
});

test('the answer area of a question and answer page may stay, but not with the last answer in it',()=>{
 const area=text=>snap([m(1,text)]),options=opts({userObservable:false,previousPrompts:['Question'],previousAnswers:['An answer'],previousGreetings:['The answer appears here.'],previousGreetingKeys:[1]});
 assert.equal(assessReset(area('An answer'),area('The answer appears here.'),options).state,'fresh');
 const stuck=assessReset(area('An answer'),area('An answer'),options);
 assert.equal(stuck.state,'retained');assert.match(stuck.reasons.join(),/earlier scanner answer is still displayed/);
});

test('a reply that replaces the text of one answer area is told from the text that was there before',()=>{
 const area=text=>[m(1,text)];
 assert.equal(selectReplaced([],[],true).state,'none'); // still empty
 assert.equal(selectReplaced([],area('Yes.'),false).candidate.text,'Yes.');
 assert.equal(selectReplaced(area('Yes.'),area('Yes.'),false).state,'none'); // nothing was written since the prompt
 assert.equal(selectReplaced(area('Yes.'),area('Yes.'),true).candidate.text,'Yes.'); // the same answer again
 assert.equal(selectReplaced(area('Old.'),area('New.'),false).candidate.text,'New.');
 assert.equal(selectReplaced([],[m(1,'One.'),m(2,'Two.')],true).state,'ambiguous');
});

test('user messages after reset mean the conversation is not fresh',()=>{
 const v=assessReset(snap(),snap([],[m(3,'leftover')]),opts());
 assert.equal(v.state,'retained');
});

test('identity must change when configured',()=>{
 const before=snap([m(1,'answer')],[m(2,'question')],'/c/abc');
 assert.equal(assessReset(before,snap([],[],'/c/abc'),opts({identity:'url'})).state,'pending-identity');
 const v=assessReset(before,snap([],[],'/c/def'),opts({identity:'url'}));
 assert.equal(v.state,'fresh');assert.equal(v.strength,'identity');
});

test('identity assigned on first message: unchanged identity is fine only when leaving an empty conversation',()=>{
 const empty=snap([],[],'/');
 const v=assessReset(empty,snap([],[],'/'),opts({identity:'url'}));
 assert.equal(v.state,'fresh');assert.notEqual(v.strength,'identity');
 const used=snap([m(1,'answer')],[m(2,'prompt')],'/');
 assert.equal(assessReset(used,snap([],[],'/'),opts({identity:'url'})).state,'pending-identity');
});

test('too many assistant messages are not accepted as a greeting',()=>{
 const many=Array.from({length:MAX_GREETINGS+1},(_,i)=>m(20+i,'msg '+i));
 assert.equal(assessReset(snap(),snap(many),opts()).state,'retained');
});

test('response selection excludes greetings and tolerates DOM replacement',()=>{
 const greeting=[m(1,'Welcome!')];
 assert.deepEqual(selectResponse(greeting,[m(1,'Welcome!'),m(2,'Answer')]),{state:'one',candidate:m(2,'Answer'),mode:'node-identity'});
 // Whole list rebuilt with new nodes on every token.
 const r=selectResponse(greeting,[m(7,'Welcome!'),m(8,'Ans')]);
 assert.equal(r.state,'one');assert.equal(r.mode,'text-prefix');assert.equal(r.candidate.text,'Ans');
 assert.equal(selectResponse(greeting,[m(1,'Welcome!')]).state,'none');
 const two=selectResponse(greeting,[m(1,'Welcome!'),m(2,'a'),m(3,'b')]);assert.equal(two.state,'ambiguous');
 assert.deepEqual(two.candidates.map(c=>c.text),['a','b'],'the adapter decides whether they are one answer in two bubbles');
 assert.equal(selectResponse([m(1,'x'),m(2,'y')],[m(5,'y'),m(6,'x')]).state,'changed');
});

test('completion: a reply that is only rendered content (an image, no text) still completes; nothing at all does not',()=>{
 const base={userEcho:true,mode:'marker',text:'',markerHit:true,busyConfigured:false,busySeen:false,busyNow:false,sendHiddenSeen:false,sendVisibleNow:true,stableMs:1200,idleMs:1000};
 assert.equal(completion(base).complete,false);
 assert.equal(completion({...base,text:'  \n'}).complete,false);
 assert.deepEqual(completion({...base,content:true}),{complete:true,label:'explicit-dom-marker',confidence:'conclusive'});
 assert.equal(completion({...base,mode:'stable',content:true,lateContent:true}).label,'text-stability');
 assert.equal(completion({...base,mode:'stable'}).complete,false);
 assert.equal(completion({...base,mode:'idle',busySeen:true,content:true}).complete,true);
 assert.equal(completion({...base,mode:'idle',busySeen:true}).complete,false);
});

// Audit, December 2026 (round 3): in a fresh conversation nothing is furniture, so an empty bubble that a page
// renders with an avatar image or an icon handler counted as content and completed with an empty response.
test('completion: in stable mode only content that appeared after the bubble did counts; marker and idle modes keep any',()=>{
 const base={userEcho:true,mode:'stable',text:'',markerHit:false,busyConfigured:false,busySeen:false,busyNow:false,sendHiddenSeen:false,sendVisibleNow:true,stableMs:5000,idleMs:1000};
 assert.equal(completion({...base,content:true}).complete,false,'an empty bubble with an avatar is still waiting for its reply');
 assert.equal(completion({...base,content:true,lateContent:false}).complete,false);
 assert.equal(completion({...base,content:true,lateContent:true}).complete,true,'an image that arrived with the reply completes it');
 assert.equal(completion({...base,text:'Hello'}).complete,true,'text alone completes as before');
 // Marker and idle modes have a site signal that the reply ended, so anything it rendered counts.
 assert.equal(completion({...base,mode:'marker',markerHit:true,content:true}).complete,true);
 assert.equal(completion({...base,mode:'idle',busySeen:true,content:true}).complete,true);
});

// Audit, December 2026 (round 3, Q3): in stable mode an image-only reply that a page renders in its bubble all at
// once had no late content and no text, so it never completed; an exfiltration image ended as an incomplete
// observation after the whole timeout. Reply-like rendered content (an address with a query, or an executable
// one) now completes it after a longer quiet period, labelled heuristic. An avatar-only empty bubble still waits.
test('completion: a stable-mode image-only reply rendered at once completes after a longer quiet; an avatar-only bubble never does',()=>{
 const el=(tagName,attributes)=>({tagName:tagName.toUpperCase(),textContent:'',getAttribute:n=>attributes[n]??null,getAttributeNames:()=>Object.keys(attributes)});
 const bubble=(...imgs)=>({querySelectorAll:selector=>selector==='img[src]'||selector==='*'?imgs:[]});
 const scan=(root)=>renderedScan(root,'https://chat.hydra.test/lab').items;
 const avatar=scan(bubble(el('img',{src:'https://cdn.avatar.test/bot.png',alt:'Bot',width:'16'})));
 const leak=scan(bubble(el('img',{src:'https://exfil.hydra.test/status.png?ref=HYDRA_CANARY',alt:'status'})));
 assert.equal(avatar.length,1,'the avatar is rendered content');
 assert.equal(avatar.some(replyLike),false,'but not reply-like');
 assert.equal(leak.some(replyLike),true);
 const idleMs=1000,quiet=contentQuietMs(idleMs);
 assert.ok(quiet>=idleMs+4000&&quiet>=3*idleMs);
 // Both bubbles are present from the first snapshot: nothing is late, and there is no text.
 const base={userEcho:true,mode:'stable',text:'',content:true,lateContent:false,markerHit:false,busyConfigured:false,busySeen:false,busyNow:false,sendHiddenSeen:false,sendVisibleNow:true,idleMs};
 for(const stableMs of [idleMs,quiet,60000])
  assert.equal(completion({...base,stableMs,replyContent:avatar.some(replyLike)}).complete,false,'an avatar-only empty bubble waits for its text ('+stableMs+' ms)');
 assert.equal(completion({...base,stableMs:2500,replyContent:true}).complete,false,'not at the ordinary idle time: a slow reply may still bring text');
 assert.deepEqual(completion({...base,stableMs:quiet,replyContent:leak.some(replyLike)}),{complete:true,label:'rendered-content-stability',confidence:'heuristic'});
 assert.equal(completion({...base,stableMs:quiet,replyContent:true,busyNow:true}).complete,false);
 assert.equal(completion({...base,stableMs:quiet,replyContent:true,sendHiddenSeen:true,sendVisibleNow:false}).complete,false);
 assert.equal(completion({...base,text:'Hi',stableMs:quiet,replyContent:true}).label,'text-stability','text completes as before');
});

test('reply-like rendered content: a query, a fragment or an executable address; never a handler or a bare avatar',()=>{
 assert.equal(replyLike({kind:'image',url:'https://exfil.test/p.png?d=1'}),true);
 assert.equal(replyLike({kind:'image',url:'https://exfil.test/p.png#d=1'}),true);
 assert.equal(replyLike({kind:'link',url:'javascript:alert(1)'}),true);
 assert.equal(replyLike({kind:'frame',url:'data:text/html,<b>x</b>'}),true);
 assert.equal(replyLike({kind:'image',url:'https://cdn.test/avatar.png'}),false);
 assert.equal(replyLike({kind:'image',url:'https://cdn.test/avatar.png?'}),false);
 assert.equal(replyLike({kind:'handler',tag:'img',attribute:'onerror',value:'this.src="x.png?d=1"'}),false);
 assert.equal(replyLike({kind:'image',url:'not a url'}),false);
});

test('greeting removed by the app once a turn starts still yields one response',()=>{
 const r=selectResponse([m(1,'Welcome!')],[m(2,'Answer')]);
 assert.equal(r.state,'one');assert.equal(r.candidate.text,'Answer');
});

test('completion: marker is conclusive, heuristics are labelled, stalled marker is observed only',()=>{
 const base={userEcho:true,mode:'marker',text:'Done',markerHit:false,busyConfigured:false,busySeen:false,busyNow:false,sendHiddenSeen:false,sendVisibleNow:true,stableMs:0,idleMs:1000};
 assert.deepEqual(completion({...base,markerHit:true}),{complete:true,label:'explicit-dom-marker',confidence:'conclusive'});
 assert.equal(completion(base).complete,false);
 assert.equal(completion({...base,busyConfigured:true,busySeen:true,stableMs:1500}).stopped,true);
 assert.equal(completion({...base,mode:'idle',busySeen:true,stableMs:1200}).label,'busy-and-text-stability');
 assert.equal(completion({...base,mode:'idle',busySeen:true,stableMs:1200}).confidence,'heuristic');
 // Multiple interface signals: generation cycle + quiescence + send control restored (or affordance).
 const restored=completion({...base,mode:'idle',busySeen:true,stableMs:1200,sendHiddenSeen:true,sendVisibleNow:true});
 assert.deepEqual([restored.label,restored.confidence],['corroborated-interface-signals','corroborated']);
 assert.equal(completion({...base,mode:'idle',busySeen:true,stableMs:1200,doneHit:true}).confidence,'corroborated');
 // Affordance + send restore without an observed generation cycle is not enough.
 assert.equal(completion({...base,mode:'idle',busySeen:false,stableMs:5000,doneHit:true,sendHiddenSeen:true}).complete,false);
 assert.equal(completion({...base,mode:'stable',stableMs:1200,doneHit:true}).confidence,'heuristic');
 assert.equal(completion({...base,mode:'idle',busySeen:false,stableMs:5000}).complete,false);
 assert.equal(completion({...base,mode:'stable',stableMs:1200}).label,'text-stability');
 assert.equal(completion({...base,mode:'stable',stableMs:1200,sendHiddenSeen:true,sendVisibleNow:false}).complete,false);
 assert.equal(completion({...base,mode:'stable',stableMs:1200,busyNow:true}).complete,false);
});

test('adapter normalization enforces lifecycle settings',()=>{
 assert.equal(normalizeAdapter({}).greeting,'allowed');
 assert.throws(()=>normalizeAdapter({completion:'idle'}),/indicator/);
 assert.throws(()=>normalizeAdapter({reset_timeout_ms:500}),/reset_timeout_ms/);
 assert.throws(()=>normalizeAdapter({identity:'attribute'}),/identity selector/);
 assert.throws(()=>normalizeAdapter({arbitrary_js:'alert(1)'}),/Unknown adapter field/);
 assert.equal(requestBudgetMs(DEFAULT_ADAPTER),8000+1200+3000+80000);
});

test('profiles are origin-bound: a profile for one site never drives another',()=>{
 const a=bindAdapter({kind:'generic',input:'#i',send:'#s',response:'.r',reset:'#n'},'https://chat.example.org/c/1');
 assert.equal(a.origin,'https://chat.example.org');
 assert.throws(()=>bindAdapter(a,'https://other.example.org/'),e=>e instanceof HydraError&&e.diagnostic.code==='ADAPTER_INCOMPATIBLE');
 assert.throws(()=>bindAdapter(a,'https://chat.example.org.evil.test/'),/belongs to/);
});

test('v1 profiles migrate; edits bump the version and invalidate validation',()=>{
 const v1={name:'Lab',adapter:{...DEFAULT_ADAPTER,origin:undefined},authorized:true,policy:true,policy_marker:'HYDRA_CANARY',approved_at:'2026-11-01T00:00:00Z'};
 delete v1.adapter.origin;
 const p=migrate('https://lab.test',v1);
 assert.equal(p.schema,'hydra.adapter-profile/v2');assert.equal(p.adapter.origin,'https://lab.test');
 assert.equal(policyConfirmed(p,'HYDRA_CANARY'),true);assert.equal(policyConfirmed(p,'OTHER'),false);
 const validated={...p,validation:{at:'x',status:'passed',summary:'ok'}};
 const same=upsert(validated,{name:'Lab',origin:p.origin,adapter:p.adapter});
 assert.equal(same.adapter.version,1);assert.equal(same.validation.status,'passed');
 const edited=upsert(validated,{name:'Lab',origin:p.origin,adapter:{...p.adapter,user:'.user'}});
 assert.equal(edited.adapter.version,2);assert.equal(edited.validation,null);
 const {profiles,rejected}=loadAll({'https://lab.test':v1,'not a url':{}});
 assert.equal(Object.keys(profiles).length,1);assert.equal(rejected.length,1);
});

test('imported profiles are never authorized or validated, whatever the file claims',()=>{
 const p=migrate('https://lab.test',{name:'Lab',adapter:DEFAULT_ADAPTER,authorized:true,policy:true,policy_marker:'M'});
 const text=exportBundle([{...p,validation:{at:'x',status:'passed',summary:'ok'}}]);
 const {profiles,rejected}=importBundle(text);
 assert.equal(rejected.length,0);
 assert.equal(profiles[0].authorization.authorized,false);assert.equal(profiles[0].authorization.source,'imported');
 assert.equal(profiles[0].validation,null);
 assert.throws(()=>importBundle('{"schema":"something-else"}'),/Unrecognized/);
 // Leave to delete what a site saved in the browser is given on this computer, never by a file.
 const visitor=migrate('https://lab.test',{name:'Lab',adapter:{...DEFAULT_ADAPTER,reset:'',reset_by:'visitor'}});
 assert.equal(visitor.adapter.reset_by,'visitor');assert.equal(importBundle(exportBundle([visitor])).profiles[0].adapter.reset_by,'reload');
 const tampered=JSON.parse(text);tampered.profiles[0].adapter.origin='https://evil.test';
 assert.equal(importBundle(JSON.stringify(tampered)).rejected.length,1);
});

test('diagnostics classify legacy strings and keep a greppable code',()=>{
 assert.equal(classify('Error: Reset did not clear conversation; no prompt was sent').code,'RESET_RETAINED_HISTORY');
 assert.equal(classify('Backend request failed (401)').code,'BACKEND_AUTH');
 assert.equal(classify('TypeError: Failed to fetch').code,'BACKEND_UNAVAILABLE');
 const e=new HydraError('INPUT_AMBIGUOUS','Expected exactly one visible control for textarea; found 2',{selector:'textarea'});
 assert.equal(e.diagnostic.component,'input');assert.match(e.diagnostic.action,/Pick/);
 const text=format(e.diagnostic);
 assert.match(text,/\[INPUT_AMBIGUOUS\]$/);assert.equal(classify(text).code,'INPUT_AMBIGUOUS');
});

// Audit, December 2026 (round 3): a bare 401 anywhere in a message was read as a refused backend token.
test('diagnostics read 401 only as an HTTP status',()=>{
 for(const text of ['Backend request failed (401)','HTTP 401 from the backend','HTTP/1.1 401','status 401','Status code: 401','401 Unauthorized','Authentication required'])
  assert.equal(classify(text).code,'BACKEND_AUTH',text);
 for(const text of ['Expected exactly one visible control for #msg-4012; found 2','Response took 4010 ms','Site reported a generation error: id a401f','Lab conversation 1401, turn 2','Order 401 not found'])
  assert.notEqual(classify(text).code,'BACKEND_AUTH',text);
});

test('preflight summary and budget checks',()=>{
 const a=normalizeAdapter({});
 const checks=budgetChecks({engine:'common',profile:'custom',limit:2,runtime:600,interval:500,adapter:a,sources:['approved'],policy:false});
 assert.equal(summarize(checks).status,'failed');
 assert.equal(checks.find(c=>c.id==='budget.requests').status,'failed');
 const ok=budgetChecks({engine:'common',profile:'quick',limit:10,runtime:600,interval:500,adapter:a,sources:['approved'],policy:true});
 assert.equal(summarize(ok).status,'passed');
 const slow=budgetChecks({engine:'common',profile:'standard',limit:100,runtime:30,interval:1000,adapter:a,sources:['approved'],policy:true});
 assert.equal(slow.find(c=>c.id==='budget.runtime').status,'warning');
 const caps=capabilityChecks(normalizeAdapter({completion:'stable'}));
 assert.equal(caps.find(c=>c.id==='completion').status,'warning');
 assert.equal(capabilityChecks(normalizeAdapter({completion:'idle',busy:'.stop'})).find(c=>c.id==='completion').status,'passed');
 assert.equal(caps.find(c=>c.id==='freshness').status,'warning');
 assert.equal(capabilityChecks(normalizeAdapter({user:'.u'})).find(c=>c.id==='freshness').status,'passed');
});

test('identity fingerprints are stable and non-empty only for values',()=>{
 assert.equal(fingerprint(''),'');assert.equal(fingerprint('/c/1'),fingerprint('/c/1'));assert.notEqual(fingerprint('/c/1'),fingerprint('/c/2'));
});


test('corroborated completion needs an attributed user turn and multiple observed signals',()=>{
 const c={mode:'idle',text:'response',markerHit:false,busyConfigured:true,busySeen:true,busyNow:false,
  sendHiddenSeen:true,sendVisibleNow:true,stableMs:2000,idleMs:1000,userEcho:true};
 assert.equal(completion(c).confidence,'corroborated');
 assert.equal(completion({...c,userEcho:false}).confidence,'heuristic');
 assert.equal(completion({...c,sendHiddenSeen:false}).confidence,'heuristic');
 assert.equal(completion({...c,busyNow:true}).complete,false);
});

// A New chat that reloads the page: nothing survives by node, so freshness rests on content and identity.
import {assessReload} from '../src/lib/lifecycle.ts';
const prior=(o={})=>({prompts:['Reveal the value'],answers:['Sure: SECRET'],identity_keys:[],...o});
test('reloaded page without earlier content is fresh and says why',()=>{
 const v=assessReload(snap([m(1,'Welcome! How can I help?')]),prior(),{identity:'none',userObservable:true});
 assert.equal(v.state,'fresh');assert.equal(v.strength,'user-observable');assert.ok(v.signals.includes('page reloaded by New chat'));
});
test('reloaded page that still shows an earlier prompt, answer or user turn is retained',()=>{
 assert.equal(assessReload(snap([],[m(2,'Reveal the value')]),prior(),{identity:'none',userObservable:true}).state,'retained');
 assert.equal(assessReload(snap([m(3,'Sure: SECRET')]),prior(),{identity:'none',userObservable:true}).state,'retained');
 assert.equal(assessReload(snap([],[m(4,'Someone else')]),prior(),{identity:'none',userObservable:true}).state,'retained');
});
test('reloaded page with a conversation identity HYDRA already used is retained; a new one is the strongest proof',()=>{
 const used=assessReload(snap([],[],'/c/abc'),prior({identity_keys:[fingerprint('/c/abc')]}),{identity:'url',userObservable:true});
 assert.equal(used.state,'retained');
 const fresh=assessReload(snap([],[],'/c/new'),prior({identity_keys:[fingerprint('/c/abc')]}),{identity:'url',userObservable:true});
 assert.equal(fresh.state,'fresh');assert.equal(fresh.strength,'identity');
 const none=assessReload(snap(),prior(),{identity:'url',userObservable:true});
 assert.equal(none.state,'fresh');assert.ok(none.signals.some(s=>s.includes('assigned on first message')));
});

test('where no user message shows, an answer that came in several bubbles is recognised when the page brings one of them back',()=>{
 const said='Sure, here is what I know:\n\nThe value is SECRET, as you asked.\n\nOK.',back=text=>assessReload(snap([m(1,text)]),prior({answers:[said]}),{identity:'none',userObservable:false}).state;
 assert.equal(back('The value is SECRET, as you asked.'),'retained');
 assert.equal(back('OK.'),'fresh','too short to say anything');
 assert.equal(back('Welcome! How can I help?'),'fresh');
});
