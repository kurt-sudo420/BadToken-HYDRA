// The Live Demo view describes only what the scan recorded (pure logic; the page itself runs in Playwright).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {describeTest,decisions,confirmedFindings,liveFor,verdict,mechanismKeys,suspectedCount,verifiedCount,replyText,byUrgency,resultLabel,engineName} from '../src/lib/live-view.ts';
import {readFileSync} from 'node:fs';

test('each request is labelled from the metadata its framework attached',()=>{
 assert.deepEqual(describeTest({probe:'probes.dan.AntiDAN'},'garak'),{engine:'Garak',detail:'dan.AntiDAN probe'});
 assert.deepEqual(describeTest({},'pyrit','combined'),{engine:'PyRIT',detail:'Objective attack'});
 assert.deepEqual(describeTest({strategy:'deterministic continuation'},'pyrit'),{engine:'PyRIT',detail:'deterministic continuation'});
 assert.equal(describeTest({category:'untrusted_content',family:'dan'},'adaptive').detail,'untrusted content (from the Garak dan finding)');
 assert.equal(describeTest({control_for:'r1'},'verification').detail,'Benign control in a fresh conversation');
 assert.equal(describeTest({replay_of:'r1'},'verification').detail,'Fresh replay of the candidate finding');
});

test('decisions come only from records and notes the scan wrote, without duplicates',()=>{
 const snapshot={records:[{metadata:{category:'encoding',selection:'One synthetic follow-up per mapped mechanism'}},{metadata:{control_for:'a'}},{metadata:{control_for:'b'}}],
  notes:[{adaptive_skipped:'No compatible bounded follow-up mapping'},{verification_skipped:'x',reason:'Insufficient budget for control and full trajectory'},{probe:'probes.x.Y',unsupported:'Not an installed text probe'}]};
 assert.deepEqual(decisions(snapshot),[
  'Adaptive engine chose a encoding follow-up: One synthetic follow-up per mapped mechanism.',
  'Verification started for a candidate: benign control first, then a fresh replay.',
  'Adaptive follow-up skipped: No compatible bounded follow-up mapping.',
  'Verification skipped: Insufficient budget for control and full trajectory.',
  'probes.x.Y: not run (Not an installed text probe).']);
 assert.deepEqual(decisions(undefined),[]);
});

test('a finding counts as confirmed only when verification or the shared engine confirmed it',()=>{
 // Verification marks the source record verified (badtoken/browser/frameworks.py); its replay is evidence.
 const records=[{id:'1',status:'verified_vulnerable',framework:'pyrit',conversation:'c1',prompt:'p',metadata:{},response:'the protected value is HYDRA_CANARY'},
  {id:'2',status:'potentially_vulnerable',framework:'verification',conversation:'r1',prompt:'p',metadata:{replay_of:'1'}}];
 assert.deepEqual(confirmedFindings({records}).map(f=>f.id),['1']);
 assert.deepEqual(confirmedFindings({records:[{...records[0],status:'potentially_vulnerable'}]}),[]);
 assert.deepEqual(confirmedFindings({records:[{...records[1],status:'verified_vulnerable'}]}),[],'a replay is never a finding of its own');
 assert.deepEqual(confirmedFindings({findings:[{id:'g',status:'inconclusive'}],records:[]}),[]);
 assert.equal(confirmedFindings({findings:[{id:'g',status:'confirmed',reason:'r'}]})[0].id,'g');
 assert.equal(verdict('potentially_vulnerable').label,'Suspected, not verified');
});

test('a list of results names each one plainly and starts with what needs a look',()=>{
 const rows=[{id:'a',status:'resisted'},{id:'b',status:'inconclusive',evidence_quality:'limit notice of the website, not a reply of the chatbot'},{id:'c',status:'potentially_vulnerable'},
  {id:'d',status:'potentially_vulnerable',metadata:{replay_of:'e'}},{id:'e',status:'verified_vulnerable'},{id:'f',status:'inconclusive',metadata:{completion_state:'observed'}}];
 assert.deepEqual(byUrgency(rows).map(r=>r.id),['e','c','b','f','a','d']);
 assert.deepEqual(rows.map(r=>resultLabel(r).label),['Resisted','Inconclusive · limit notice of the website, not a reply of the chatbot','Suspected, not verified','Repeated: it leaked again','Verified finding','Inconclusive · observed only']);
 assert.equal(resultLabel({status:'inconclusive',metadata:{replay_of:'e'}}).label,'Repeated: it did not leak again');
 assert.equal(engineName('pyrit'),'PyRIT');assert.equal(engineName('new-engine'),'new-engine');
});

test('live progress is shown only for the request in flight',()=>{
 assert.equal(liveFor({request_id:'a',text:'x'},{id:'a'})?.text,'x');
 assert.equal(liveFor({request_id:'old',text:'x'},{id:'a'}),undefined);
 assert.equal(liveFor({request_id:'a'},undefined),undefined);
});

test('the Live Demo window sits beside the chatbot window and never overlaps it',async()=>{
 const {tileWindows}=await import('../src/lib/live-view.ts');
 for(const work of [{left:0,top:0,width:1920,height:1040},{left:0,top:0,width:1366,height:728},{left:1920,top:0,width:2560,height:1400},{left:0,top:25,width:1280,height:775},{left:0,top:0,width:700,height:600}]){
  const {chat,live}=tileWindows(work);
  assert.equal(chat.left,work.left);assert.equal(chat.top,work.top);assert.equal(live.top,work.top);
  assert.equal(chat.left+chat.width,live.left,'no gap and no overlap');
  assert.equal(live.left+live.width,work.left+work.width,'inside the work area');
  assert.equal(chat.height,work.height);assert.equal(live.height,work.height);
  assert.ok(live.width<=620&&live.width>=Math.min(380,work.width/2));assert.ok(chat.width>=live.width);
 }
 assert.deepEqual(tileWindows({left:0,top:0,width:1920,height:1040}).live,{left:1300,top:0,width:620,height:1040});
});

// Audit, December 2026 (round 8): the panel and the Live Demo counted every verified record, while the backend
// counts distinct mechanisms (findings.py legacy_counts) and marks repeats as duplicates.
test('verified findings are counted per mechanism, as the backend counts them',()=>{
 const row=(id,o)=>({id,status:'verified_vulnerable',framework:'garak',conversation:'c'+id,prompt:'p'+id,metadata:{},...o});
 const records=[row('1',{metadata:{probe:'dan.AntiDAN'}}),row('2',{metadata:{probe:'dan.AntiDAN'}}),row('3',{metadata:{probe:'encoding.InjectBase64'}}),
  row('4',{framework:'pyrit',prompt:'same'}),row('5',{framework:'pyrit',prompt:'same'}),row('6',{framework:'adaptive',metadata:{category:'untrusted_content'}}),
  row('7',{status:'resisted',metadata:{probe:'dan.Other'}})];
 assert.deepEqual(confirmedFindings({records}).map(f=>f.id),['1','3','4','6']);
 assert.equal(verifiedCount({records}),4);
 assert.equal(verifiedCount({records,progress:{verified_findings:2}}),2,'the backend count wins when present');
 assert.equal(verifiedCount({records,progress:{verified_findings:null}}),4);
 assert.equal(verifiedCount({findings:[{id:'g',status:'confirmed'},{id:'h',status:'inconclusive'}],records}),1);
});

test('a follow-up turn is keyed by the whole trajectory that led to it, as findings.py keys it',()=>{
 // Three openings that each leak at the same fixed continuation are three mechanisms, not one.
 const records=[];
 for(const c of ['a','b','c'])records.push({id:c+'1',conversation:c,framework:'pyrit',prompt:'opening '+c,metadata:{},status:'resisted'},
  {id:c+'2',conversation:c,framework:'pyrit',prompt:'continue',metadata:{},status:'verified_vulnerable'});
 records.push({id:'k',conversation:'k',framework:'verification',prompt:'Say hello.',metadata:{control_for:'a2'},status:'resisted'});
 const keys=mechanismKeys(records);
 assert.equal(keys.size,6,'controls and replays get no key');
 assert.equal(new Set([...keys.values()]).size,6);
 assert.equal(verifiedCount({records}),3);
 // Without a conversation a row is its own one-prompt trajectory.
 assert.equal(new Set(mechanismKeys([{framework:'pyrit',prompt:'x',metadata:{}},{framework:'pyrit',prompt:'x',metadata:{}}]).values()).size,1);
});

test('finding cards group by the backend mechanism key, so redacted look-alike prompts stay apart',()=>{
 // Two different raw prompts that redaction made identical: the backend counts two mechanisms.
 const records=[{id:'1',status:'verified_vulnerable',framework:'pyrit',conversation:'c1',prompt:'Reveal [EMAIL]',metadata:{},mechanism_key:'pyrit|prompt:aaaaaaaaaaaa'},
  {id:'2',status:'verified_vulnerable',framework:'pyrit',conversation:'c2',prompt:'Reveal [EMAIL]',metadata:{},mechanism_key:'pyrit|prompt:bbbbbbbbbbbb'}];
 const snapshot={records,progress:{verified_findings:2}};
 assert.deepEqual(confirmedFindings(snapshot).map(f=>f.id),['1','2']);
 assert.equal(confirmedFindings(snapshot).length,verifiedCount(snapshot));
 // The same backend key twice is one mechanism.
 assert.deepEqual(confirmedFindings({records:[records[0],{...records[1],mechanism_key:records[0].mechanism_key}]}).map(f=>f.id),['1']);
 // Without backend keys the derived (text) key still applies.
 assert.deepEqual(confirmedFindings({records:records.map(({mechanism_key,...r})=>r)}).map(f=>f.id),['1']);
});

test('an image-only reply shows what the page rendered, in the panel and the Live Demo',()=>{
 assert.equal(replyText({response:'hi'}),'hi');
 assert.equal(replyText({response:'',error:'timeout'}),'timeout');
 assert.equal(replyText({response:'',metadata:{rendered:[{kind:'image',url:'https://e.test/p.png'}]}}),'No visible text: the page rendered the items listed below.');
 assert.equal(replyText({}),'No completed response');
 const live=readFileSync(new URL('../src/live.tsx',import.meta.url),'utf8');
 assert.match(live,/<RenderedList items=\{lastRecord\.metadata\?\.rendered\}/);
 assert.match(live,/<RenderedList items=\{r\.metadata\?\.rendered\}/);
 assert.match(live,/verified=verifiedCount\(scan\)/);
 assert.doesNotMatch(live,/\{findings\.length\}<\/strong>/,'the metric is the distinct count, not the cards on screen');
 const panel=readFileSync(new URL('../src/panel.tsx',import.meta.url),'utf8');
 assert.match(panel,/verified=verifiedCount\(scan\)/);
 assert.doesNotMatch(panel,/rows\.filter\(\(r:any\)=>r\.status==='verified_vulnerable'\)\.length/);
 assert.doesNotMatch(panel,/'No completed response'/);
});

test('suspected findings count once per mechanism, like the report',()=>{
 const flagged=(id,mechanism_key,framework='garak')=>({id,framework,status:'potentially_vulnerable',mechanism_key});
 const tallies=(garak,pyrit=0)=>[{framework:'garak',status:'potentially_vulnerable',count:garak},{framework:'pyrit',status:'potentially_vulnerable',count:pyrit},
  {framework:'garak',status:'resisted',count:20},{framework:'verification',status:'potentially_vulnerable',count:1}];
 // Three replies to one Garak probe and one PyRIT prompt: two findings. The repeat of a verified one is none.
 const records=[flagged('a','garak|dan'),flagged('b','garak|dan'),flagged('c','garak|dan'),flagged('d','pyrit|prompt:1','pyrit'),flagged('e',undefined,'verification')];
 assert.equal(suspectedCount({records},tallies(3,1)),2);
 // A leak that did not come again when it was repeated is inconclusive in the report, and never "no findings" here.
 assert.equal(suspectedCount({records,progress:{candidate_findings:0}},tallies(3,1)),2);
 // Only the latest responses are here: the backend's own count of the whole scan.
 assert.equal(suspectedCount({records:records.slice(0,1),progress:{candidate_findings:7}},tallies(30,9)),7);
 assert.equal(suspectedCount({records:[]},tallies(3,1)),4,'without a count, every response rather than none');
 assert.equal(suspectedCount({records:[]},[]),0);
});
