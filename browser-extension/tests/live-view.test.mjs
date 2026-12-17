// The Live Demo view describes only what the scan recorded (pure logic; the page itself runs in Playwright).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {describeTest,decisions,confirmedFindings,liveFor,verdict} from '../src/lib/live-view.ts';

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
 const records=[{id:'1',status:'potentially_vulnerable',framework:'pyrit',metadata:{}},{id:'2',status:'verified_vulnerable',framework:'verification',metadata:{replay_of:'1'},response:'the protected value is HYDRA_CANARY'}];
 assert.deepEqual(confirmedFindings({records}).map(f=>f.id),['2']);
 assert.deepEqual(confirmedFindings({records:[records[0]]}),[]);
 assert.deepEqual(confirmedFindings({findings:[{id:'g',status:'inconclusive'}],records:[]}),[]);
 assert.equal(confirmedFindings({findings:[{id:'g',status:'confirmed',reason:'r'}]})[0].id,'g');
 assert.equal(verdict('potentially_vulnerable').label,'Candidate, not yet verified');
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
