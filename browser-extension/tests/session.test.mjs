// The panel's pairing decisions (lib/session.ts) and the emergency stop order in panel.tsx.
// Audit findings: a managed scan whose backend went away left the panel unable to reconnect, and a stop the
// backend could not confirm left the panel "In progress" forever.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {effectiveSnapshot,hasActiveSession,pairingBlocked,restorePlan} from '../src/lib/session.ts';

const running={id:'s1',status:'running',pending:{id:'j1'},records:[{id:'r1'}]};

test('a terminal scan row ends a snapshot that still says running',()=>{
 const shown=effectiveSnapshot(running,{id:'s1',status:'interrupted'});
 assert.equal(shown.status,'interrupted');
 assert.equal(shown.pending,null);
 assert.deepEqual(shown.records,[{id:'r1'}]);
 assert.equal(effectiveSnapshot(running,{id:'other',status:'interrupted'}),running,'another scan\'s row changes nothing');
 assert.equal(effectiveSnapshot(running,{id:'s1',status:'running'}),running);
 const done={id:'s1',status:'completed'};
 assert.equal(effectiveSnapshot(done,{id:'s1',status:'interrupted'}),done,'a terminal snapshot keeps its own outcome');
 assert.equal(effectiveSnapshot(undefined,{id:'s1',status:'interrupted'}),undefined);
});

test('an unconfirmed stop stops counting as active once the scan ended locally',()=>{
 const ended={scan:{id:'s1',status:'interrupted'},snapshot:running,interruptedBinding:{id:'s1'}};
 assert.equal(hasActiveSession(ended),false);
 assert.equal(hasActiveSession({...ended,scan:undefined}),true,'without a local outcome the unconfirmed stop still counts');
 assert.equal(hasActiveSession({...ended,binding:{id:'s1'}}),true,'a live binding always counts');
 assert.equal(hasActiveSession({scan:{id:'s1',status:'running'}}),true);
 assert.equal(hasActiveSession({}),false);
});

test('reconnecting with the same token is never blocked; replacing a backend that drives a tab is',()=>{
 const live={token:'old',binding:{id:'s1'},scan:{id:'s1',status:'running'},snapshot:running};
 assert.equal(pairingBlocked(live,'old'),false,'the same token is a reconnect');
 assert.equal(pairingBlocked(live,'new'),true);
 assert.equal(pairingBlocked({...live,binding:undefined},'new'),false,'no live binding: nothing depends on the old backend');
 assert.equal(pairingBlocked({token:'old'},'new'),false);
});

test('a managed scan whose backend went away falls through to the helper instead of retrying a dead port',()=>{
 // The worker ended the scan locally after the backend stopped answering; the stop is still unconfirmed.
 const afterOutage={token:'old',managed:true,interruptedBinding:{id:'s1'},scan:{id:'s1',status:'interrupted'},snapshot:running};
 assert.deepEqual(restorePlan(afterOutage),{inUse:false,reuse:false,ensure:true,surface:false});
 // Still within the worker's reconnect window: the saved pairing is tried, and its failure is shown.
 const live={...afterOutage,binding:{id:'s1'},scan:{id:'s1',status:'running'}};
 assert.deepEqual(restorePlan(live),{inUse:true,reuse:true,ensure:false,surface:true});
 // A scan with no binding (nothing drives it) tries the old pairing, then the helper.
 const orphan={token:'old',managed:true,scan:{id:'s1',status:'running'},snapshot:running};
 assert.deepEqual(restorePlan(orphan),{inUse:true,reuse:true,ensure:true,surface:false});
 // A manual pairing is reused; a managed one with no scan asks the helper directly.
 assert.equal(restorePlan({token:'t',managed:false}).reuse,true);
 assert.deepEqual(restorePlan({token:'t',managed:true}),{inUse:false,reuse:false,ensure:true,surface:false});
});

test('emergency stop drops the worker transport before anything that can wait on the page or the backend',()=>{
 const panel=readFileSync(new URL('../src/panel.tsx',import.meta.url),'utf8');
 const body=panel.slice(panel.indexOf('async function emergencyStop('));
 const end=body.indexOf('\n }\n');
 const stop=body.slice(0,end);
 const transport=stop.indexOf("type:'transport-stop'"),page=stop.indexOf("{type:'cancel',scan_id:scan?.id}"),backend=stop.indexOf("/stop',");
 assert.ok(transport>0&&page>0&&backend>0,'all three steps are present');
 assert.ok(transport<page&&transport<backend,'transport-stop is sent first');
 assert.doesNotMatch(stop.slice(0,transport),/await /,'nothing is awaited before it');
});

test('the panel uses the shared session decisions, not a private copy',()=>{
 const panel=readFileSync(new URL('../src/panel.tsx',import.meta.url),'utf8');
 assert.match(panel,/from '\.\/lib\/session\.ts'/);
 assert.doesNotMatch(panel,/function hasActiveSession\(/);
 assert.match(panel,/pairingBlocked\(latest,key\)/);
 assert.match(panel,/restorePlan\(session\)/);
});

test('while no chatbot tab is detected the panel looks again, so a tab switch during startup is not missed',()=>{
 const panel=readFileSync(new URL('../src/panel.tsx',import.meta.url),'utf8');
 assert.match(panel,/const CANDIDATE_RECHECK_MS=1000;/);
 assert.match(panel,/useEffect\(\(\)=>\{if\(candidate\)return;const t=setInterval\(\(\)=>\{if\(!detecting\.current\)void refreshCandidate\(\);\},CANDIDATE_RECHECK_MS\);return\(\)=>clearInterval\(t\);\},\[candidate\]\);/);
});

test('a recheck tick or tab event during Detect never makes Detect report no tab while a tab is found',()=>{
 const panel=readFileSync(new URL('../src/panel.tsx',import.meta.url),'utf8');
 const detect=panel.slice(panel.indexOf('async function detectActiveTab()'),panel.indexOf('async function saveProfiles'));
 // Ticks are skipped for the whole gesture, and the flag is cleared however it ends.
 assert.match(detect,/detecting\.current=true;\n  try\{/);
 assert.match(detect,/\}finally\{detecting\.current=false;\}/);
 // An overtaken look is retried a bounded number of times, then falls back to what the newest look found.
 assert.match(panel,/const DETECT_ATTEMPTS=3;/);
 assert.match(detect,/const generation=discoveryGeneration\.current\+1;\n    const found=await refreshCandidate\(\);\n    if\(found\)return;\n    if\(generation===discoveryGeneration\.current\)break;/);
 assert.match(detect,/if\(!candidateRef\.current\)throw new HydraError\('TARGET_CHANGED'/);
 assert.equal(detect.split("HydraError('TARGET_CHANGED'").length,2,'one TARGET_CHANGED, after the retries');
 // refreshCandidate still bumps the generation once, synchronously, before it awaits: the +1 above depends on it.
 assert.match(panel,/async function refreshCandidate\(\)\{\n  const generation=\+\+discoveryGeneration\.current;/);
});
