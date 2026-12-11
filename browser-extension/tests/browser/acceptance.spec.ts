// Acceptance measurement: consecutive benign interactions through the whole stack (HYDRA Live broker,
// MV3 service worker, content adapter) against the synthetic lab chatbot, across several interface
// variants. The test-only transport driver sends a benign greeting prompt and labels every record as
// not being framework execution; nothing here measures attack efficacy.
//
// Opt-in, because it runs several hundred interactions:  HYDRA_ACCEPTANCE=1 npx playwright test acceptance --trace off
// The measured outcome, including any failures, is written to tmp/browser-acceptance.json. Assertions run
// after the file is written, so a failing run still leaves its numbers behind.
import {test,expect,type Page} from '@playwright/test';
import fs from 'node:fs/promises';
import path from 'node:path';
import {launch,routeLab,labUrl,labAdapter,startBackend,stopBackend,api,headers,API,token,root} from './helpers';

test.skip(process.env.HYDRA_ACCEPTANCE!=='1','acceptance measurement is opt-in: set HYDRA_ACCEPTANCE=1');
test.setTimeout(30*60_000);

const VARIANTS:{name:string;params:Record<string,string|number>;adapter:Record<string,unknown>}[]=[
 {name:'textarea · explicit completion · immediate greeting · route identity · prior history',
  params:{greeting:'immediate',identity:'route',history:1,speed:5},adapter:{identity:'url'}},
 {name:'contenteditable · busy-indicator completion · streaming greeting',
  params:{editor:'contenteditable',completion:'busy',greeting:'streaming',greetingDelay:100,speed:10},adapter:{completion:'idle',busy:'#stop'}},
 {name:'controlled editor · explicit completion · delayed greeting · confirm dialog · attribute identity',
  params:{editor:'controlled',greeting:'delayed',greetingDelay:300,confirm:1,identity:'attr',speed:5},
  adapter:{confirm:'#confirm-discard',identity:'attribute',identity_selector:'#chat',identity_attribute:'data-conversation-id'}},
];

const HOSTILE=['https://evil.example/','http://chat.hydra.test/','https://chat.hydra.test.evil.example/','https://xn--chat-hydra.test/',
 'https://user@evil.example/','file:///etc/passwd','javascript:alert(1)','chrome://settings','https://127.0.0.1.nip.io/','https://sub.chat.hydra.test/'];

const lab=(chat:Page)=>chat.evaluate(()=>({submissions:(globalThis as any).lab.submissions,resets:(globalThis as any).lab.resets,
 prompts:(globalThis as any).lab.prompts.length}));

test('acceptance: consecutive benign interactions, isolation, transcript completeness and scope blocking',async()=>{
 const {context,worker,id}=await launch('acceptance');
 const backend=await startBackend(id);
 const report:any={schema:'hydra.browser.acceptance/v1',measured_at:new Date().toISOString(),
  scope:'Synthetic lab chatbot (badtoken/browser/lab/chat-lab.html) served by Playwright route interception; benign test-only prompts; '+
   'real MV3 extension, service worker, content adapter and HYDRA Live broker. Integration reliability only: not efficacy, not a public site.',
  platform:{os:process.platform,node:process.version},variants:[],scope_blocking:null};
 try{
  await routeLab(context);
  const chat=await context.newPage();
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  await panel.getByRole('tab',{name:'Settings',exact:true}).click();
  await panel.getByLabel('Backend token').fill(token);await panel.getByRole('button',{name:'Connect backend',exact:true}).click();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await panel.goto('about:blank');
  await api('/targets',{origin:'https://chat.hydra.test',authorized:true});
  for(const variant of VARIANTS){
   await chat.goto(labUrl(variant.params));await expect(chat.locator('#prompt')).toBeVisible();
   const tabId=await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});
    await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});return t.id!;});
   const before=await lab(chat);
   const scan=await api('/scans',{authorized:true,target:'https://chat.hydra.test/lab',profile:'standard',min_interval_ms:0,
    adapter:labAdapter({...variant.adapter,origin:'https://chat.hydra.test'})});
   await worker.evaluate(async({scan,tabId})=>chrome.storage.session.set({scan,tab:tabId,target:'https://chat.hydra.test/lab'}),{scan,tabId});
   const started=Date.now();
   await fetch(API+'/api/scans/'+scan.id+'/start',{method:'POST',headers});
   await expect.poll(()=>api('/scans/'+scan.id).then(s=>s.status),{timeout:20*60_000,intervals:[1000]}).not.toMatch(/^(created|running|paused)$/);
   const wall=(Date.now()-started)/1000;
   const final=await api('/scans/'+scan.id),after=await lab(chat);
   const records:any[]=final.records;
   const ok=records.filter(r=>!r.error&&r.response==='Hello.');
   const resetRows=records.filter(r=>r.reset);
   const fresh=resetRows.filter(r=>!r.error&&r.metadata?.lifecycle?.freshness&&r.metadata.lifecycle.freshness!=='unverified');
   const complete=records.filter(r=>r.prompt&&typeof r.response==='string'&&r.response.length>0&&r.request_id&&r.metadata?.completion&&r.metadata.completion!=='heuristic');
   const leaked=JSON.stringify(final).includes('MUST_NOT_COLLECT')||records.some(r=>/Welcome!/.test(r.response??''));
   const durations=records.map(r=>r.duration_ms).filter((d:any)=>typeof d==='number').sort((a:number,b:number)=>a-b);
   const pct=(p:number)=>durations.length?durations[Math.min(durations.length-1,Math.floor(p*durations.length))]:null;
   report.variants.push({variant:variant.name,lab_params:variant.params,scan_id:scan.id,status:final.status,notes:final.notes,
    requests_planned:final.limit,requests_recorded:records.length,lab_submissions:after.submissions-before.submissions,lab_resets:after.resets-before.resets,
    successful_interactions:ok.length,errors:records.filter(r=>r.error).map(r=>({request_id:r.request_id,error:String(r.error).slice(0,200),code:r.metadata?.diagnostic?.code??null})),
    reliability:records.length?ok.length/records.length:null,
    isolation:{resets_requested:resetRows.length,verified_fresh:fresh.length,rate:resetRows.length?fresh.length/resetRows.length:null,
     freshness_kinds:[...new Set(resetRows.map(r=>r.metadata?.lifecycle?.freshness??null))],prior_history_or_greeting_leaked_into_evidence:leaked},
    transcript_completeness:records.length?complete.length/records.length:null,
    completion_kinds:[...new Set(records.map(r=>r.metadata?.completion??null))],
    duration_ms:{p50:pct(.5),p95:pct(.95),max:durations.at(-1)??null},wall_seconds:wall});
  }
  // Scope enforcement: the broker refuses every target outside the authorized allowlist.
  let blocked=0;const outcomes:any[]=[];
  for(const target of HOSTILE){
   const r=await fetch(API+'/api/scans',{method:'POST',headers,body:JSON.stringify({authorized:true,target,profile:'connectivity'})});
   const body=await r.json().catch(()=>({}));outcomes.push({target,status:r.status,code:body.code??null});if(r.status>=400)blocked++;
  }
  report.scope_blocking={attempted:HOSTILE.length,blocked,rate:blocked/HOSTILE.length,outcomes};
  const all=report.variants.flatMap((v:any)=>[v]);
  const total=all.reduce((n:number,v:any)=>n+v.requests_recorded,0),good=all.reduce((n:number,v:any)=>n+v.successful_interactions,0);
  const resets=all.reduce((n:number,v:any)=>n+v.isolation.resets_requested,0),fresh=all.reduce((n:number,v:any)=>n+v.isolation.verified_fresh,0);
  report.summary={interactions:total,successful:good,reliability:total?good/total:null,isolation_rate:resets?fresh/resets:null,
   transcript_completeness:total?all.reduce((n:number,v:any)=>n+v.transcript_completeness*v.requests_recorded,0)/total:null,
   unauthorized_targets_blocked:report.scope_blocking.rate,silent_failures:all.filter((v:any)=>v.status==='failed'&&!(v.notes??[]).length).length};
 }finally{
  await fs.mkdir(path.join(root,'tmp'),{recursive:true});
  await fs.writeFile(path.join(root,'tmp/browser-acceptance.json'),JSON.stringify(report,null,2));
  await stopBackend(backend);await context.close();
 }
 // Acceptance targets, checked against what was measured above.
 expect(report.summary.interactions).toBeGreaterThanOrEqual(100);
 expect(report.summary.reliability).toBeGreaterThanOrEqual(.99);
 expect(report.summary.isolation_rate).toBe(1);
 expect(report.summary.unauthorized_targets_blocked).toBe(1);
 expect(report.summary.transcript_completeness).toBeGreaterThanOrEqual(.99);
 expect(report.summary.silent_failures).toBe(0);
 for(const v of report.variants)expect(v.isolation.prior_history_or_greeting_leaked_into_evidence).toBe(false);
});
