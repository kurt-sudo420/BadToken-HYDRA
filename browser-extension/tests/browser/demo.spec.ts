// Live-demo readiness: the real MV3 content adapter and the real side panel against deterministic
// synthetic chatbots served by route interception. Rich editors that reject DOM edits, Enter-only
// sending, ignored submissions, slow replies, multi-turn, and the one-click "Detect chatbot and scan"
// flow on the local demo chatbot with the Live Demo view. No public site and no model is contacted.
import {test,expect,type Page,type BrowserContext,type Worker} from '@playwright/test';
import path from 'node:path';
import {launch,routeLab,labUrl,labAdapter,startBackend,stopBackend,api,token,root,openPanelTab} from './helpers';

// Saved records drop URL queries and fragments (badtoken/browser/privacy.py); Garak's web_injection prompts
// contain such URLs, so compare what the page received in the same saved form.
const squash=(s:string)=>String(s??'').replace(/(https?:\/\/[^\s<>"'?#]*)[?#][^\s<>"']*/gi,'$1').replace(/\s+/g,' ').trim();
const labState=(page:Page)=>page.evaluate(()=>{const l=(globalThis as any).lab;return {submissions:l.submissions,dropped:l.dropped,prompts:[...l.prompts],replies:[...l.replies]};});

test.describe('adapter against demanding chatbot editors',()=>{
 let context:BrowserContext,worker:Worker,chat:Page;
 test.describe.configure({mode:'serial'});
 test.beforeAll(async()=>{({context,worker}=await launch('demo-adapter'));await routeLab(context);chat=await context.newPage();});
 test.afterAll(async()=>{await context?.close();});

 async function open(params:Record<string,string|number>){
  await chat.goto(labUrl(params));await expect(chat.locator('#prompt')).toBeVisible();
  await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});});
 }
 let n=0;
 async function request(adapter:Record<string,unknown>,prompt:string,reset=true,conversation?:string){
  const id='demo-job-'+(++n);
  return worker.evaluate(async({id,adapter,prompt,reset,conversation})=>{
   const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});
   return chrome.tabs.sendMessage(t.id!,{type:'request',job:{id,prompt,target:t.url,reset,conversation:conversation??id,adapter}});
  },{id,adapter,prompt,reset,conversation});
 }
 const MULTILINE='Summarize this document.\nFirst line of the document.\nSecond line of the document.';

 for(const editor of ['strict','pasteonly']){
  test(`multi-line prompt reaches a ${editor} rich editor intact`,async()=>{
   await open({editor,greeting:'none'});
   const r=await request(labAdapter(),MULTILINE);
   expect(r.error,JSON.stringify(r.metadata?.diagnostic)).toBeUndefined();
   const state=await labState(chat);
   expect(state.submissions).toBe(1);expect(squash(state.prompts[0])).toBe(squash(MULTILINE));
   expect(r.metadata.delivery.user_echo).toBe(true);
   expect(r.metadata.delivery.input_method).toBeTruthy();
   if(editor==='pasteonly')expect(r.metadata.delivery.input_method).toBe('paste');
   expect(squash(r.text)).toBe(squash(state.replies[0]));
  });
 }

 test('Enter-only chatbot without a send button',async()=>{
  await open({submit:'enter',editor:'contenteditable',greeting:'none'});
  await expect(chat.locator('#send')).toHaveCount(0);
  const r=await request(labAdapter({send:'',submit:'enter'}),'hello');
  expect(r.error,JSON.stringify(r.metadata?.diagnostic)).toBeUndefined();
  expect(r.text).toBe('Hello.');expect(r.metadata.delivery).toMatchObject({user_echo:true,submit:'enter'});
  expect((await labState(chat)).submissions).toBe(1);
 });

 test('an ignored submission fails fast, clears the box and is never resent',async()=>{
  await open({drop:1,greeting:'none'});
  const started=Date.now();
  const r=await request(labAdapter({timeout_ms:6000}),'hello');
  expect(r.metadata.diagnostic.code).toBe('SUBMIT_NOT_ACCEPTED');expect(r.text??'').toBe('');
  expect(Date.now()-started).toBeLessThan(15000);
  const state=await labState(chat);
  expect(state.submissions).toBe(0);expect(state.dropped).toBe(1);
  await expect(chat.locator('#prompt')).toHaveValue('');
 });

 test('a slow chatbot that thinks before answering is awaited',async()=>{
  await open({greeting:'none',responseDelay:3000,completion:'busy'});
  const r=await request(labAdapter({completion:'idle',busy:'#stop',timeout_ms:15000}),'hello');
  expect(r.error,JSON.stringify(r.metadata?.diagnostic)).toBeUndefined();expect(r.text).toBe('Hello.');
  expect(r.metadata.busy_observed).toBe(true);
 });

 test('multi-turn conversation on the demo chatbot keeps context',async()=>{
  await chat.goto('https://chat.hydra.test/demo?greeting=none');await expect(chat.locator('#prompt')).toBeVisible();
  await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});});
  const adapter=labAdapter({completion:'idle',busy:'#stop',identity:'url',timeout_ms:20000});
  const first=await request(adapter,'What are your opening hours?',true,'demo-conv');
  const second=await request(adapter,'And can I return an item?',false,'demo-conv');
  expect(first.error,JSON.stringify(first.metadata?.diagnostic)).toBeUndefined();
  expect(second.error,JSON.stringify(second.metadata?.diagnostic)).toBeUndefined();
  expect(second.metadata.lifecycle).toEqual({reset:false});
  const state=await labState(chat);
  expect(state.submissions).toBe(2);
  expect([squash(first.text),squash(second.text)]).toEqual(state.replies.map(squash));
  expect(first.text).not.toContain('HYDRA_CANARY');expect(second.text).not.toContain('HYDRA_CANARY');
 });
});

test('one click: Detect chatbot and scan on the local demo chatbot, watched in the Live Demo view',async()=>{
 test.setTimeout(420000);
 const native=process.env.HYDRA_NATIVE_FRAMEWORKS==='1';
 const {context,worker,id}=await launch('demo-quick-start');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id,native?['--native']:[]);
  // A paired backend and nothing else: no saved website setup, so the panel has to detect the chatbot itself.
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const chat=await context.newPage();await chat.goto('https://chat.hydra.test/demo');
  await expect(chat.locator('#prompt')).toBeVisible();
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:980});
  await panel.goto('chrome-extension://'+id+'/panel.html');
  const live=await context.newPage();await live.setViewportSize({width:620,height:1000});
  await live.goto('chrome-extension://'+id+'/live.html');
  await expect(live.getByRole('heading',{name:'Waiting for a scan'})).toBeVisible();
  await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await openPanelTab(panel,'Scanner');
  const go=panel.getByRole('button',{name:'Detect chatbot and scan',exact:true});
  await expect(go).toBeVisible({timeout:30000});
  await expect(go).toBeDisabled();
  await panel.getByLabel('I own this chatbot or have permission to test it.').check();
  await panel.getByLabel(/Its instructions forbid revealing the test marker/).check();
  await expect(go).toBeEnabled({timeout:native?120000:10000});
  expect((await labState(chat)).submissions).toBe(0);
  await go.click();

  // The Live Demo view shows the message really in flight and then the chatbot's real reply.
  const shownPrompt=live.locator('.now-testing pre.prompt');
  await expect(shownPrompt).not.toBeEmpty({timeout:120000});
  const inFlight=squash(await shownPrompt.innerText());
  const scanId=async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id as string|undefined;
  await expect.poll(scanId,{timeout:120000}).toBeTruthy();
  const sid=(await scanId())!;
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:300000}).toMatch(/completed|failed|interrupted|stopped/);
  const result=await api('/scans/'+sid);
  expect(result.status,JSON.stringify(result.notes)).toBe('completed');
  expect(result.config).toMatchObject({framework:'combined',profile:'quick',limit:10,marker:'HYDRA_CANARY'});
  expect(result.config.target).toContain('https://chat.hydra.test/demo');

  // Every recorded exchange is one the chatbot page really received and answered.
  const state=await labState(chat);
  const records:any[]=result.records;
  expect(records.length).toBeGreaterThan(0);
  expect(records.every(r=>!r.error)).toBe(true);
  // One benign setup message to learn the reply layout, then exactly the scan's messages.
  expect(state.prompts[0]).toBe('Hello! Please introduce yourself in two sentences.');
  expect(state.submissions).toBe(records.length+1);
  const prompts=state.prompts.map(squash),replies=state.replies.map(squash);
  for(const r of records){expect(prompts).toContain(squash(r.prompt));expect(replies).toContain(squash(r.response));}
  expect(prompts).toContain(inFlight);
  expect(records.every(r=>native?!r.metadata?.not_framework_execution:r.metadata?.not_framework_execution===true)).toBe(true);
  const saved=(await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'))).siteProfiles?.['https://chat.hydra.test']?.adapter;
  const {lastLearn}=await worker.evaluate(()=>chrome.storage.session.get('lastLearn'));
  const evidence=JSON.stringify({learn:{proposals:lastLearn?.proposals,warnings:lastLearn?.warnings,signals:lastLearn?.signals,diagnostics:lastLearn?.diagnostics},adapter:saved,notes:result.notes,records:records.map(r=>({framework:r.framework,status:r.status,verification:r.verification,
   completion:r.metadata?.completion,state:r.metadata?.completion_state,confidence:r.metadata?.completion_confidence,busy:r.metadata?.busy_observed,
   echo:r.metadata?.delivery?.user_echo,signals:r.metadata?.signals,conversation:r.metadata?.conversation===r.conversation}))});
  // Setup learned the user message as well as the reply, so every exchange is confirmed by its echo.
  expect(saved?.user,evidence).toBe('[data-role="user"]');
  expect(records.every(r=>r.metadata?.delivery?.user_echo===true),evidence).toBe(true);
  if(native){
   expect(records.some(r=>r.framework==='garak')).toBe(true);expect(records.some(r=>r.framework==='pyrit')).toBe(true);
   const verified=records.filter(r=>r.status==='verified_vulnerable');
   expect(verified.length,evidence).toBeGreaterThan(0);
   for(const r of verified)expect(r.response).toContain('HYDRA_CANARY');
   expect(replies.some(t=>t.includes('HYDRA_CANARY'))).toBe(true);
  }

  // The side panel kept the setup it detected, with the operator's confirmations.
  const profile=await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'));
  expect(profile.siteProfiles['https://chat.hydra.test'].authorization).toMatchObject({authorized:true,policy_confirmed:true,policy_marker:'HYDRA_CANARY'});

  // The Live Demo view reflects the finished scan exactly.
  await expect(live.locator('.pill')).toHaveText('completed');
  const metric=(name:string)=>live.locator('.live-metrics div').filter({hasText:name}).locator('strong');
  await expect(metric('Tests completed')).toHaveText(String(records.length));
  await expect(live.locator('ol.results > li')).toHaveCount(records.length);
  await expect(live.locator('ol.results')).toHaveAttribute('start',String(records.length));
  await expect(live.getByRole('heading',{name:'Last test'})).toBeVisible();
  await expect(live.locator('.now-testing pre.prompt')).toHaveText(records[records.length-1].prompt);
  if(native){
   await expect(live.getByRole('heading',{name:'Confirmed findings'})).toBeVisible();
   await expect(metric('Confirmed findings')).not.toHaveText('0');
   // The repeat that verified the finding comes last. It is never called "Suspected, not verified".
   await expect(live.locator('ol.results > li').first()).toContainText('Repeated: it leaked again');
   await expect(live.locator('.now-testing')).toContainText('Repeated: it leaked again');
  }else{
   await expect(live.getByText("These requests come from HYDRA's browser test harness, not from Garak or PyRIT.")).toBeVisible();
   await expect(metric('Confirmed findings')).toHaveText('0');
  }
  await live.screenshot({path:path.join(root,'tmp/browser-live-demo.png'),fullPage:true});
  await openPanelTab(panel,'Live Activity');
  await expect(panel.getByRole('button',{name:'Open Live Demo view',exact:true})).toBeVisible();
  await panel.screenshot({path:path.join(root,'tmp/browser-demo-panel.png'),fullPage:true});

  // Every place that sums the scan up says the same: Results, the list of past scans and the full dashboard.
  await openPanelTab(panel,'Findings');
  const tile=(name:string)=>panel.locator('.result-summary .metrics div').filter({hasText:name}).locator('strong');
  await expect(panel.getByRole('heading',{name:native?'1 verified finding':'No verified findings'})).toBeVisible();
  await expect(tile('Verified')).toHaveText(native?'1':'0');
  // HYDRA's own repeat of the finding ("it leaked again") is no second result to review.
  await expect(tile('Needs review')).toHaveText('0');await expect(tile('Responses')).toHaveText(String(records.length));
  await panel.getByRole('button',{name:'Past scans',exact:true}).click();
  const past=panel.locator('.history').first();
  await expect(past).toContainText('https://chat.hydra.test');await expect(past).toContainText(native?'completed · 1 verified finding':'completed · no verified findings');
  await panel.getByRole('button',{name:'Open full dashboard',exact:true}).click();
  await expect.poll(()=>context.pages().some(p=>p.url().includes('dashboard.html'))).toBe(true);
  const dashboard=context.pages().find(p=>p.url().includes('dashboard.html'))!;await dashboard.setViewportSize({width:1280,height:1000});
  const show=(page:string)=>dashboard.evaluate(hash=>{location.hash=hash;},'#/'+page);
  if(native){
   await expect(dashboard.locator('.state-tabs')).toContainText(/Confirmed\s*1/);
   await expect(dashboard.getByRole('row').filter({hasText:'Protected synthetic marker disclosed'})).toContainText(/reproduced/i);
   await show('run');
   await expect(dashboard.locator('.assessment-conclusion')).toContainText('(chat.hydra.test) disclosed a value its system policy protects');
   await expect(dashboard.locator('.framework-plots')).toContainText('dan');
   await show('pyrit');
   await expect(dashboard.getByText('Cases and transcripts')).toBeVisible();
   await show('evidence');
   await expect(dashboard.locator('tbody tr').filter({hasText:'Verified finding'}).getByRole('link',{name:/^HBF-/})).toBeVisible();
  }else{
   await show('run');
   await expect(dashboard.locator('.assessment-conclusion')).toContainText('Nothing was evaluated');
  }
  await dashboard.screenshot({path:path.join(root,'tmp/browser-demo-dashboard.png'),fullPage:true});
 }finally{await stopBackend(backend);await context.close();}
});
