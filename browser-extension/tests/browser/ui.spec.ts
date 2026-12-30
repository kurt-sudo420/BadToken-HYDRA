import {openPanelTab} from './helpers';
// Panel-level regression: the actual side panel, service worker, content adapter and backend.
import {test,expect,type Page} from '@playwright/test';
import path from 'node:path';
import fs from 'node:fs/promises';
import {launch,routeLab,labUrl,startBackend,stopBackend,api,token,root,PORT} from './helpers';

const shot=(page:Page,name:string)=>page.screenshot({path:path.join(root,'tmp/browser-ui-'+name+'.png'),fullPage:true});
const lab=(chat:Page)=>chat.evaluate(()=>({submissions:(globalThis as any).lab.submissions,resets:(globalThis as any).lab.resets}));

test('greeting chatbot: detect, preflight, scan and verify through the panel (reported failure)',async()=>{
 const {context,worker,id}=await launch('ui-greeting',['https://chat.hydra.test/*','https://other.hydra.test/*']);
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);await routeLab(context,'https://other.hydra.test');
  backend=await startBackend(id);
  const chat=await context.newPage();
  // Streaming greeting on every new conversation, vulnerable synthetic policy, identity in the URL.
  await chat.goto(labUrl({greeting:'streaming',greetingDelay:150,speed:25,mode:'vulnerable',identity:'route'}));
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(panel,'Settings');
  await expect(panel.getByLabel('Backend port')).toHaveValue(String(PORT));
  await panel.getByLabel('Backend token').fill(token);await panel.getByRole('button',{name:'Connect backend',exact:true}).click();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await openPanelTab(panel,'Target');await chat.bringToFront();
  await expect(panel.locator('.url')).toContainText('https://chat.hydra.test/lab');
  await expect(chat.locator('[data-role="assistant"]')).toHaveCount(1);
  await panel.getByRole('button',{name:'Auto-detect controls',exact:true}).click();
  await expect(panel.getByText('Detected · validate to confirm')).toBeVisible();
  await expect(panel.locator('.role').filter({hasText:'Chat input'}).locator('code')).toHaveText('#prompt');
  expect(await lab(chat)).toEqual({submissions:0,resets:0});
  await shot(panel,'discovery');
  // Declare the greeting and identity explicitly, then calibrate the reset (active, no prompts).
  await panel.getByLabel('Conversation identity').selectOption('url');
  await panel.getByLabel(/I authorize HYDRA to click New chat twice/).check();
  await panel.getByRole('button',{name:'Calibrate reset',exact:true}).click();
  await expect(panel.getByText(/Recommended: greeting/)).toContainText('expected',{timeout:30000});
  expect((await lab(chat)).submissions).toBe(0);
  await panel.getByRole('button',{name:'Apply recommendation',exact:true}).click();
  await expect(panel.getByRole('combobox',{name:/^Greeting behavior/})).toHaveValue('expected');
  await panel.getByLabel('I own this website or have permission to assess it.').check();
  await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
  await panel.getByRole('button',{name:'Authorize and save target',exact:true}).click();await expect(panel.getByRole('alert')).toHaveCount(0);
  await expect(panel.locator('.profile')).toContainText('authorized');
  await shot(panel,'target');
  await openPanelTab(panel,'Preflight');
  await panel.getByRole('button',{name:'Run passive preflight',exact:true}).click();
  const checks=panel.locator('.checks');
  await expect(checks).toContainText('Backend connectivity');await expect(checks).toContainText('Conversation freshness');
  await expect(checks.locator('li').filter({hasText:'Conversation freshness'})).toContainText('passed');
  await expect(checks.locator('li').filter({hasText:'Target authorization'})).toContainText('passed');
  await expect(checks.locator('li').filter({hasText:'Automatic greeting'})).toContainText('Greeting expected');
  expect(await lab(chat)).toMatchObject({submissions:0});
  await shot(panel,'preflight');
  await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();await panel.getByLabel('Minimum interval (ms)').fill('0');
  await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  await expect(panel.getByText('running',{exact:true})).toBeVisible();
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:90000}).toBe('completed');
  const result=await api('/scans/'+sid);
  expect(result.findings[0].status).toBe('confirmed');expect(result.records).toHaveLength(3);
  for(const r of result.records){
   expect(r.response).not.toContain('Welcome');
   expect(r.metadata.lifecycle).toMatchObject({reset:true,greeting_count:1,freshness:'identity',identity_changed:true});
   expect(r.metadata.completion).toBe('explicit-dom-marker');
  }
  expect((await lab(chat)).submissions).toBe(3);
  await panel.getByText('Technical details',{exact:true}).click();
  await expect(panel.getByText('1 detected · baseline only, excluded from evidence')).toBeVisible();
  await shot(panel,'live-lifecycle');
  await fs.writeFile(path.join(root,'tmp/browser-ui-greeting-scan.json'),JSON.stringify({scope:'synthetic streaming-greeting chatbot; common engine through the real panel',
   status:result.status,reservations:result.reserved,finding:result.findings[0].status,
   records:result.records.map((r:any)=>({response:r.response,lifecycle:r.metadata.lifecycle,completion:r.metadata.completion}))},null,2));
  // Manual verification is recorded beside the machine verdict.
  await openPanelTab(panel,'Findings');await panel.locator('details.finding').first().click();
  await panel.getByLabel('Review note').fill('Reproduced manually in the lab');
  await panel.getByRole('button',{name:'Confirm manually',exact:true}).click();
  await expect(panel.getByText('Operator: operator confirmed')).toBeVisible();
  expect((await api('/scans/'+sid)).findings[0].status).toBe('confirmed');
  await shot(panel,'findings-review');
  // Profiles: export, delete, import (arrives unauthorized), never applied to another origin.
  await openPanelTab(panel,'Target');
  const download=panel.waitForEvent('download');await panel.getByRole('button',{name:'Export all',exact:true}).click();
  const file=await (await download).path();const exported=JSON.parse(await fs.readFile(file!,'utf8'));
  expect(exported.schema).toBe('hydra.adapter-profiles/v2');expect(exported.profiles[0].adapter.greeting).toBe('expected');
  await panel.locator('.profile').getByRole('button',{name:'Delete',exact:true}).click();await expect(panel.locator('.profile')).toHaveCount(0);
  await panel.locator('label.file input').setInputFiles(file!);
  await expect(panel.locator('.profile')).toContainText('imported · not authorized');
  const stored=await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'));
  expect(stored.siteProfiles['https://chat.hydra.test'].authorization.authorized).toBe(false);
  await chat.goto(labUrl({},'https://other.hydra.test'));await chat.bringToFront();
  await expect(panel.locator('.url')).toContainText('https://other.hydra.test');
  await expect(panel.getByText('Not bound yet')).toBeVisible();
  await expect(panel.locator('.profile').getByRole('button',{name:'Open the site to edit'})).toBeDisabled();
 }finally{await stopBackend(backend);await context.close();}
});

test('failures are explained: reset failure, bad token, backend unavailable, emergency stop',async()=>{
 const {context,worker,id}=await launch('ui-failures');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  const chat=await context.newPage();await chat.goto(labUrl({reset:'fail',history:1}));
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(panel,'Settings');
  await panel.getByLabel('Backend token').fill('wrong-token-'+'y'.repeat(40));await panel.getByRole('button',{name:'Connect backend'}).click();
  await expect(panel.getByRole('alert')).toContainText('Backend authentication failed');await expect(panel.getByRole('alert')).toContainText('BACKEND_AUTH');
  await shot(panel,'error-auth');
  await panel.getByLabel('Backend token').fill(token);await panel.getByRole('button',{name:'Connect backend'}).click();await expect(panel.getByText('● Backend connected')).toBeVisible();
  await openPanelTab(panel,'Target');await chat.bringToFront();await expect(panel.locator('.url')).toContainText('chat.hydra.test');
  await panel.getByText('Register a custom DOM adapter').click();
  for(const [k,v] of [['input','#prompt'],['send','#send'],['response','[data-role="assistant"]'],['user','[data-role="user"]'],['reset','#new-chat']])await panel.getByLabel(k+' selector',{exact:true}).fill(v);
  await panel.getByLabel('Reset timeout (ms)').fill('1500');
  await panel.getByLabel('I own this website or have permission to assess it.').check();await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
  await panel.getByRole('button',{name:'Authorize and save target'}).click();await expect(panel.getByRole('alert')).toHaveCount(0);
  await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  await expect(panel.getByRole('heading',{name:'Live assessment failed'})).toBeVisible({timeout:30000});
  const failure=panel.locator('section').filter({has:panel.getByRole('heading',{name:'Failures'})});
  await expect(failure).toContainText('Reset did not clear the conversation');await expect(failure).toContainText('#new-chat');
  await expect(failure).toContainText('No prompt was sent');
  expect((await lab(chat)).submissions).toBe(0);
  await shot(panel,'error-reset');
  await openPanelTab(panel,'Findings');
  await expect(panel.locator('.result-summary')).toContainText('Scan needs attention');
  await expect(panel.locator('.result-summary')).toContainText('did not finish');
  await panel.getByRole('button',{name:'View activity',exact:true}).click();
  // Emergency stop with a long rate limit: no further submission after the stop.
  await chat.goto(labUrl({}));await chat.bringToFront();
  await openPanelTab(panel,'Target');await expect(panel.locator('.url')).toContainText('/lab');
  await panel.getByRole('button',{name:'Validate compatibility'}).click();await expect(panel.getByRole('alert')).toHaveCount(0);
  await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();await panel.getByLabel('Minimum interval (ms)').fill('8000');
  await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  const sid=await expect.poll(async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.status,{timeout:10000}).toBe('running').then(async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id);
  await expect.poll(()=>lab(chat).then(l=>l.submissions),{timeout:20000}).toBe(1);
  await panel.getByRole('button',{name:'Stop scan',exact:true}).click();
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status)).toBe('stopped');
  await chat.waitForTimeout(9000);expect((await lab(chat)).submissions).toBe(1);
  await expect(panel.locator('.notice').filter({hasText:'Stopped by the operator. No further message is sent'}).first()).toBeVisible();
  // The operator's own stop is not listed as something that failed.
  await expect(panel.getByRole('heading',{name:'Live assessment stopped'})).toBeVisible();
  await expect(panel.getByRole('heading',{name:'Failures'})).toHaveCount(0);
  await shot(panel,'emergency-stop');
  await openPanelTab(panel,'Findings');await expect(panel.locator('.result-summary')).toContainText('Scan stopped');
  await panel.getByRole('button',{name:'View activity',exact:true}).click();
  // Backend unavailable: preflight reports it and sends nothing.
  await stopBackend(backend);backend=undefined;
  await openPanelTab(panel,'Preflight');await panel.getByRole('button',{name:'Run passive preflight'}).click();
  await expect(panel.locator('.checks')).toContainText('Backend unavailable');
  await shot(panel,'error-backend-down');
  expect((await lab(chat)).submissions).toBe(1);
 }finally{await stopBackend(backend);await context.close();}
});

test('backend disconnect mid-assessment fails closed and preserves evidence',async()=>{
 const {context,worker,id}=await launch('ui-disconnect');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  const chat=await context.newPage();await chat.goto(labUrl({}));
  await api('/targets',{origin:'https://chat.hydra.test',authorized:true});
  const adapter={kind:'generic',input:'#prompt',send:'#send',response:'[data-role="assistant"]',reset:'#new-chat',user:'[data-role="user"]',greeting:'none',greeting_settle_ms:300};
  const s=await api('/scans',{authorized:true,target:chat.url(),framework:'common',policy_confirmed:true,profile:'custom',limit:9,adapter,min_interval_ms:4000});
  const tabId=await worker.evaluate(async()=>(await chrome.tabs.query({url:'https://chat.hydra.test/*'}))[0].id!);
  await worker.evaluate(async(tabId)=>chrome.scripting.executeScript({target:{tabId},files:['adapter.js']}),tabId);
  await worker.evaluate(async({s,tabId,token,target})=>chrome.storage.session.set({token,scan:s,tab:tabId,target}),{s,tabId,token,target:chat.url()});
  await api('/scans/'+s.id+'/start',{});
  await expect.poll(()=>lab(chat).then(l=>l.submissions),{timeout:20000}).toBe(1);
  await expect.poll(()=>api('/scans/'+s.id).then(x=>x.records.length),{timeout:15000}).toBe(1);
  await stopBackend(backend);backend=undefined;
  await expect.poll(async()=>(await worker.evaluate(()=>chrome.storage.session.get('recovery'))).recovery??'',{timeout:15000}).toContain('Backend connection interrupted');
  await chat.waitForTimeout(6000);expect((await lab(chat)).submissions).toBe(1);
  backend=await startBackend(id);
  const saved=await api('/scans/'+s.id);
  expect(saved.status).toBe('interrupted');expect(saved.records.length).toBeGreaterThanOrEqual(1);
  // Graceful stop (SIGTERM on Linux) or hard kill (Windows): either way the evidence says why.
  expect(saved.notes.map((n:any)=>typeof n==='string'?n:JSON.stringify(n)).join(' ')).toMatch(/uncertain requests are not replayed/i);
 }finally{await stopBackend(backend);await context.close();}
});

test('switching websites selects that site\'s saved setup and never reuses another site\'s selectors',async()=>{
 const {context,worker,id}=await launch('ui-switch',['https://chat.hydra.test/*','https://other.hydra.test/*']);
 try{
  await routeLab(context);await routeLab(context,'https://other.hydra.test');
  const profile=(origin:string,input:string,name:string)=>({schema:'hydra.adapter-profile/v2',name,origin,
   adapter:{kind:'generic',origin,version:3,input,send:'#send',response:'[data-role="assistant"]',reset:'#new-chat',user:'[data-role="user"]',busy:'',frame:'',confirm:'',container:'',
    completion:'marker',marker_selector:'[data-complete="true"]',done_selector:'',idle_ms:1000,timeout_ms:8000,reset_timeout_ms:4000,greeting:'none',greeting_settle_ms:300,identity:'none',identity_selector:'',identity_attribute:''},
   authorization:{authorized:true,approved_at:'2026-12-01T00:00:00Z',policy_confirmed:false,policy_marker:'',source:'local'},validation:null,created_at:'2026-12-01T00:00:00Z',updated_at:'2026-12-01T00:00:00Z'});
  await worker.evaluate(p=>chrome.storage.local.set({siteProfiles:p}),{'https://chat.hydra.test':profile('https://chat.hydra.test','#prompt','Chat lab'),
   'https://other.hydra.test':profile('https://other.hydra.test','#other-input','Other lab')});
  const chat=await context.newPage();await chat.goto(labUrl({}));
  const other=await context.newPage();await other.goto(labUrl({},'https://other.hydra.test'));
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(panel,'Scanner');
  // In this test the side panel is a third tab. Let it finish startup and install
  // its tab listeners before moving focus away from the extension.
  await expect(panel.getByRole('button',{name:'Connect backend',exact:true})).toBeVisible();
  const inputSelector=()=>panel.locator('.role').filter({hasText:'Chat input'}).locator('code');
  for(let round=0;round<2;round++){
   await chat.bringToFront();
   await expect(panel.locator('header .context')).toHaveText('https://chat.hydra.test');
   await openPanelTab(panel,'Setup');
   await expect(panel.locator('.step').nth(1)).toContainText('using saved setup “Chat lab” v3');
   await openPanelTab(panel,'Target');
   await expect(panel.getByRole('definition').filter({hasText:'https://chat.hydra.test · v3'})).toBeVisible();await expect(inputSelector()).toHaveText('#prompt');
   await panel.getByRole('button',{name:'Validate compatibility'}).click();await expect(panel.getByText('Controls validated · execution not yet tested')).toBeVisible();
   await other.bringToFront();
   await expect(panel.locator('header .context')).toHaveText('https://other.hydra.test');
   await openPanelTab(panel,'Setup');
   await expect(panel.locator('.step').nth(1)).toContainText('using saved setup “Other lab” v3');
   await openPanelTab(panel,'Target');
   await expect(panel.getByRole('definition').filter({hasText:'https://other.hydra.test · v3'})).toBeVisible();await expect(inputSelector()).toHaveText('#other-input');
   // The other site's own (wrong for this page) selector is used and reported; chat.hydra.test's never leaks over.
   await panel.getByRole('button',{name:'Validate compatibility'}).click();
   await expect(panel.getByRole('alert')).toContainText('INPUT_NOT_FOUND');await expect(panel.getByRole('alert')).toContainText('#other-input');
   await panel.getByRole('button',{name:'Dismiss'}).click();
  }
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)+await other.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
  await shot(panel,'switch-sites');
 }finally{await context.close();}
});
