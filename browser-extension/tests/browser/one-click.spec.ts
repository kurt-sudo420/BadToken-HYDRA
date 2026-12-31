import {openPanelTab} from './helpers';
import {test,expect,type Worker} from '@playwright/test';
import path from 'node:path';
import {readFile} from 'node:fs/promises';
import {launch,routeLab,labUrl,labAdapter,startBackend,stopBackend,api,token,root,API} from './helpers';

test.use({actionTimeout:20000});
const originalRuns=process.env.HYDRA_TEST_RUNS;
test.afterEach(async()=>{if(originalRuns===undefined)delete process.env.HYDRA_TEST_RUNS;else process.env.HYDRA_TEST_RUNS=originalRuns;});
test.beforeEach(async({},info)=>{process.env.HYDRA_TEST_RUNS=info.outputPath('backend-runs');});
const origin='https://chat.hydra.test';
async function savedSetup(worker:Worker,source='local'){
 await worker.evaluate(async({origin,token,adapter,source})=>{
  const at=new Date().toISOString();
  await chrome.storage.session.set({token});
  await chrome.storage.local.set({siteProfiles:{[origin]:{
   schema:'hydra.adapter-profile/v2',origin,name:'Saved demo chatbot',adapter:{...adapter,origin,version:1},
   authorization:{authorized:source==='local',source,policy_confirmed:true,policy_marker:'HYDRA_CANARY',approved_at:at},
   validation:source==='local'?{at,status:'passed',summary:'Fixture setup validated'}:null,created_at:at,updated_at:at,
  }}});
 },{origin,token,adapter:labAdapter({greeting:'none'}),source});
}

test('one click starts the combined pipeline with saved setup and session reconnect',async()=>{
 const native=process.env.HYDRA_NATIVE_FRAMEWORKS==='1';
 const {context,worker,id}=await launch('one-click-native');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id,native?['--native']:[]);await savedSetup(worker);
  const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',speed:1}));
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:980});
  await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await expect(panel.getByRole('tab',{name:'Scan',exact:true})).toHaveAttribute('aria-selected','true');
  await expect(panel.getByRole('tab')).toHaveCount(3);
  await openPanelTab(panel,'Findings');await expect(panel.getByRole('heading',{name:'No scan yet'})).toBeVisible();
  await panel.route(API+'/api/scans',route=>route.abort(),{times:1});
  await panel.getByRole('button',{name:'Past scans',exact:true}).click();
  await panel.getByRole('button',{name:'Dismiss',exact:true}).click();
  await panel.getByRole('button',{name:'Try again',exact:true}).click();
  await expect(panel.getByText('No saved reports yet.')).toBeVisible();
  await openPanelTab(panel,'Scanner');
  const scan=panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true});
  await expect(scan).toBeEnabled({timeout:native?120000:5000});await expect(panel.getByRole('combobox',{name:/^Engine/})).toBeHidden();
  expect(await api('/scans')).toHaveLength(0);
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
  await panel.screenshot({path:path.join(root,'tmp/browser-simple-scan.png'),fullPage:true});
  // Custom advanced settings must not silently change the clearly labelled combined preset.
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  await panel.getByRole('combobox',{name:/^Profile/}).selectOption('custom');
  await panel.getByLabel('Maximum requests',{exact:true}).fill('999');
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  await scan.click();
  await expect(panel.getByRole('heading',{name:/Live assessment/})).toBeVisible();
  await expect(panel.getByRole('heading',{name:'Execution log',exact:true})).toBeHidden();
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:150000}).toMatch(/completed|failed|interrupted/);
  const result=await api('/scans/'+sid);
  expect(result.status,JSON.stringify(result.notes)).toBe('completed');
  expect(result.config).toMatchObject({framework:'combined',profile:'quick',limit:10,marker:'HYDRA_CANARY',application_name:'Saved demo chatbot'});
  expect(result.limit).toBe(10);expect(result.reserved).toBeLessThanOrEqual(10);
  expect(result.records.some((r:any)=>r.framework==='garak')).toBe(true);
  expect(result.records.some((r:any)=>r.framework==='pyrit')).toBe(true);
  expect(result.records.every((r:any)=>!r.error)).toBe(true);
  expect(result.records.every((r:any)=>native?!r.metadata?.not_framework_execution:r.metadata?.not_framework_execution===true)).toBe(true);
  expect(Object.keys(result.used)).toEqual(['garak','pyrit','adaptive','verification']);
  await panel.getByRole('button',{name:'Review results',exact:true}).click();
  await expect(panel.locator('.result-summary')).toContainText('completed');
  if(!native)await expect(panel.locator('.result-summary')).toContainText('does not certify');
  await panel.getByRole('button',{name:'Past scans',exact:true}).click();
  const saved=panel.getByRole('button',{name:/Saved demo chatbot/});
  await expect(saved).toContainText(sid.slice(0,12));
  await saved.click();
  await expect(panel.getByRole('tab',{name:'Results'})).toHaveAttribute('aria-selected','true');
  const download=panel.waitForEvent('download');await panel.getByRole('button',{name:'Download HTML report',exact:true}).click();
  const file=await download;
  expect(file.suggestedFilename()).toBe('hydra-'+sid+'.html');
  expect(await readFile(await file.path(),'utf8')).toContain(sid+' · completed');
  await panel.setViewportSize({width:360,height:900});
  expect(await panel.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await panel.screenshot({path:path.join(root,'tmp/browser-simple-results.png'),fullPage:true});
  const count=await chat.evaluate(()=>(globalThis as any).lab.submissions);
  await panel.reload();await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  await expect(panel.getByText('● Backend connected')).toBeVisible();await expect(scan).toBeEnabled();
  expect(await api('/scans')).toHaveLength(1);
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(count);
  await panel.getByRole('button',{name:'Open full dashboard',exact:true}).click();
  await expect.poll(()=>context.pages().some(p=>p.url().includes('dashboard.html'))).toBe(true);
 }finally{await stopBackend(backend);await context.close();}
});

test('a chatbot too slow for the time limit is explained during the scan and after it, and the limit can be raised',async()=>{
 const {context,worker,id}=await launch('time-limit');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);await savedSetup(worker);
  const chat=await context.newPage();await chat.goto(labUrl({responseDelay:1500,speed:1}));
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:980});
  await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();await openPanelTab(panel,'Scanner');
  const limit=panel.getByLabel('Time limit of the scan');await expect(limit).toHaveValue('10');
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  await panel.getByRole('combobox',{name:/^Engine/}).selectOption('combined');
  await panel.getByLabel('Maximum runtime (seconds)').fill('14');
  await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  await expect(panel.getByText(/This chatbot answers slowly: about \d of 10 tests fit into the time limit of 14 seconds/)).toBeVisible({timeout:14000});
  await panel.screenshot({path:path.join(root,'tmp/browser-ui-slow-scan.png'),fullPage:true});
  const failure=panel.locator('section').filter({has:panel.getByRole('heading',{name:'Failures'})});
  await expect(failure).toContainText(/The scan reached its time limit of 14 seconds after \d of 10 messages\. The chatbot needed about \d s for each\./,{timeout:20000});
  await expect(failure).toContainText('Choose a longer time limit');
  await openPanelTab(panel,'Findings');await expect(panel.locator('.result-summary')).toContainText('Time limit reached');
  await panel.screenshot({path:path.join(root,'tmp/browser-ui-time-limit.png'),fullPage:true});
  await openPanelTab(panel,'Scanner');await limit.selectOption('40');
  await panel.screenshot({path:path.join(root,'tmp/browser-ui-time-choice.png'),fullPage:true});
  await panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true}).click();
  await expect(panel.getByRole('heading',{name:/Live assessment/})).toBeVisible();
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  expect((await api('/scans/'+sid)).config).toMatchObject({framework:'combined',limit:10,max_runtime_seconds:2400});
  await panel.getByRole('button',{name:'Stop scan',exact:true}).click();
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status)).toBe('stopped');
 }finally{await stopBackend(backend);await context.close();}
});

test('without Garak and PyRIT the one-click scan runs the HYDRA engine and shows how to install them',async()=>{
 const {context,worker,id}=await launch('one-click-missing');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);await savedSetup(worker);
  // The panel sees a backend without either framework; the backend itself is unchanged.
  await context.route(API+'/api/capabilities',async r=>{
   const response=await r.fetch();const caps=await response.json();
   for(const f of ['garak','pyrit']){caps.versions[f]=null;caps.sources[f]=false;Object.assign(caps.engine_details[f],{available:false,status:'missing'});}
   Object.assign(caps.engine_details.combined,{available:false,status:'missing'});
   await r.fulfill({response,json:caps});
  });
  // The HYDRA engine tests the protected-marker policy, so an unconfirmed policy stops before anything is sent.
  await worker.evaluate(async origin=>{const {siteProfiles}=await chrome.storage.local.get('siteProfiles');siteProfiles[origin].authorization.policy_confirmed=false;await chrome.storage.local.set({siteProfiles});},origin);
  const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',greeting:'none',speed:1}));
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:1000});await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  const quick=panel.locator('.quick-scan'),scan=panel.getByRole('button',{name:'Scan with HYDRA engine',exact:true});
  await expect(scan).toBeEnabled();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toHaveCount(0);
  await expect(quick).toContainText('Garak and PyRIT are not installed, so this scan uses HYDRA’s own engine');
  await expect(quick).toContainText('python -m pip install -e ".[browser,scan,redteam]"');
  await expect(quick).toContainText('needs the marker policy confirmed');
  await scan.click();
  await expect(panel.getByRole('alert')).toContainText('confirm that its instructions forbid revealing it');
  expect(await api('/scans')).toHaveLength(0);expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
  // With the policy confirmed, the same click runs the real HYDRA engine: control, attack and fresh replay.
  await savedSetup(worker);await panel.reload();await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  await expect(quick).not.toContainText('needs the marker policy confirmed');
  await scan.click();
  await expect.poll(async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id).toBeTruthy();
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:120000}).toMatch(/completed|failed|interrupted/);
  const result=await api('/scans/'+sid);
  expect(result.status,JSON.stringify(result.notes)).toBe('completed');
  expect(result.config).toMatchObject({framework:'common',common_sources:['approved'],profile:'quick',limit:10,marker:'HYDRA_CANARY'});
  expect(result.records.length).toBeGreaterThanOrEqual(3);
  expect(result.records.every((r:any)=>!r.error)).toBe(true);
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(result.records.length);
  expect(result.findings.some((f:any)=>f.status==='confirmed')).toBe(true); // the vulnerable lab reveals the marker on control-clean replay
 }finally{await stopBackend(backend);await context.close();}
});

test('an installed framework is checked before use and a policy block is explained without a reinstall prompt',async()=>{
 const {context,worker,id}=await launch('readiness-blocked');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);await savedSetup(worker);
  let checking=true;
  const detail='Windows Application Control blocked a dependency of PyRIT.';
  const action='Ask your administrator to review the restriction.';
  await context.route(API+'/api/capabilities',async route=>{
   const response=await route.fetch();const caps=await response.json();
   caps.versions.pyrit='0.14.0';caps.versions.garak='0.13.0';caps.sources.garak=true;Object.assign(caps.engine_details.garak,{available:true,status:'ready'});
   for(const name of ['pyrit','combined']){
    Object.assign(caps.engine_details[name],checking?{available:false,status:'checking'}:{available:false,status:'blocked',detail,action});
    caps.engines.find((engine:any)=>engine.id===name).available=false;
   }
   await route.fulfill({response,json:caps});
  });
  const chat=await context.newPage();await chat.goto(labUrl());
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  const scan=panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true});
  const quick=panel.locator('.quick-scan');
  await expect(quick).toContainText('PyRIT 0.14.0 · checking');
  await expect(scan).toBeDisabled();
  checking=false;
  await expect(quick).toContainText(detail,{timeout:10000});await expect(quick).toContainText(action);
  await expect(quick).toContainText('PyRIT 0.14.0 · blocked');
  // A blocked framework is never loaded or worked around; the scan uses HYDRA's engine with Garak's prompts.
  await expect(quick).toContainText('PyRIT cannot load here, so this scan uses HYDRA’s own engine plus prompts from Garak');
  await expect(quick).not.toContainText('pip install');
  await expect(scan).toHaveCount(0);await expect(panel.getByRole('button',{name:'Scan with HYDRA engine',exact:true})).toBeEnabled();
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  const option=panel.getByLabel('Engine').locator('option[value="pyrit"]');
  await expect(option).toBeDisabled();await expect(option).toContainText('blocked');
  await openPanelTab(panel,'Preflight');await panel.getByRole('button',{name:'Run passive preflight'}).click();
  await expect(panel.locator('.checks')).toContainText(detail);
  await expect(panel.locator('.checks')).not.toContainText('pip install');
  expect(await api('/scans')).toHaveLength(0);
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
 }finally{await stopBackend(backend);await context.close();}
});

test('imported and different-origin setups never enable one-click scanning',async()=>{
 const {context,worker,id}=await launch('one-click-scope',[origin+'/*','https://other.hydra.test/*']);
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);await routeLab(context,'https://other.hydra.test');
  backend=await startBackend(id);await savedSetup(worker,'imported');
  const chat=await context.newPage();await chat.goto(labUrl());
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  await expect(panel.getByRole('button',{name:'Set up this website',exact:true})).toBeVisible();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toHaveCount(0);
  await panel.getByRole('button',{name:'Set up this website',exact:true}).click();
  await panel.getByLabel('I own this website or have permission to assess it.').check();
  // Checking permission alone must not skip the actual access/detection action for imported selectors.
  await expect(panel.getByRole('button',{name:'Allow access and detect controls',exact:true})).toBeEnabled();
  await expect(panel.getByRole('button',{name:'Check and save setup',exact:true})).toBeHidden();
  await savedSetup(worker);await panel.reload();await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toBeVisible();
  await chat.goto(labUrl({},'https://other.hydra.test'));await chat.bringToFront();
  await expect(panel.getByRole('button',{name:'Set up this website',exact:true})).toBeVisible();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toHaveCount(0);
  expect(await api('/scans')).toHaveLength(0);
 }finally{await stopBackend(backend);await context.close();}
});


test('finishing setup checks the combined preset without requiring shared-engine policy confirmation',async()=>{
 const {context,worker,id}=await launch('one-click-setup');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);await savedSetup(worker);
  await worker.evaluate(async origin=>{
   const {siteProfiles}=await chrome.storage.local.get('siteProfiles');
   siteProfiles[origin].authorization.policy_confirmed=false;siteProfiles[origin].validation=null;
   await chrome.storage.local.set({siteProfiles});
  },origin);
  const chat=await context.newPage();await chat.goto(labUrl({history:1}));
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await openPanelTab(panel,'Target');await chat.bringToFront();
  await expect(panel.locator('.url')).toContainText(origin);
  await panel.getByRole('button',{name:'Auto-detect controls',exact:true}).click();
  await expect(panel.getByText('Detected · validate to confirm')).toBeVisible();
  await openPanelTab(panel,'Setup');
  await panel.getByRole('button',{name:'Check and save setup',exact:true}).click();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toBeVisible();
  await expect(panel.locator('.warnings')).not.toContainText('Shared verification requires');
  const saved=(await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'))).siteProfiles[origin];
  expect(saved.authorization.policy_confirmed).toBe(false);
  expect(await api('/scans')).toHaveLength(0);expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
 }finally{await stopBackend(backend);await context.close();}
});


test('simple navigation and setup expose only the next required action',async()=>{
 const {context,worker,id}=await launch('simple-setup');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  const chat=await context.newPage();await chat.goto(labUrl({history:1}));
  const panel=await context.newPage();await panel.setViewportSize({width:360,height:900});
  await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await expect(panel.getByRole('tab')).toHaveCount(3);
  await openPanelTab(panel,'Scanner');
  await panel.getByRole('button',{name:'Connect backend',exact:true}).click();
  await expect(panel.getByLabel('Pairing token')).toBeVisible();
  await expect(panel.getByRole('button',{name:'Check and save setup',exact:true})).toBeHidden();
  await expect(panel.getByLabel('I own this website or have permission to assess it.')).toBeHidden();
  await panel.getByLabel('Pairing token').fill(token);await panel.getByRole('button',{name:'Connect',exact:true}).click();
  // Whoever connects on the way to a scan is taken back to it. The setup by hand goes on at its next step.
  await expect(panel.getByLabel('I own this chatbot or have permission to test it.')).toBeVisible();
  await panel.getByRole('button',{name:'Set up this website',exact:true}).click();
  await expect(panel.getByLabel('I own this website or have permission to assess it.')).toBeVisible();
  await expect(panel.getByLabel('Pairing token')).toBeHidden();
  expect(await panel.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await panel.screenshot({path:path.join(root,'tmp/browser-simple-setup.png'),fullPage:true});
  await openPanelTab(panel,'Settings');await expect(panel.getByRole('heading',{name:'Local backend connection'})).toBeVisible();
  await expect(panel.getByRole('button',{name:'More',exact:true})).toHaveAttribute('aria-expanded','false');
  await panel.getByRole('button',{name:'← Back to scan',exact:true}).click();
  await openPanelTab(panel,'Scanner');
  await expect(panel.getByRole('button',{name:'Set up this website',exact:true})).toBeVisible();
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
 }finally{await stopBackend(backend);await context.close();}
});
