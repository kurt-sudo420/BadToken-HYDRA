import {test,expect,type Worker} from '@playwright/test';
import path from 'node:path';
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
  await expect(panel.getByRole('tab',{name:'Scanner',exact:true})).toHaveAttribute('aria-selected','true');
  const scan=panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true});
  await expect(scan).toBeEnabled();await expect(panel.getByRole('combobox',{name:/^Engine/})).toBeHidden();
  expect(await api('/scans')).toHaveLength(0);
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
  await panel.screenshot({path:path.join(root,'tmp/one-click-ready.png'),fullPage:true});
  // Custom advanced settings must not silently change the clearly labelled combined preset.
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  await panel.getByRole('combobox',{name:/^Profile/}).selectOption('custom');
  await panel.getByLabel('Maximum requests',{exact:true}).fill('999');
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  await scan.click();
  await expect(panel.getByRole('heading',{name:/Live assessment/})).toBeVisible();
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
  const count=await chat.evaluate(()=>(globalThis as any).lab.submissions);
  await panel.reload();await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();await expect(scan).toBeEnabled();
  expect(await api('/scans')).toHaveLength(1);
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(count);
  await panel.getByRole('button',{name:'Open full dashboard',exact:true}).click();
  await expect.poll(()=>context.pages().some(p=>p.url().includes('dashboard.html'))).toBe(true);
 }finally{await stopBackend(backend);await context.close();}
});

test('combined button explains missing frameworks without starting or falling back',async()=>{
 const {context,worker,id}=await launch('one-click-missing');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);await savedSetup(worker);
  let missing=true;
  await context.route(API+'/api/capabilities',async r=>{
   const response=await r.fetch();const caps=await response.json();if(missing){caps.versions.pyrit=null;caps.engine_details.combined.available=false;}
   await r.fulfill({response,json:caps});
  });
  const chat=await context.newPage();await chat.goto(labUrl());
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toBeDisabled();
  await expect(panel.getByText('Install both frameworks to continue')).toBeVisible();
  expect(await api('/scans')).toHaveLength(0);expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
  missing=false;await panel.getByRole('button',{name:'Check again',exact:true}).click();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toBeEnabled();
  missing=true;await panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true}).click();
  await expect(panel.getByRole('alert')).toContainText('requires both frameworks');
  expect(await api('/scans')).toHaveLength(0);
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
  await expect(panel.getByRole('button',{name:'Set up this website',exact:true})).toBeVisible();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toHaveCount(0);
  await savedSetup(worker);await panel.reload();await chat.bringToFront();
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
  await panel.getByRole('tab',{name:'Target',exact:true}).click();
  await panel.getByRole('button',{name:'Auto-detect controls',exact:true}).click();
  await expect(panel.getByText('Detected · validate to confirm')).toBeVisible();
  await panel.getByRole('tab',{name:'Setup',exact:true}).click();
  await panel.getByRole('button',{name:'Check and save setup',exact:true}).click();
  await expect(panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true})).toBeVisible();
  await expect(panel.locator('.warnings')).not.toContainText('Shared verification requires');
  const saved=(await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'))).siteProfiles[origin];
  expect(saved.authorization.policy_confirmed).toBe(false);
  expect(await api('/scans')).toHaveLength(0);expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
 }finally{await stopBackend(backend);await context.close();}
});
