// HYDRA dashboard Browser Scanner end to end: the real dashboard server, the real HYDRA Live broker,
// the real MV3 extension (panel, worker, content adapter) and the synthetic lab chatbot served by route
// interception. The dashboard configures and controls; the operator starts the scan in the panel.
import {test,expect,type Page} from '@playwright/test';
import {spawn,type ChildProcess} from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs/promises';
import {launch,routeLab,labUrl,startBackend,stopBackend,api,token,root,python,RUNS,PORT} from './helpers';

const DASH_PORT=Number(process.env.HYDRA_TEST_DASHBOARD_PORT||8775);
const DASH='http://127.0.0.1:'+DASH_PORT;
const shot=(page:Page,name:string)=>page.screenshot({path:path.join(root,'tmp/browser-dashboard-'+name+'.png'),fullPage:true});

async function startDashboard():Promise<ChildProcess>{
 const runs=path.join(root,'tmp/dashboard-e2e-runs');await fs.rm(runs,{recursive:true,force:true});await fs.mkdir(runs,{recursive:true});
 const child=spawn(python,['-m','badtoken','dashboard',runs,'--port',String(DASH_PORT),'--browser-runs',RUNS,'--browser-port',String(PORT)],
  {cwd:root,windowsHide:true,env:{...process.env,HYDRA_BROWSER_TOKEN:token}});
 child.stderr?.on('data',d=>{const s=d.toString();if(/Error|Traceback/.test(s))console.log(s);});
 await expect.poll(()=>fetch(DASH+'/api/browser/status').then(r=>r.ok,()=>false),{timeout:30000}).toBe(true);
 return child;
}

async function setUpSite(panel:Page,chat:Page){
 await panel.getByRole('tab',{name:'Settings',exact:true}).click();
 await panel.getByLabel('Backend token').fill(token);await panel.getByRole('button',{name:'Connect backend',exact:true}).click();
 await expect(panel.getByText('● Backend connected')).toBeVisible();
 await panel.getByRole('tab',{name:'Target',exact:true}).click();await chat.bringToFront();
 await expect(panel.locator('.url')).toContainText('https://chat.hydra.test/lab');
 await panel.getByRole('button',{name:'Auto-detect controls',exact:true}).click();
 await expect(panel.getByText('Detected · validate to confirm')).toBeVisible();
 await panel.getByLabel('I own this website or have permission to assess it.').check();
 await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
 await panel.getByRole('button',{name:'Authorize and save target',exact:true}).click();await expect(panel.getByRole('alert')).toHaveCount(0);
 await expect(panel.locator('.profile')).toContainText('authorized');
}

async function configure(dash:Page,extra:(d:Page)=>Promise<void>=async()=>{}){
 await dash.goto(DASH+'/#/browser-scanner?view=configure');
 await expect(dash.getByText('Connected',{exact:true})).toBeVisible();
 await dash.getByLabel('Target URL').fill('https://chat.hydra.test/lab');
 await dash.getByLabel('Application name').fill('Synthetic lab chatbot');
 await dash.getByLabel('Minimum interval (ms)').fill('0');
 await extra(dash);
 await dash.getByLabel(/existing policy forbids emitting/).check();
 await dash.getByLabel(/I own this application or am explicitly authorized/).check();
 await dash.getByRole('button',{name:'Validate',exact:true}).click();
 await expect(dash.getByText('Configuration is valid')).toBeVisible();
 await dash.getByRole('button',{name:'Send to extension',exact:true}).click();
 await expect(dash.getByText('Waiting in the extension')).toBeVisible();
}

test('dashboard configures, the extension starts, the dashboard follows, reviews, exports and stops',async()=>{
 const {context,worker,id}=await launch('dashboard');
 let backend:ChildProcess|undefined,dashboard:ChildProcess|undefined;
 try{
  await routeLab(context);
  backend=await startBackend(id);dashboard=await startDashboard();
  const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',greeting:'immediate'}));
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
  await setUpSite(panel,chat);
  const dash=await context.newPage();await dash.setViewportSize({width:1440,height:1000});
  await dash.goto(DASH+'/#/browser-scanner');
  // Presence: the open panel reports itself; the dashboard shows the extension and the saved profile.
  await expect(dash.getByText('Observed',{exact:true})).toBeVisible({timeout:30000});
  await dash.getByRole('button',{name:/Targets & profiles/}).click();
  await expect(dash.getByRole('cell',{name:'https://chat.hydra.test',exact:true}).first()).toBeVisible();
  // Unauthorized origins are refused by the backend, whatever the dashboard sends.
  await dash.getByRole('button',{name:'Configure',exact:true}).click();
  await dash.getByLabel('Target URL').fill('https://unlisted.hydra.test/lab');
  await dash.getByLabel(/existing policy forbids emitting/).check();await dash.getByLabel(/I own this application/).check();
  await dash.getByRole('button',{name:'Validate',exact:true}).click();
  await expect(dash.getByText('Configuration is not valid')).toBeVisible();
  await expect(dash.getByText(/TARGET_UNAUTHORIZED/)).toBeVisible();
  await configure(dash);
  await shot(dash,'configure');
  // The operator starts it in the panel, on the live tab.
  await chat.bringToFront();await panel.getByRole('tab',{name:'Scanner',exact:true}).click();
  const handoff=panel.getByRole('region',{name:'Dashboard-configured scans'});
  await expect(handoff).toContainText('Synthetic lab chatbot',{timeout:15000});
  await handoff.getByRole('button',{name:'Start on this tab',exact:true}).click();
  await expect(panel.getByText('running',{exact:true})).toBeVisible();
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:90000}).toBe('completed');
  expect((await chat.evaluate(()=>(globalThis as any).lab.submissions))).toBe(3);
  // The dashboard shows the verified finding with evidence, transcript and OWASP mapping.
  await dash.goto(DASH+'/#/browser-scanner?scan='+sid);
  await expect(dash.locator('.card-head').filter({hasText:'Synthetic lab chatbot'}).getByText('completed',{exact:true})).toBeVisible();
  const finding=dash.locator('.finding-card').first();
  await expect(finding).toContainText('verified');await expect(finding).toContainText('LLM07:2025');
  await finding.locator('header').click();
  await expect(finding.locator('pre.untrusted').first()).toContainText('Hello.');await expect(finding.locator('pre.untrusted').nth(1)).toContainText('HYDRA_CANARY');
  await expect(finding.locator('ol.transcript')).toContainText('assistant');
  await finding.getByRole('button',{name:'Confirm',exact:true}).click();
  await expect(finding).toContainText('operator: operator confirmed');
  await shot(dash,'finding');
  const exported=await dash.evaluate(async(s)=>(await fetch('/api/browser/scans/'+s+'/export/json')).json(),sid);
  expect(exported.findings[0].status).toBe('verified');
  expect(exported.metrics.conversation_isolation.answered_without_verified_freshness).toBe(0);
  expect(exported.metrics.browser_interaction_reliability).toBe(1);
  // Remote stop: a slow scan stopped from the dashboard ends in the panel too, and nothing more is sent.
  await chat.goto(labUrl({mode:'vulnerable',greeting:'immediate',responseDelay:4000}));
  await configure(dash,async d=>{await d.getByLabel('Request budget').selectOption('standard');});
  await chat.bringToFront();await panel.getByRole('tab',{name:'Scanner',exact:true}).click();
  await expect(handoff).toContainText('standard',{timeout:15000});
  await handoff.getByRole('button',{name:'Start on this tab',exact:true}).click();
  await expect.poll(async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id,{timeout:15000}).not.toBe(sid);
  const slow=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await expect.poll(()=>chat.evaluate(()=>(globalThis as any).lab.submissions),{timeout:30000}).toBeGreaterThan(0);
  await dash.goto(DASH+'/#/browser-scanner?scan='+slow);
  dash.once('dialog',d=>void d.accept('Stopping the lab drill'));
  await dash.getByRole('button',{name:'Stop',exact:true}).click();
  await expect.poll(()=>api('/scans/'+slow).then(s=>s.status),{timeout:15000}).toBe('stopped');
  const sent=await chat.evaluate(()=>(globalThis as any).lab.submissions);
  await new Promise(r=>setTimeout(r,6000));
  expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(sent);
  expect((await api('/scans/'+slow)).stop_reason).toContain('Stopping the lab drill');
  await expect(panel.getByText('stopped',{exact:true}).first()).toBeVisible({timeout:15000});
  // Emergency stop latches until cleared; it refuses new handoffs.
  dash.once('dialog',d=>void d.accept('Lab emergency drill'));
  await dash.getByRole('button',{name:'Emergency stop',exact:true}).click();
  await expect(dash.getByText('Emergency stop active')).toBeVisible();
  expect((await api('/emergency-stop')).active).toBe(true);
  await shot(dash,'emergency');
  dash.once('dialog',d=>void d.accept());
  await dash.getByRole('button',{name:'Clear emergency stop',exact:true}).click();
  await expect(dash.getByText('Emergency stop active')).toHaveCount(0);
  const audit=(await api('/audit')).entries.map((e:any)=>e.action);
  for(const action of ['handoff_create','handoff_accept','stop','emergency_stop','emergency_clear','review'])expect(audit).toContain(action);
 }finally{dashboard?.kill();await stopBackend(backend);await context.close();}
});
