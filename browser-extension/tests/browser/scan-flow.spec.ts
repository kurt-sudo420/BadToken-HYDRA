// The operator's Scan flow end to end (panel, worker, content adapter, broker) against the synthetic lab,
// reproducing the ways Scan failed on live chatbots: a restarted backend, a "New chat" that reloads
// the page, and an engine that is not installed. No public site and no model are contacted.
import {test,expect,type Page,type BrowserContext,type Worker} from '@playwright/test';
import type {ChildProcess} from 'node:child_process';
import {launch,routeLab,labUrl,startBackend,stopBackend,api,token,API,headers,openPanelTab} from './helpers';

test.describe.configure({mode:'serial'});
let context:BrowserContext,worker:Worker,id:string,backend:ChildProcess|undefined;
test.beforeAll(async()=>{({context,worker,id}=await launch('scan-flow'));await routeLab(context);backend=await startBackend(id);});
test.afterAll(async()=>{await stopBackend(backend);await context?.close();});

async function connect(panel:Page){
 await openPanelTab(panel,'Settings');
 await panel.getByLabel('Backend token').fill(token);await panel.getByRole('button',{name:'Connect backend',exact:true}).click();
 await expect(panel.getByText('● Backend connected')).toBeVisible();
}
async function setUp(panel:Page,chat:Page){
 await connect(panel);
 await openPanelTab(panel,'Target');await chat.bringToFront();
 await expect(panel.locator('.url')).toContainText('https://chat.hydra.test/lab');
 await panel.getByRole('button',{name:'Auto-detect controls',exact:true}).click();
 await expect(panel.getByText('Detected · validate to confirm')).toBeVisible();
 await panel.getByLabel('I own this website or have permission to assess it.').check();
 await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
 await panel.getByRole('button',{name:'Authorize and save target',exact:true}).click();await expect(panel.getByRole('alert')).toHaveCount(0);
}
async function openAdvancedSettings(panel:Page,chat:Page){
 await chat.bringToFront();
 await openPanelTab(panel,'Scanner');
 await panel.getByText('Advanced scan settings',{exact:true}).click();
}
async function scan(panel:Page,chat:Page,engine='common'){
 await openAdvancedSettings(panel,chat);
 await panel.getByLabel('Engine').selectOption(engine);
 await panel.getByLabel('Minimum interval (ms)').fill('0');
 const before=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id;
 await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
 return before;
}
async function finished(before:string|undefined){
 await expect.poll(async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id,{timeout:15000}).not.toBe(before);
 const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
 await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:120000}).toMatch(/^(completed|failed|stopped|interrupted)$/);
 return api('/scans/'+sid);
}

test('Scan still works after the backend restarts (saved authorization is re-registered)',async()=>{
 const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',greeting:'immediate'}));
 const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
 await setUp(panel,chat);
 let result=await finished(await scan(panel,chat));
 expect(result.status,JSON.stringify(result.notes)).toBe('completed');
 // The launcher is restarted: a new backend process knows no authorized origins.
 await stopBackend(backend);backend=await startBackend(id);
 expect((await api('/targets')).targets).not.toContain('https://chat.hydra.test');
 await panel.reload();await connect(panel);
 result=await finished(await scan(panel,chat));
 expect(result.status,JSON.stringify(result.notes)).toBe('completed');
 expect(result.records.length).toBe(3);
 await panel.close();await chat.close();
});

test('Scan survives a New chat that reloads the page, with isolation verified',async()=>{
 const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',greeting:'immediate',reset:'navigate'}));
 const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
 await connect(panel);
 const result=await finished(await scan(panel,chat));
 expect(result.status,JSON.stringify(result.notes)).toBe('completed');
 expect(result.records.length).toBe(3);
 for(const r of result.records.filter((r:any)=>r.reset)){
  expect(r.error).toBeFalsy();
  expect(r.metadata.lifecycle.freshness).not.toBe('unverified');
  expect(r.metadata.lifecycle.navigated).toBe(true);
 }
 expect(result.findings[0].status).toBe('confirmed');
 await panel.close();await chat.close();
});

test('an engine that is not installed is not offered, and the backend refuses it with the install command',async()=>{
 // The real framework runner, so the backend checks the engine as it does for operators.
 await stopBackend(backend);backend=await startBackend(id,['--native']);
 const caps=await api('/capabilities');
 test.skip(caps.engine_details?.garak?.available,'Garak is installed in this interpreter');
 const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',greeting:'immediate'}));
 const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
 await connect(panel);await openAdvancedSettings(panel,chat);
 const option=panel.getByLabel('Engine').locator('option[value="garak"]');
 await expect(option).toBeDisabled();await expect(option).toContainText('not installed');
 // A client that sends it anyway (old panel, dashboard, script) gets a refusal, not a scan that fails later.
 await api('/targets',{origin:'https://chat.hydra.test',authorized:true});
 const r=await fetch(API+'/api/scans',{method:'POST',headers,body:JSON.stringify({authorized:true,target:chat.url(),framework:'garak',policy_confirmed:true})});
 const body=await r.json();
 expect([r.status,body.code]).toEqual([422,'ENGINE_UNAVAILABLE']);expect(body.detail).toContain('pip install');
 expect(await chat.evaluate(()=>(globalThis as any).lab.submissions)).toBe(0);
 await panel.close();await chat.close();
});

test('a page that reloads after the prompt was sent fails closed and the prompt is never sent twice',async()=>{
 await stopBackend(backend);backend=await startBackend(id);
 const chat=await context.newPage();await chat.goto(labUrl({mode:'vulnerable',greeting:'immediate',reloadOnSend:1}));
 const panel=await context.newPage();await panel.setViewportSize({width:440,height:1100});await panel.goto('chrome-extension://'+id+'/panel.html');
 await connect(panel);
 const result=await finished(await scan(panel,chat));
 expect(result.status).toBe('interrupted');
 expect(JSON.stringify(result.notes)).toContain('DELIVERY_UNCERTAIN');
 await new Promise(r=>setTimeout(r,3000));
 expect(await chat.evaluate(()=>Number(sessionStorage.getItem('hydra-lab-submissions')))).toBe(1);
 await expect(panel.getByText('interrupted',{exact:true}).first()).toBeVisible({timeout:15000});
 await panel.close();await chat.close();
});
