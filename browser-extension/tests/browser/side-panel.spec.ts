// HYDRA in Chrome's real side panel, as an operator has it. The other tests open the same page in a tab.
import {test,expect} from '@playwright/test';
import {launch,routeLab,labUrl,openSidePanel,openPanelTab,clickIcon,startBackend,stopBackend,token,api,SIDE_PANEL} from './helpers';

test('in the side panel one click sets up a chatbot and scans it; the scan outlives the panel, and Stop ends the next one',async()=>{
 test.setTimeout(300000);
 const opened=await launch('side-panel',undefined,undefined,[SIDE_PANEL]),{context,worker,id}=opened;
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const chat=await context.newPage();await chat.goto(labUrl({responseDelay:300}));
  let panel=await openSidePanel(opened);await chat.bringToFront();
  expect(await panel.evaluate(()=>chrome.tabs.getCurrent())).toBeUndefined();
  await expect(panel.getByText('● Backend connected')).toBeVisible({timeout:30000});
  await openPanelTab(panel,'Scanner');await expect(panel.locator('.scan-target strong')).toHaveText('https://chat.hydra.test');
  await panel.getByLabel('I own this chatbot or have permission to test it.').check();
  await panel.getByLabel(/Its instructions forbid revealing the test marker/).check();
  const go=panel.getByRole('button',{name:'Detect chatbot and scan',exact:true});await expect(go).toBeEnabled({timeout:30000});
  await go.click();
  const current=async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id as string|undefined;
  const scan=(sid:string)=>api('/scans/'+sid);
  await expect.poll(current,{timeout:120000}).toBeTruthy();
  const first=(await current())!;
  await expect(panel.getByRole('heading',{name:'Live assessment running'})).toBeVisible();
  // The operator closes the panel. The worker goes on with the scan.
  await expect.poll(async()=>(await scan(first)).records.length,{timeout:30000}).toBeGreaterThan(0);
  await panel.close();
  await expect.poll(async()=>(await scan(first)).status,{timeout:120000}).toBe('completed');
  const done=await scan(first);
  expect(done.records).toHaveLength(10);expect(done.records.every((r:any)=>!r.error)).toBe(true);
  // Opened again, it shows the result; the saved setup scans without another question.
  panel=await openSidePanel(opened);await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible({timeout:30000});
  await openPanelTab(panel,'Findings');await expect(panel.locator('main')).toContainText('completed');
  await openPanelTab(panel,'Scanner');await panel.getByRole('button',{name:'Scan with Garak + PyRIT',exact:true}).click();
  await expect.poll(current,{timeout:30000}).not.toBe(first);
  const second=(await current())!;
  await expect.poll(async()=>(await scan(second)).records.length,{timeout:30000}).toBeGreaterThan(0);
  await panel.getByRole('button',{name:/^(Stop scan|Emergency stop)$/}).click();
  await expect.poll(async()=>(await scan(second)).status).toBe('stopped');
  const sent=()=>chat.evaluate(()=>(globalThis as any).lab.submissions as number),at=await sent();
  await expect(panel.locator('.notice')).toHaveText((await scan(second)).stop_reason);
  await expect(panel.getByRole('heading',{name:'Failures'})).toHaveCount(0);
  await chat.waitForTimeout(3000);expect(await sent()).toBe(at);
 }finally{await stopBackend(backend);await context.close();}
});

test('a click on the HYDRA icon is all it takes to point the panel at a page',async()=>{
 // The unchanged permissions of the extension: HYDRA may not see any website before the operator says so.
 const opened=await launch('icon',[],undefined,[SIDE_PANEL]),{context,worker}=opened;
 try{
  await routeLab(context);await routeLab(context,'https://other.hydra.test');
  const chat=await context.newPage();await chat.goto(labUrl());
  const other=await context.newPage();await other.goto(labUrl({},'https://other.hydra.test'));
  const panel=await openSidePanel(opened),site=panel.locator('main');
  await chat.bringToFront();
  await expect(site).toContainText('Click the HYDRA icon on the web page you want to check.');
  const seen=()=>worker.evaluate(()=>chrome.tabs.query({active:true}).then(l=>l[0]?.url??null));
  expect(await seen()).toBeNull();
  await clickIcon(opened,chat);
  await expect(site).toContainText('https://chat.hydra.test');expect(await seen()).toContain('https://chat.hydra.test/');
  // Every page needs its own click.
  await other.bringToFront();await expect(site).toContainText('Click the HYDRA icon on the web page you want to check.');
  await clickIcon(opened,other);await expect(site).toContainText('https://other.hydra.test');
 }finally{await context.close();}
});

test('after an update the panel notices that the old worker still runs, and offers the restart that ends it',async()=>{
 const {context,worker,id}=await launch('update');
 try{
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  const notice=panel.getByText('HYDRA was updated',{exact:true}),restart=panel.getByRole('button',{name:'Restart HYDRA',exact:true});
  // Panel and worker of the same build.
  expect(await panel.evaluate(()=>chrome.runtime.sendMessage({type:'build'}))).toEqual({build:expect.stringMatching(/^[0-9a-f]{12}$/)});
  await expect(panel.getByText('Click the HYDRA icon on the web page you want to check.')).toBeVisible();await expect(notice).toHaveCount(0);
  // An older worker does not know the question. Chrome keeps it after new files, also through a restart of the browser.
  await panel.addInitScript(()=>{
   const send=chrome.runtime.sendMessage.bind(chrome.runtime) as (...a:any[])=>Promise<any>;
   (chrome.runtime as any).sendMessage=(m:any,...rest:any[])=>m?.type==='build'?Promise.resolve(undefined):send(m,...rest);
   (chrome.runtime as any).reload=()=>{document.title='restarted';};
  });
  await panel.reload();await expect(notice).toBeVisible();
  // Not in the middle of a scan.
  await worker.evaluate(()=>chrome.storage.session.set({scan:{id:'s1',status:'running'},snapshot:{id:'s1',status:'running',records:[],notes:[]}}));
  await expect(restart).toBeDisabled();
  await worker.evaluate(()=>chrome.storage.session.set({scan:{id:'s1',status:'completed'},snapshot:{id:'s1',status:'completed',records:[],notes:[]}}));
  await restart.click();await expect.poll(()=>panel.title()).toBe('restarted');
 }finally{await context.close();}
});
