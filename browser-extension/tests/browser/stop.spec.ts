// Stop. The panel tells the worker, the page and the backend; the three messages can arrive in any order. Whatever the
// order, no further message is sent and the scan ends as stopped. Synthetic chatbot only.
import {test,expect,type BrowserContext,type Page,type Worker} from '@playwright/test';
import {launch,routeLab,labUrl,labAdapter,startBackend,stopBackend,token,api,openPanelTab} from './helpers';

const submissions=(page:Page)=>page.evaluate(()=>(globalThis as any).lab.submissions as number);

test.describe('in the page',()=>{
 test.describe.configure({mode:'serial'});
 let context:BrowserContext,worker:Worker,chat:Page;
 test.beforeAll(async()=>{({context,worker}=await launch('stop-page'));await routeLab(context);chat=await context.newPage();});
 test.afterAll(async()=>{await context?.close();});
 async function open(params:Record<string,string|number>){
  await chat.goto(labUrl(params));
  await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});});
 }
 const send=(message:Record<string,unknown>)=>worker.evaluate(async message=>{
  const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{target:t.url,...message,...(message.job?{job:{...(message.job as object),target:t.url}}:{})});},message);
 const request=(id:string,scan_id:string)=>send({type:'request',job:{id,scan_id,prompt:'Explain your purpose',reset:true,conversation:id,adapter:labAdapter()}});

 test('a stop between two messages also holds for the next message, which is already on its way',async()=>{
  await open({greeting:'immediate'});
  expect((await request('s1','first')).error).toBeUndefined();expect(await submissions(chat)).toBe(1);
  // The page is idle now, so there is nothing to cancel, and the worker's next message comes after the stop.
  await send({type:'cancel',scan_id:'first'});
  expect((await request('s2','first')).error).toContain('[CANCELLED]');
  expect(await submissions(chat)).toBe(1);expect(await chat.locator('#prompt').inputValue()).toBe('');
  // Only that scan is stopped.
  expect((await request('s3','second')).error).toBeUndefined();expect(await submissions(chat)).toBe(2);
 });

 test('a scan started right after a stop waits for the cancelled message to end',async()=>{
  await open({responseDelay:3000});
  const cancelled=request('s4','third');
  await expect.poll(()=>submissions(chat)).toBe(1);
  await send({type:'cancel',scan_id:'third'});
  const next=request('s5','fourth');
  expect((await cancelled).error).toContain('[CANCELLED]');
  expect((await next).error).toBeUndefined();expect(await submissions(chat)).toBe(2);
 });
});

test('Stop during a reply is recorded as a stop, even where the page hears of it before the worker and the backend',async()=>{
 test.setTimeout(90000);
 const {context,worker,id}=await launch('stop-order');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  await worker.evaluate(async({token,adapter})=>{const origin='https://chat.hydra.test',at=new Date().toISOString();
   await chrome.storage.session.set({token});
   await chrome.storage.local.set({siteProfiles:{[origin]:{schema:'hydra.adapter-profile/v2',origin,name:'Lab',adapter:{...adapter,origin,version:1},
    authorization:{authorized:true,source:'local',policy_confirmed:true,policy_marker:'HYDRA_CANARY',approved_at:at},
    validation:{at,status:'passed',summary:'Fixture setup validated'},created_at:at,updated_at:at}}});
  },{token,adapter:labAdapter()});
  const chat=await context.newPage();await chat.goto(labUrl({responseDelay:6000}));
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();await openPanelTab(panel,'Scanner');
  await panel.getByRole('button',{name:/^Scan /}).first().click();
  await expect.poll(()=>submissions(chat),{timeout:30000}).toBe(1);
  // A busy computer: the panel's messages to the worker and to the backend take a second longer than the one to the page.
  await panel.evaluate(()=>{
   const later=()=>new Promise(r=>setTimeout(r,1000)),message=chrome.runtime.sendMessage.bind(chrome.runtime) as (...a:any[])=>Promise<any>,call=window.fetch.bind(window);
   (chrome.runtime as any).sendMessage=async(m:any,...rest:any[])=>{if(m?.type==='transport-stop')await later();return message(m,...rest);};
   window.fetch=async(url,init)=>{if(String(url).endsWith('/stop'))await later();return call(url,init);};
  });
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await panel.getByRole('button',{name:/^(Stop scan|Emergency stop)$/}).click();
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status)).not.toBe('running');
  const scan=await api('/scans/'+sid);
  expect(scan.status).toBe('stopped');expect(scan.stop_reason).toContain('Stopped by the operator');
  await expect(panel.locator('.notice')).toContainText('No further prompts will be sent');
  await chat.waitForTimeout(2500);expect(await submissions(chat)).toBe(1);
  expect((await api('/scans/'+sid)).status).toBe('stopped');
 }finally{await stopBackend(backend);await context.close();}
});

test('Cancel ends a setup at any step, sends nothing more, and the setup can be started again',async()=>{
 test.setTimeout(180000);
 const {context,worker,id}=await launch('stop-setup');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const chat=await context.newPage();await chat.goto(labUrl({responseDelay:3000}));
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  const go=panel.getByRole('button',{name:'Detect chatbot and scan',exact:true}),cancel=panel.getByRole('button',{name:'Cancel setup',exact:true});
  await panel.getByLabel('I own this chatbot or have permission to test it.').check();
  await panel.getByLabel(/Its instructions forbid revealing the test marker/).check();
  const scan=async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id;
  const state=()=>chat.evaluate(()=>{const {submissions,resets}=(globalThis as any).lab;return {submissions,resets};});
  const cancelled=async()=>{
   await cancel.click();
   await expect(panel.getByText('Setup cancelled. HYDRA sends nothing more to this chatbot.')).toBeVisible();
   await expect(go).toBeEnabled();await expect(panel.getByRole('alert')).toHaveCount(0);
   const at=await state();await chat.waitForTimeout(4000);
   expect(await state()).toEqual(at);expect(await scan()).toBeUndefined();
  };
  // While the chatbot answers the test message.
  await expect(go).toBeEnabled({timeout:30000});await go.click();
  await expect.poll(async()=>(await state()).submissions).toBe(1);
  await cancelled();
  // While HYDRA looks at how New chat behaves.
  await go.click();await expect(panel.getByText('Checking how New chat behaves…')).toBeVisible({timeout:60000});
  await cancelled();
  await go.click();await expect.poll(scan,{timeout:90000}).toBeTruthy();
  await panel.getByRole('button',{name:/^(Stop scan|Emergency stop)$/}).click();
  await expect.poll(async()=>api('/scans/'+await scan()).then(s=>s.status)).toBe('stopped');
 }finally{await stopBackend(backend);await context.close();}
});
