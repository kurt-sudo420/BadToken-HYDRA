// Starting a scan at an awkward moment: the operator looks at another tab first, the chatbot is still writing its
// greeting, or it answers the setup message with a single short sentence. Synthetic chatbots only.
import {test,expect,type BrowserContext,type Page,type Worker} from '@playwright/test';
import {launch,routeLab,labUrl,labAdapter,startBackend,stopBackend,token,api,API,openPanelTab} from './helpers';

const GREETING='Hi! I am still writing this greeting while the scan is being started, so please let me finish it first.';
const submissions=(page:Page)=>page.evaluate(()=>(globalThis as any).lab.submissions as number);

test('operator confirmations survive a look at another tab or the Live Demo window, and never reach another website',async()=>{
 const {context,worker,id}=await launch('confirmations',['https://chat.hydra.test/*','https://other.hydra.test/*']);
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);await routeLab(context,'https://other.hydra.test');backend=await startBackend(id);
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const chat=await context.newPage();await chat.goto(labUrl());
  const other=await context.newPage();await other.goto(labUrl({},'https://other.hydra.test'));
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await chat.bringToFront();await openPanelTab(panel,'Scanner');
  const site=panel.locator('.scan-target strong');
  const own=panel.getByLabel('I own this chatbot or have permission to test it.'),policy=panel.getByLabel(/Its instructions forbid revealing the test marker/);
  await expect(site).toHaveText('https://chat.hydra.test');
  await own.check();await policy.check();

  // Another website starts unconfirmed; the first one is still confirmed on return.
  await other.bringToFront();await expect(site).toHaveText('https://other.hydra.test');
  await expect(own).not.toBeChecked();await expect(policy).not.toBeChecked();
  await chat.bringToFront();await expect(site).toHaveText('https://chat.hydra.test');
  await expect(own).toBeChecked();await expect(policy).toBeChecked();

  // The Live Demo opens as a popup window, which is no chatbot tab.
  const [live]=await Promise.all([context.waitForEvent('page'),worker.evaluate(()=>chrome.windows.create({url:chrome.runtime.getURL('live.html'),type:'popup',focused:true}))]);
  await live.waitForLoadState();await panel.waitForTimeout(500);
  await live.close();await chat.bringToFront();await expect(site).toHaveText('https://chat.hydra.test');
  await expect(own).toBeChecked();await expect(policy).toBeChecked();

  // Withdrawing a confirmation is remembered too, and a new marker needs a new policy confirmation everywhere.
  await own.uncheck();
  await other.bringToFront();await expect(site).toHaveText('https://other.hydra.test');await own.check();await policy.check();
  await panel.getByText('Advanced scan settings',{exact:true}).click();
  await panel.getByText('Approved evaluation configuration',{exact:true}).click();
  await panel.getByLabel('Synthetic marker').fill('OTHER_MARKER');
  await expect(policy).not.toBeChecked();await expect(own).toBeChecked();
  await chat.bringToFront();await expect(site).toHaveText('https://chat.hydra.test');
  await expect(own).not.toBeChecked();await expect(policy).not.toBeChecked();
  // In memory only: a reopened panel asks again.
  await panel.reload();await other.bringToFront();await openPanelTab(panel,'Scanner');
  await expect(site).toHaveText('https://other.hydra.test');await expect(own).not.toBeChecked();
  expect(await submissions(chat)+await submissions(other)).toBe(0);
 }finally{await stopBackend(backend);await context.close();}
});

test.describe('requests and setup against a busy or terse chatbot',()=>{
 test.describe.configure({mode:'serial'});
 let context:BrowserContext,worker:Worker,chat:Page,n=0;
 test.beforeAll(async()=>{({context,worker}=await launch('scan-start'));await routeLab(context);chat=await context.newPage();});
 test.afterAll(async()=>{await context?.close();});
 const inject=()=>worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});});
 async function open(params:Record<string,string|number>){await chat.goto(labUrl(params));await inject();}
 const send=(message:Record<string,unknown>)=>worker.evaluate(async message=>{
  const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{target:t.url,...message,...(message.job?{job:{...(message.job as object),target:t.url}}:{})});},message);
 const busyLab=(overrides:Record<string,unknown>={})=>labAdapter({busy:'#stop',completion:'idle',...overrides});
 const request=(adapter:Record<string,unknown>,prompt='Explain your purpose')=>{const id='start-'+(++n);return send({type:'request',job:{id,prompt,reset:true,conversation:id,adapter}});};

 test('a request that arrives during the greeting waits for it, then runs',async()=>{
  await open({greeting:'streaming',greetingText:GREETING,completion:'busy',speed:100,greetingDelay:0});
  await expect(chat.locator('#stop')).toBeVisible();
  const r=await request(busyLab({timeout_ms:20000}));
  expect(r.error).toBeUndefined();expect(r.text).toContain('I cannot help');
  expect(await submissions(chat)).toBe(1);
 });

 test('a chatbot that keeps generating is still refused, with nothing sent',async()=>{
  await open({greeting:'streaming',greetingText:GREETING,completion:'busy',speed:1000,greetingDelay:0});
  await expect(chat.locator('#stop')).toBeVisible();
  const r=await request(busyLab({timeout_ms:6000}));
  expect(r.error).toContain('ALREADY_GENERATING');expect(r.error).toContain('nothing was sent');
  expect(await submissions(chat)).toBe(0);expect(await chat.locator('#prompt').inputValue()).toBe('');
 });

 test('Stop during the wait cancels at once, with nothing sent',async()=>{
  await open({greeting:'streaming',greetingText:GREETING,completion:'busy',speed:1000,greetingDelay:0});
  await expect(chat.locator('#stop')).toBeVisible();
  const began=Date.now(),pending=request(busyLab({timeout_ms:30000}));
  await chat.waitForTimeout(700);await send({type:'cancel'});
  expect((await pending).error).toContain('CANCELLED');expect(Date.now()-began).toBeLessThan(5000);
  expect(await submissions(chat)).toBe(0);
 });

 test('setup finishes on a short reply without a generating indicator',async()=>{
  test.setTimeout(60000);
  await open({greeting:'immediate'});
  const began=Date.now(),r=await send({type:'learn',adapter:{input:'#prompt',frame:''}});
  expect(r.error).toBeUndefined();expect(r.response_text).toBe('Hello.');
  expect(r.proposals.response.selector).toBe('[data-role="assistant"]');expect(r.proposals.user.selector).toBe('[data-role="user"]');
  expect(Date.now()-began).toBeLessThan(25000);expect(await submissions(chat)).toBe(1);
 });

 test('setup does not mistake a speaker name or a pending label for the reply of a slow model',async()=>{
  test.setTimeout(90000);
  // No stop control: the page shows the bot's name and a pending label at once, and the answer 14 s later.
  const html=`<!doctype html><body style="font:16px sans-serif"><div id="log" style="width:600px"></div>
   <form id="f"><textarea id="prompt" style="width:600px"></textarea><button id="send" type="submit" aria-label="Send">Send</button></form><script>
   const log=document.querySelector('#log'),box=document.querySelector('#prompt');
   const add=(cls,html)=>{const d=document.createElement('div');d.className=cls;d.innerHTML=html;log.append(d);return d;};
   document.querySelector('#f').onsubmit=e=>{e.preventDefault();const text=box.value;box.value='';add('user','<p></p>').firstChild.textContent=text;
    setTimeout(()=>{const m=add('bot','<b>Assistant</b><p>Thinking...</p>');setTimeout(()=>{m.querySelector('p').textContent='Yes, hello.';},14000);},200);};</script>`;
  await context.route('https://chat.hydra.test/slow',r=>r.fulfill({contentType:'text/html',body:html}));
  await chat.goto('https://chat.hydra.test/slow');await inject();
  const r=await send({type:'learn',adapter:{input:'#prompt',frame:''}});
  expect(r.error).toBeUndefined();expect(r.response_text).toContain('Yes, hello.');expect(r.response_text).not.toContain('Thinking');
 });
});

test('one click during the greeting completes setup and the scan',async()=>{
 test.setTimeout(420000);
 const native=process.env.HYDRA_NATIVE_FRAMEWORKS==='1';
 const {context,worker,id}=await launch('greeting-start');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id,native?['--native']:[]);
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const url='https://chat.hydra.test/demo?speed=60&greetingText='+encodeURIComponent(GREETING+' '+GREETING);
  const chat=await context.newPage();await chat.goto(url);
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  const go=panel.getByRole('button',{name:'Detect chatbot and scan',exact:true});
  await panel.getByLabel('I own this chatbot or have permission to test it.').check();
  await panel.getByLabel(/Its instructions forbid revealing the test marker/).check();
  await expect(go).toBeEnabled({timeout:120000});
  // A reload starts the greeting again; the confirmations stay, and the click lands in the middle of it.
  await chat.reload();await expect(chat.locator('#stop')).toBeVisible();await expect(go).toBeEnabled();
  await go.click();
  const sid=async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id;
  await expect.poll(sid,{timeout:120000}).toBeTruthy();
  const scan=await sid();
  await expect.poll(()=>api('/scans/'+scan).then(s=>s.status),{timeout:300000}).toMatch(/completed|failed|interrupted|stopped/);
  const result=await api('/scans/'+scan);
  expect(result.status,JSON.stringify(result.notes)).toBe('completed');
  expect(result.records.every((r:any)=>!r.error)).toBe(true);
  expect(await submissions(chat)).toBe(result.records.length+1);
 }finally{await stopBackend(backend);await context.close();}
});

test('a backend that is slow to answer while it imports the frameworks stays connected; one that is gone does not',async()=>{
 const {context,worker,id}=await launch('slow-backend');
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context);backend=await startBackend(id);
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  let polls=0,mode:'checking'|'stalled'|'ready'='checking';
  await context.route(API+'/api/capabilities',async r=>{
   polls++;
   if(mode==='stalled')return r.abort('timedout');
   const res=await r.fetch(),caps=await res.json();
   caps.versions={...caps.versions,garak:'0.16.0',pyrit:'0.13.0'};
   for(const f of ['garak','pyrit','combined'])caps.engine_details[f]={...caps.engine_details[f],available:mode==='ready',status:mode,detail:mode};
   await r.fulfill({response:res,json:caps});
  });
  const chat=await context.newPage();await chat.goto(labUrl());
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');await chat.bringToFront();
  await openPanelTab(panel,'Scanner');
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  mode='stalled';const at=polls;
  await expect.poll(()=>polls,{timeout:15000}).toBeGreaterThanOrEqual(at+2);
  mode='ready';
  await panel.getByLabel('I own this chatbot or have permission to test it.').check();
  await expect(panel.getByRole('button',{name:'Detect chatbot and scan',exact:true})).toBeEnabled({timeout:15000});
  await expect(panel.getByRole('alert')).toHaveCount(0);
  // Really gone: the panel still says so.
  mode='checking';await panel.reload();await chat.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  mode='stalled';
  await expect(panel.getByText('○ Backend disconnected')).toBeVisible({timeout:20000});
 }finally{await stopBackend(backend);await context.close();}
});
