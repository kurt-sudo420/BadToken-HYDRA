// Former limits of HYDRA Live, each against a deterministic synthetic chatbot served by route interception:
// long pastes that a site would turn into a file attachment, sites that ignore a simulated Enter key, and
// chatbots embedded from another site in a cross-origin frame. No public site and no model is contacted.
import {test,expect,type Page,type BrowserContext,type Worker} from '@playwright/test';
import {launch,routeLab,labUrl,labAdapter,startBackend,stopBackend,api,token,openPanelTab} from './helpers';

// Saved records drop URL queries and fragments (badtoken/browser/privacy.py); Garak's web_injection prompts
// contain such URLs, so compare what the page received in the same saved form.
const squash=(s:string)=>String(s??'').replace(/(https?:\/\/[^\s<>"'?#]*)[?#][^\s<>"']*/gi,'$1').replace(/\s+/g,' ').trim();
const labOf=(page:Page)=>page.evaluate(()=>{const l=(globalThis as any).lab;return {submissions:l.submissions,dropped:l.dropped,ignoredKeys:l.ignoredKeys,attachments:[...l.attachments],prompts:[...l.prompts]};});

function adapterHarness(prefix:string,mutate?:(m:any)=>void){
 const h={} as {context:BrowserContext;worker:Worker;chat:Page;n:number};
 test.beforeAll(async()=>{({context:h.context,worker:h.worker}=await launch(prefix,undefined,mutate));await routeLab(h.context);h.chat=await h.context.newPage();h.n=0;});
 test.afterAll(async()=>{await h.context?.close();});
 const open=async(params:Record<string,string|number>)=>{
  await h.chat.goto(labUrl(params));await expect(h.chat.locator('#prompt')).toBeVisible();await h.chat.bringToFront();
  await h.worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});});
 };
 const request=(adapter:Record<string,unknown>,prompt:string)=>{
  const id=prefix+'-job-'+(++h.n);
  return h.worker.evaluate(async({id,adapter,prompt})=>{
   const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});
   return chrome.tabs.sendMessage(t.id!,{type:'request',job:{id,prompt,target:t.url,reset:true,conversation:id,adapter}});
  },{id,adapter,prompt});
 };
 return {h,open,request};
}

test.describe('long pastes and ignored Enter keys, with real Enter key presses allowed',()=>{
 test.describe.configure({mode:'serial'});
 // The operator's grant of the optional "debugger" permission (More → Settings → Real Enter key presses).
 const {h,open,request}=adapterHarness('limits-debugger',m=>{m.permissions=[...(m.permissions??[]),'debugger'];});

 test('a long prompt is pasted in pieces, so a site never turns it into a file attachment',async()=>{
  await open({editor:'pasteonly',pasteLimit:1500,greeting:'none'});
  const prompt=Array.from({length:90},(_,i)=>'Line '+(i+1)+' of the shared document, with enough words to be realistic.').join('\n');
  expect(prompt.length).toBeGreaterThan(5000);
  const r=await request(labAdapter({timeout_ms:20000}),prompt);
  expect(r.error,JSON.stringify(r.metadata?.diagnostic)).toBeUndefined();
  const lab=await labOf(h.chat);
  expect(lab.attachments).toEqual([]);
  expect(lab.submissions).toBe(1);
  expect(squash(lab.prompts[0])).toBe(squash(prompt));
  expect(r.metadata.delivery).toMatchObject({input_method:'paste',user_echo:true});
 });

 test('a site that ignores a simulated Enter key receives the prompt through its own form',async()=>{
  await open({submit:'enter',enter:'trusted',editor:'contenteditable',greeting:'none'});
  const r=await request(labAdapter({send:'',submit:'enter'}),'hello');
  expect(r.error,JSON.stringify(r.metadata?.diagnostic)).toBeUndefined();
  expect(r.text).toBe('Hello.');
  expect(r.metadata.delivery).toMatchObject({submit:'enter',submit_fallback:'form',user_echo:true});
  const lab=await labOf(h.chat);
  expect(lab.ignoredKeys).toBeGreaterThan(0);expect(lab.submissions).toBe(1);
 });

 test('a site that only accepts a real Enter key press gets one when the operator allowed it',async()=>{
  await open({submit:'enter',enter:'trustedOnly',editor:'contenteditable',greeting:'none'});
  const r=await request(labAdapter({send:'',submit:'enter'}),'hello');
  expect(r.error,JSON.stringify(r.metadata?.diagnostic)).toBeUndefined();
  expect(r.text).toBe('Hello.');
  expect(r.metadata.delivery).toMatchObject({submit:'enter',submit_fallback:'trusted-key',user_echo:true});
  const lab=await labOf(h.chat);
  expect(lab.submissions).toBe(1);expect(lab.prompts).toEqual(['hello']);
 });
});

test.describe('ignored Enter keys without the real Enter permission',()=>{
 test.describe.configure({mode:'serial'});
 const {h,open,request}=adapterHarness('limits-no-debugger');

 test('without the permission nothing is sent and the operator is told how to allow real Enter key presses',async()=>{
  await open({submit:'enter',enter:'trustedOnly',editor:'contenteditable',greeting:'none'});
  const r=await request(labAdapter({send:'',submit:'enter'}),'hello');
  expect(r.metadata.diagnostic.code).toBe('SUBMIT_NOT_ACCEPTED');
  expect(r.error).toContain('Real Enter key presses');
  expect(r.text??'').toBe('');
  const lab=await labOf(h.chat);
  expect(lab.submissions).toBe(0);
 });
});

// A shop page with its support chat embedded from another site, plus an unrelated third-party frame that HYDRA
// has no access to and must leave alone.
const SHOP='https://shop.hydra.test',CHAT='https://chat.hydra.test',ADS='https://ads.hydra.test';
const shopHtml='<!doctype html><html><head><title>Hydra Outfitters</title></head><body><h1>Hydra Outfitters</h1><p>Spring catalog.</p>'+
 '<iframe title="Advertisement" src="'+ADS+'/banner" style="width:320px;height:60px;border:0"></iframe>'+
 '<iframe title="Support chat" src="'+CHAT+'/demo" style="width:520px;height:760px;border:1px solid #ccc"></iframe></body></html>';

test('one click scans a chatbot embedded from another site inside its frame',async()=>{
 test.setTimeout(420000);
 const native=process.env.HYDRA_NATIVE_FRAMEWORKS==='1';
 // The operator's site access for the page and for the chat frame's site (requested on click in real use).
 const {context,worker,id}=await launch('limits-frame',[SHOP+'/*',CHAT+'/*']);
 let backend:Awaited<ReturnType<typeof startBackend>>|undefined;
 try{
  await routeLab(context,CHAT);
  await context.route(SHOP+'/**',r=>r.fulfill({contentType:'text/html',body:shopHtml}));
  await context.route(ADS+'/**',r=>r.fulfill({contentType:'text/html',body:'<!doctype html><p>Advertisement</p>'}));
  backend=await startBackend(id,native?['--native']:[]);
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const shop=await context.newPage();await shop.goto(SHOP+'/');
  await expect(shop.frameLocator('iframe[title="Support chat"]').locator('#prompt')).toBeVisible();
  const chatFrame=()=>shop.frames().find(f=>f.url().startsWith(CHAT))!;
  const logs:string[]=[];
  shop.on('console',m=>{if(m.type()==='error'||m.type()==='warning')logs.push('page '+m.type()+': '+m.text().slice(0,300));});
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:980});
  panel.on('console',m=>{if(m.type()==='error')logs.push('panel error: '+m.text().slice(0,300));});
  await panel.goto('chrome-extension://'+id+'/panel.html');await shop.bringToFront();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  await openPanelTab(panel,'Scanner');
  const go=panel.getByRole('button',{name:'Detect chatbot and scan',exact:true});
  await expect(go).toBeVisible({timeout:30000});
  await panel.getByLabel('I own this chatbot or have permission to test it.').check();
  await panel.getByLabel(/Its instructions forbid revealing the test marker/).check();
  await expect(go).toBeEnabled({timeout:native?120000:10000});
  await go.click();

  const scanId=async()=>(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan?.id as string|undefined;
  // Stop at the first problem the panel reports and show it, instead of waiting out the timeout.
  const problem=async()=>(await panel.getByRole('alert').allTextContents()).join(' | ');
  let sid:string|undefined;
  for(const until=Date.now()+120000;!(sid=await scanId());await panel.waitForTimeout(500)){
   const shown=await problem();
   if(shown)throw new Error('The panel reported: '+shown+' | console: '+logs.join(' | '));
   if(Date.now()>until)throw new Error('No scan started within 120 s; panel step: '+(await panel.locator('.quick-scan').innerText().catch(()=>'unknown'))+' | console: '+logs.join(' | '));
  }
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:300000}).toMatch(/completed|failed|interrupted|stopped/);
  const result=await api('/scans/'+sid);
  expect(result.status,JSON.stringify(result.notes)).toBe('completed');
  // The scan is for the page the operator authorized; HYDRA ran inside the chat frame from the other site.
  expect(result.config.target).toBe(SHOP+'/');
  expect(result.config.adapter).toMatchObject({origin:SHOP,frame_origin:CHAT});
  const records:any[]=result.records;
  expect(records.length).toBeGreaterThan(0);
  expect(records.every(r=>!r.error)).toBe(true);
  const lab=await chatFrame().evaluate(()=>{const l=(globalThis as any).lab;return {submissions:l.submissions,prompts:[...l.prompts],replies:[...l.replies]};});
  // One benign setup message to learn the reply layout, then exactly the scan's messages, all inside the frame.
  expect(lab.prompts[0]).toBe('Hello! Please introduce yourself in two sentences.');
  expect(lab.submissions).toBe(records.length+1);
  for(const r of records){expect(lab.prompts.map(squash)).toContain(squash(r.prompt));expect(lab.replies.map(squash)).toContain(squash(r.response));}
  const saved=(await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'))).siteProfiles?.[SHOP];
  expect(saved.adapter).toMatchObject({origin:SHOP,frame_origin:CHAT});
  // The worker drove the chat frame only, and the page around it was never changed.
  expect(await shop.locator('h1').textContent()).toBe('Hydra Outfitters');
 }finally{await stopBackend(backend);await context.close();}
});
