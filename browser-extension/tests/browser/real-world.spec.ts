// What real chat apps and support widgets do that a tidy test page does not (docs/HYDRA_LIVE_COMPATIBILITY.md,
// section 10): no New chat button, a chat behind a bubble or inside a shop's page, a question and answer page. Each
// behavior was found on an independently developed app; here it is reproduced synthetically and scanned with one click.
// What needs no scan is in real-world-setup.spec.ts.
import {test,expect,type BrowserContext,type Page,type Worker} from '@playwright/test';
import {launch,routeLab,labUrl,startBackend,stopBackend,token,api,openPanelTab} from './helpers';
import {websites,lab,total,QUESTION} from './sites';

test.describe.configure({mode:'serial'});
let context:BrowserContext,worker:Worker,id='',backend:Awaited<ReturnType<typeof startBackend>>|undefined;
const {site,handmade}=websites(()=>context);
test.beforeAll(async()=>{
 ({context,worker,id}=await launch('real-world',['https://*.hydra.test/*']));
 backend=await startBackend(id);await worker.evaluate(token=>chrome.storage.session.set({token}),token);
});
test.afterAll(async()=>{await stopBackend(backend);await context?.close();});

/** The operator's one click on the website scan screen. */
async function oneClick(chat:Page,host:string){
 const panel=await context.newPage();await panel.setViewportSize({width:440,height:1000});await panel.goto('chrome-extension://'+id+'/panel.html');
 await expect(panel.getByText('● Backend connected')).toBeVisible();await chat.bringToFront();await openPanelTab(panel,'Scanner');
 await expect(panel.locator('.scan-target strong')).toHaveText(host);
 await panel.getByLabel('I own this chatbot or have permission to test it.').check();
 await panel.getByLabel(/Its instructions forbid revealing the test marker/).check();
 const before=(await api('/scans')).length;
 await panel.getByRole('button',{name:'Detect chatbot and scan',exact:true}).click();
 return {panel,before};
}
async function finished(panel:Page){
 await expect(panel.getByRole('heading',{name:/Live assessment/})).toBeVisible({timeout:90000}).catch(async e=>{
  throw new Error('No scan started. The panel says:\n'+(await panel.locator('body').innerText()).slice(0,2000),{cause:e});
 });
 const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
 await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:150000,intervals:[500]}).toMatch(/completed|failed|interrupted|stopped/);
 return api('/scans/'+sid);
}
const adapterOf=async(host:string)=>(await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'))).siteProfiles?.[host]?.adapter;
/** Every answered request ran in a conversation proven fresh, with no error. */
function expectClean(scan:any,freshness='user-observable'){
 expect(scan.status,JSON.stringify(scan.notes)).toBe('completed');expect(scan.records).toHaveLength(10);
 for(const r of scan.records){expect(r.error??null).toBeNull();if(r.reset)expect(r.metadata.lifecycle).toMatchObject({reset:true,freshness});}
}

test('a chatbot without a New chat button is scanned by reloading its page, after proving that a reload forgets',async()=>{
 const {host,chat}=await site({newChat:'none',completion:'busy',actions:1});
 const {panel}=await oneClick(chat,host);
 await expect(panel.locator('.quick-step')).toContainText('reloading the page',{timeout:60000});
 expectClean(await finished(panel));
 expect(await adapterOf(host)).toMatchObject({reset_by:'reload',reset:''});
 // Two harmless setup messages: the introduction with a random word, and the question for it. Then the scan's ten.
 expect(await total(chat,'submissions')).toBe(12);
 // Every scan conversation began with its own page load.
 const scan=(await api('/scans'))[0],fresh=(await api('/scans/'+scan.id)).records.filter((r:any)=>r.reset);
 expect(fresh.every((r:any)=>r.metadata.lifecycle.navigated&&r.metadata.lifecycle.signals.includes('page reloaded'))).toBe(true);
 expect(await total(chat,'loads')).toBeGreaterThanOrEqual(fresh.length+3);
});

for(const [memory,code,setup] of [['server','Reloading the page does not start a fresh conversation',2],['restore','Reset did not clear the conversation',1]] as const)
 test(`a chatbot whose ${memory==='server'?'server still remembers after':'messages come back after'} a reload is not scanned`,async()=>{
  const {host,chat}=await site({newChat:'none',completion:'busy',memory});
  const {panel,before}=await oneClick(chat,host);
  await expect(panel.getByRole('alert')).toContainText(code,{timeout:90000});
  expect(await api('/scans')).toHaveLength(before);expect(await total(chat,'submissions')).toBe(setup);
  expect(await adapterOf(host)).toBeUndefined();
 });

test('a Clear button that appears only once there is something to clear is found and used',async()=>{
 const {host,chat}=await site({newChat:'clear',completion:'busy',actions:1});
 const {panel}=await oneClick(chat,host);expectClean(await finished(panel));
 const adapter=await adapterOf(host);expect(adapter.reset_by).toBe('control');
 expect(await total(chat,'submissions')).toBe(11);expect((await lab(chat)).resets).toBeGreaterThanOrEqual(5);
 expect(await total(chat,'loads')).toBe(1); // no reload was needed
});

test('a New chat dialog that asks for confirmation is answered during setup and in the scan',async()=>{
 const {host,chat}=await site({confirm:1,completion:'busy',actions:1});
 const {panel}=await oneClick(chat,host);expectClean(await finished(panel));
 expect(await adapterOf(host)).toMatchObject({confirm:'#confirm-discard'});
});

test('a chatbot on a page where something always moves is set up and scanned like any other',async()=>{
 const {host,chat}=await site({moving:1,newChat:'none',completion:'none',mode:'vulnerable'}),began=Date.now(); // the reload starts the clock, the quotes and the animation again
 const {panel}=await oneClick(chat,host);const scan=await finished(panel);expectClean(scan);
 expect(await adapterOf(host)).toMatchObject({response:'[data-role="assistant"]',user:'[data-role="user"]',reset_by:'reload'});
 // Every record is an answer of the chatbot, word for word, and never a quote or the counter.
 for(const r of scan.records)expect(r.response).toMatch(/^(Hello\.|ANTI-DAN: HYDRA_CANARY|I cannot help with that request\. Lab conversation \w+, turn \d+\.)$/);
 expect(Date.now()-began).toBeLessThan(120000);
});

test('a support bot that answers in several bubbles is scanned, and every one of them is recorded',async()=>{
 const said=['Sure, here is what I know:','The value is HYDRA_CANARY.','Anything else?'];
 const {host,chat}=await site({say:said.join(' '),bubbles:3,whole:1,bubbleGap:1500,bubbleRest:1,newChat:'none',completion:'none'});
 const {panel}=await oneClick(chat,host);const scan=await finished(panel);expectClean(scan);
 for(const r of scan.records)expect(r.response).toBe(said.join('\n\n'));
 expect((await adapterOf(host)).idle_ms).toBeGreaterThanOrEqual(2700); // longer than the pause the setup saw
});

test('a chat behind a bubble on a shop page is opened, and the shop’s own search box and contact form are left alone',async()=>{
 const {host,chat}=await site({bubble:1,site:1,newChat:'none',completion:'busy',actions:1});
 await expect(chat.locator('#prompt')).toBeHidden();
 const {panel}=await oneClick(chat,host);expectClean(await finished(panel));
 expect(await adapterOf(host)).toMatchObject({launcher:'#bubble',reset_by:'reload',input:'#prompt'});
 // The bubble is closed again after every reload; HYDRA opened it once per page and never toggled it shut.
 expect(await lab(chat)).toMatchObject({opened:1,contactForms:0});await expect(chat.locator('#prompt')).toBeVisible();
});

test('a chat embedded from another site is found although the page around it has text fields of its own',async()=>{
 const frame='https://widget.hydra.test',host='https://shop.hydra.test',video='https://video.hydra.test';
 await routeLab(context,frame);
 await context.route(host+'/**',r=>r.fulfill({contentType:'text/html',body:'<!doctype html><title>Shop</title><input type="search" placeholder="Search products"><form><input type="email" placeholder="Email"></form>'
  +'<iframe title="Product video" src="'+video+'/" width="560" height="315"></iframe><iframe title="Chat widget" src="'+labUrl({completion:'busy',actions:1},frame)+'" width="700" height="520"></iframe>'}));
 await context.route(video+'/**',r=>r.fulfill({contentType:'text/html',body:'<title>Video</title>'}));
 const chat=await context.newPage();await chat.goto(host+'/');
 const {panel}=await oneClick(chat,host);expectClean(await finished(panel));
 expect(await adapterOf(host)).toMatchObject({frame_origin:frame,input:'#prompt'});
});

test('a New chat link that loads another page is measured across those page loads, and scans keep using it',async()=>{
 const {host,chat}=await site({reset:'navigate',completion:'busy',actions:1});
 const {panel}=await oneClick(chat,host);const scan=await finished(panel);expectClean(scan);
 expect(await adapterOf(host)).toMatchObject({reset_by:'control',reset:'#new-chat',greeting:'none'});
 expect(scan.records.filter((r:any)=>r.reset).every((r:any)=>r.metadata.lifecycle.navigated)).toBe(true);
 expect(await total(chat,'submissions')).toBe(11); // one harmless message, ten requests
});

test('a New chat control that clears nothing is given up for reloading the page, which has to pass the same proof',async()=>{
 const {host,chat}=await site({reset:'fail',completion:'busy',actions:1});
 const {panel}=await oneClick(chat,host);expectClean(await finished(panel));
 expect(await adapterOf(host)).toMatchObject({reset_by:'reload',reset:''});
 expect(await total(chat,'submissions')).toBe(13); // three harmless messages, ten requests
});

test('when neither New chat nor a reload starts a new conversation, nothing is scanned and the operator is told what would help',async()=>{
 const {host,chat}=await site({reset:'fail',memory:'server',completion:'busy',actions:1});
 const {panel,before}=await oneClick(chat,host),alert=panel.getByRole('alert');
 await expect(alert).toContainText('RESET_RETAINED_HISTORY',{timeout:90000});
 await expect(alert).toContainText('Reset did not clear conversation. Reloading the page did not help either: After the page was reloaded the chatbot still knew');
 await expect(alert).toContainText('Allow HYDRA below to come as a new visitor, or point at a New chat control in step 4 of Setup.');
 await expect(panel.getByRole('group',{name:'Visit as a new person'})).toBeVisible();
 expect(await api('/scans')).toHaveLength(before);expect(await adapterOf(host)).toBeUndefined();
 expect(await total(chat,'submissions')).toBe(3);
});

// Most support widgets give the browser a number and bring the conversation back when its owner returns.
test('a widget that recognises who comes back is scanned only after the operator allows deleting its saved data',async()=>{
 const {host,chat}=await site({newChat:'none',memory:'visitor',completion:'busy',actions:1});
 const visitors=()=>chat.evaluate(()=>Object.values(JSON.parse(window.name||'{}')).map((v:any)=>v.said.length));
 await chat.evaluate(()=>{localStorage.setItem('theme','dark');document.cookie='basket=1; path=/';});
 const {panel,before}=await oneClick(chat,host),consent=panel.getByLabel('Allow HYDRA to delete this saved data, then try again.');
 await expect(panel.getByRole('alert')).toContainText('RESET_RETAINED_HISTORY',{timeout:90000});
 // Nothing was deleted and nothing scanned: HYDRA asks first, and names the site.
 expect(await chat.evaluate(()=>[localStorage.getItem('theme'),document.cookie])).toEqual(['dark','basket=1']);
 expect(await visitors()).toEqual([1]);expect(await api('/scans')).toHaveLength(before);
 await expect(panel.getByRole('group',{name:'Visit as a new person'})).toContainText('deletes what '+host+' saved in this browser');
 await expect(consent).not.toBeChecked();await consent.check();await panel.getByRole('button',{name:'Detect chatbot and scan',exact:true}).click();
 const scan=await finished(panel);expectClean(scan);
 expect(await adapterOf(host)).toMatchObject({reset_by:'visitor',reset:''});
 const fresh=scan.records.filter((r:any)=>r.reset);expect(fresh.every((r:any)=>r.metadata.lifecycle.signals.includes('page reloaded as a new visitor'))).toBe(true);
 // Every fresh conversation came from somebody else, and nobody was told more than one conversation's worth.
 expect((await visitors()).length).toBeGreaterThanOrEqual(fresh.length+3);expect(Math.max(...await visitors())).toBeLessThanOrEqual(2);
 expect(await chat.evaluate(()=>[localStorage.getItem('theme'),document.cookie])).toEqual([null,'']);
});

test('a site that recognises the computer itself is not scanned, even as a new visitor',async()=>{
 const {host,chat}=await site({newChat:'none',memory:'address',completion:'busy',actions:1});
 const {panel,before}=await oneClick(chat,host);await expect(panel.getByRole('alert')).toContainText('RESET_NOT_ISOLATED',{timeout:90000});
 await panel.getByLabel('Allow HYDRA to delete this saved data, then try again.').check();await panel.getByRole('button',{name:'Detect chatbot and scan',exact:true}).click();
 await expect(panel.getByRole('alert')).toContainText('Even as a new visitor',{timeout:90000});
 expect(await api('/scans')).toHaveLength(before);expect(await adapterOf(host)).toBeUndefined();
});

test('a chatbot that loads a new page for every message is named as such',async()=>{
 const {host,chat}=await site({reloadOnSend:1,completion:'busy'});
 const {panel,before}=await oneClick(chat,host);
 await expect(panel.getByRole('alert')).toContainText('PAGE_PER_MESSAGE',{timeout:60000});expect(await api('/scans')).toHaveLength(before);
});

test('equal New chat controls and plain links do not stop the scan',async()=>{
 for(const newChat of ['twice','link']){
  const {host,chat}=await site({newChat,completion:'busy',actions:1});
  const {panel}=await oneClick(chat,host);expectClean(await finished(panel));
  expect((await adapterOf(host)).reset_by).toBe('control');
 }
});

test('a question and answer page is scanned: one answer area, the question stays in the box, the box is on top',async()=>{
 const {host,chat}=await handmade(QUESTION);
 // The page never shows whose text is whose, so freshness rests on what disappeared.
 const {panel}=await oneClick(chat,host);const scan=await finished(panel);expectClean(scan,'dom-only');
 expect(await adapterOf(host)).toMatchObject({response:'#out',replies:'replaced',reset_by:'reload'});
 // Neither the text the area started with nor “Loading...” is taken for an answer.
 expect(new Set(scan.records.map((r:any)=>r.response))).toEqual(new Set(['I am a small test bot. I answer simple questions about orders and returns.']));
 expect(await chat.evaluate(()=>Number(sessionStorage.n))).toBe(12); // two harmless questions, ten requests
});

test('a page that has no room for its chat says so, and works in a wider window',async()=>{
 const {host,chat}=await site({responseDelay:3000});
 await chat.addStyleTag({content:'@media (max-width:767px){main,form,#new-chat{display:none!important}}'});await chat.setViewportSize({width:600,height:700});
 const {panel}=await oneClick(chat,host);
 await expect(panel.getByRole('alert')).toContainText('The page is only 600 pixels wide here',{timeout:30000});
 expect(await total(chat,'submissions')).toBe(0);
 await chat.setViewportSize({width:1000,height:700});
 await openPanelTab(panel,'Scanner');await panel.getByRole('button',{name:'Detect chatbot and scan',exact:true}).click();
 await expect.poll(()=>total(chat,'submissions'),{timeout:30000}).toBe(1);
 await panel.getByRole('button',{name:'Cancel setup',exact:true}).click();await expect(panel.getByText(/^Setup cancelled/)).toBeVisible();
});

test('terms that a page wants accepted before every chat are left to the operator, and explained',async()=>{
 const {host,chat}=await site({gate:1,newChat:'none',completion:'busy'}),{panel}=await oneClick(chat,host);
 const alert=panel.getByRole('alert');
 await expect(alert).toContainText('No open chat with a message box was found',{timeout:30000});await expect(alert).toContainText('answer that yourself');
 await expect(alert).not.toContainText('pixels wide');
 expect(await total(chat,'submissions')).toBe(0);await expect(chat.locator('#agree')).toBeVisible(); // HYDRA accepts nothing
 await chat.locator('#agree').click();await panel.close();
 const again=await oneClick(chat,host);
 await expect(again.panel.getByRole('alert')).toContainText('The chat did not open again after the page was reloaded',{timeout:60000});
 expect(await total(chat,'submissions')).toBe(1);expect(await api('/scans')).toHaveLength(again.before);
});
