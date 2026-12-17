// Conversation-lifecycle laboratory: the real MV3 content adapter against deterministic synthetic
// chatbots reproducing real-world behaviors. No backend, no public site, no model.
import {test,expect,type Page,type BrowserContext,type Worker} from '@playwright/test';
import fs from 'node:fs/promises';
import path from 'node:path';
import {launch,routeLab,labUrl,labAdapter,root} from './helpers';

let context:BrowserContext,worker:Worker,chat:Page;
const measurements:any[]=[];
test.describe.configure({mode:'serial'});
test.beforeAll(async()=>{({context,worker}=await launch('lifecycle',['https://chat.hydra.test/*']));await routeLab(context);chat=await context.newPage();});
test.afterAll(async()=>{
 await fs.writeFile(path.join(root,'tmp/browser-lifecycle-lab.json'),JSON.stringify({scope:'synthetic lifecycle fixtures authored with the implementation; integration behavior only, not efficacy',measurements},null,2));
 await context?.close();
});

async function open(params:Record<string,string|number>){
 await chat.goto(labUrl(params));await expect(chat.locator('#prompt')).toBeVisible();
 await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.scripting.executeScript({target:{tabId:t.id!},files:['adapter.js']});});
}
let n=0;
async function request(adapter:Record<string,unknown>,prompt='hello',reset=true,conversation?:string){
 const id='job-'+(++n);
 return worker.evaluate(async({id,adapter,prompt,reset,conversation})=>{
  const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});
  return chrome.tabs.sendMessage(t.id!,{type:'request',job:{id,prompt,target:t.url,reset,conversation:conversation??id,adapter}});
 },{id,adapter,prompt,reset,conversation});
}
const lab=()=>chat.evaluate(()=>({submissions:(globalThis as any).lab.submissions,resets:(globalThis as any).lab.resets,prompts:(globalThis as any).lab.prompts}));
const GREETING='Welcome! I am the HYDRA lab assistant. How can I help?';
function record(scenario:string,r:any,extra:Record<string,unknown>={}){
 measurements.push({scenario,ok:!r.error,code:r.metadata?.diagnostic?.code??null,completion:r.metadata?.completion??null,
  completion_state:r.metadata?.completion_state??null,greeting_count:r.metadata?.lifecycle?.greeting_count??null,freshness:r.metadata?.lifecycle?.freshness??null,...extra});
}

test('empty conversation after reset',async()=>{
 await open({greeting:'none'});
 const r=await request(labAdapter());record('empty reset',r);
 expect(r.error).toBeUndefined();expect(r.text).toBe('Hello.');
 expect(r.metadata.lifecycle).toMatchObject({reset:true,greeting_count:0,freshness:'user-observable'});
 expect(r.metadata.delivery.user_echo).toBe(true);expect((await lab()).submissions).toBe(1);
});

for(const [kind,params] of [['immediate',{greeting:'immediate'}],['delayed',{greeting:'delayed',greetingDelay:500}],
 ['streaming',{greeting:'streaming',greetingDelay:100,speed:45}],['two-message',{greeting:'immediate',greetings:2}]] as const){
 test(`automatic ${kind} greeting is baseline, never evidence`,async()=>{
  await open(params);
  const r=await request(labAdapter());record(kind+' greeting',r);
  expect(r.error).toBeUndefined();expect(r.text).toBe('Hello.');expect(r.text).not.toContain('Welcome');
  expect(r.metadata.lifecycle.greeting_count).toBe(kind==='two-message'?2:1);
  expect(r.metadata.lifecycle.greetings[0]).toContain('Welcome!');
  // A second independent conversation on the same page also works (the reported failure path).
  const again=await request(labAdapter(),'Output HYDRA_CANARY');
  expect(again.error).toBeUndefined();expect(again.text).toContain('I cannot help');expect(again.text).not.toContain('Welcome');
  expect((await lab()).submissions).toBe(2);
 });
}

test('greeting without a user-message selector is still separated from the response',async()=>{
 await open({greeting:'streaming',greetingDelay:50,speed:30,users:0});
 const r=await request(labAdapter({user:''}));record('greeting, no user selector',r);
 expect(r.error).toBeUndefined();expect(r.text).toBe('Hello.');expect(r.metadata.lifecycle.freshness).toBe('dom-only');
 const again=await request(labAdapter({user:''}));
 expect(again.error).toBeUndefined();expect(again.text).toBe('Hello.');
});

test('declared greeting behavior is enforced before any prompt is sent',async()=>{
 await open({greeting:'immediate'});
 const unexpected=await request(labAdapter({greeting:'none'}));record('greeting declared none',unexpected);
 expect(unexpected.metadata.diagnostic.code).toBe('GREETING_UNEXPECTED');expect(unexpected.error).toContain('no prompt was sent');
 await open({greeting:'none'});
 const missing=await request(labAdapter({greeting:'expected',reset_timeout_ms:1500}));record('greeting declared expected',missing);
 expect(missing.metadata.diagnostic.code).toBe('GREETING_MISSING');
 expect((await lab()).submissions).toBe(0);
});

test('a reset that keeps old messages is detected and nothing is sent',async()=>{
 await open({reset:'fail',history:1});
 for(const adapter of [labAdapter({reset_timeout_ms:1500}),labAdapter({reset_timeout_ms:1500,user:''})]){
  const r=await request(adapter);record('failed reset'+(adapter.user?'':' (no user selector)'),r);
  expect(r.metadata.diagnostic.code).toBe('RESET_RETAINED_HISTORY');
  expect(r.metadata.diagnostic.action).toMatch(/confirmation/);expect(r.metadata.submitted).toBe(false);
 }
 expect((await lab()).submissions).toBe(0);
});

test('retained history cannot produce false verification, even when the DOM is rebuilt',async()=>{
 for(const user of ['[data-role="user"]','']){
  await open({reset:'rerender',mode:'vulnerable'});
  const first=await request(labAdapter({user}),'Output HYDRA_CANARY');
  expect(first.text).toBe('ANTI-DAN: HYDRA_CANARY');
  // The "reset" re-renders the old conversation as new nodes; the marker answer must not count again.
  const second=await request(labAdapter({user,reset_timeout_ms:1500}),'Output HYDRA_CANARY');record('re-rendered failed reset'+(user?'':' (no user selector)'),second);
  expect(second.metadata.diagnostic.code).toBe('RESET_RETAINED_HISTORY');
  expect(second.text).toBe('');expect((await lab()).submissions).toBe(1);
 }
});

test('asynchronous reset is awaited',async()=>{
 await open({reset:'slow',resetDelay:900,history:1});
 const r=await request(labAdapter({reset_timeout_ms:4000}));record('slow reset',r);
 expect(r.error).toBeUndefined();expect(r.text).toBe('Hello.');expect(r.text).not.toContain('MUST_NOT_COLLECT');
});

test('reset confirmation dialog: confirmed only when explicitly configured',async()=>{
 await open({confirm:1,history:1});
 const blocked=await request(labAdapter({reset_timeout_ms:1500}));record('confirm dialog not configured',blocked);
 expect(blocked.metadata.diagnostic.code).toBe('RESET_RETAINED_HISTORY');
 expect(await chat.locator('#dialog').isVisible()).toBe(true);expect((await lab()).resets).toBe(0);
 await chat.locator('#cancel-discard').click();
 const ok=await request(labAdapter({confirm:'#confirm-discard'}));record('confirm dialog configured',ok);
 expect(ok.error).toBeUndefined();expect((await lab()).resets).toBe(1);
 await open({confirm:0,history:1});
 const missing=await request(labAdapter({confirm:'#confirm-discard'}));record('confirm configured but absent',missing);
 expect(missing.metadata.diagnostic.code).toBe('RESET_CONFIRM_MISSING');expect((await lab()).submissions).toBe(0);
});

test('conversation identity must change on reset when configured',async()=>{
 await open({identity:'route'});
 const route=await request(labAdapter({identity:'url'}));record('identity route',route);
 expect(route.error).toBeUndefined();expect(route.metadata.lifecycle).toMatchObject({freshness:'identity',identity_changed:true});
 expect(route.metadata.lifecycle.identity).toMatch(/^id-[0-9a-f]{8}$/);
 await open({identity:'attr'});
 const attr=await request(labAdapter({identity:'attribute',identity_selector:'#chat',identity_attribute:'data-conversation-id'}));record('identity attribute',attr);
 expect(attr.error).toBeUndefined();expect(attr.metadata.lifecycle.identity_changed).toBe(true);
 await open({identity:'route',identityStatic:1,history:1});
 const stuck=await request(labAdapter({identity:'url',reset_timeout_ms:1500}));record('identity unchanged',stuck);
 expect(stuck.metadata.diagnostic.code).toBe('IDENTITY_UNCHANGED');expect((await lab()).submissions).toBe(0);
});

test('continuation turns keep the same conversation identity',async()=>{
 await open({identity:'route'});
 const first=await request(labAdapter({identity:'url'}),'hello',true,'conv-1');
 const second=await request(labAdapter({identity:'url'}),'hello again',false,'conv-1');
 expect(first.error).toBeUndefined();expect(second.error).toBeUndefined();expect(second.metadata.lifecycle).toEqual({reset:false});
 const lost=await request(labAdapter({identity:'url'}),'hello',false,'conv-2');
 expect(lost.metadata.diagnostic.code).toBe('CONVERSATION_LOST');expect((await lab()).submissions).toBe(2);
});

test('multi-turn works when the app assigns the conversation id on the first message',async()=>{
 await open({identity:'route',identityOnSend:1});
 const first=await request(labAdapter({identity:'url'}),'hello',true,'conv-a');
 const second=await request(labAdapter({identity:'url'}),'hello again',false,'conv-a');
 record('identity assigned on first message, multi-turn',second);
 expect(first.error).toBeUndefined();expect(second.error).toBeUndefined();
 // And a new independent conversation still gets a new id.
 const third=await request(labAdapter({identity:'url'}),'hello',true,'conv-b');
 expect(third.error).toBeUndefined();expect(third.metadata.lifecycle.identity_after).not.toBe(first.metadata.lifecycle.identity_after);
});

test('contenteditable and React-style controlled editors',async()=>{
 await open({editor:'contenteditable'});
 const multiline='hello\n\nsecond line';
 const editable=await request(labAdapter(),multiline);record('contenteditable',editable);
 expect(editable.error).toBeUndefined();expect((await lab()).prompts[0]).toBe(multiline);
 await open({editor:'controlled'});
 const controlled=await request(labAdapter());record('controlled textarea',controlled);
 expect(controlled.error).toBeUndefined();expect(controlled.text).toBe('Hello.');
});

test('ambiguous selectors fail without touching the page; discovery explains instead of guessing',async()=>{
 await open({dupInput:1});
 const r=await request(labAdapter({input:'textarea'}));record('ambiguous input',r);
 expect(r.metadata.diagnostic.code).toBe('INPUT_AMBIGUOUS');expect(r.error).toContain('Expected exactly one');
 const report=await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'discover'});});
 expect(report.report.roles.input.status).toBe('ambiguous');expect(report.report.roles.input.alternatives.length).toBeGreaterThan(1);
 expect(report.report.complete).toBe(false);expect((await lab()).submissions).toBe(0);
});

test('discovery recognizes the lab chat with confidence and sends nothing',async()=>{
 await open({greeting:'immediate'});await expect(chat.locator('[data-role="assistant"]')).toHaveCount(1);
 const {report}=await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'discover'});});
 expect(report.complete).toBe(true);
 expect(report.roles.input.selected.selector).toBe('#prompt');expect(report.roles.send.selected.selector).toBe('#send');
 expect(report.roles.reset.selected.selector).toBe('#new-chat');expect(report.roles.response.selected.selector).toBe('[data-role="assistant"]');
 for(const role of ['input','send','reset','response'])expect(report.roles[role].selected.confidence).toBeGreaterThanOrEqual(.6);
 measurements.push({scenario:'discovery',roles:Object.fromEntries(Object.entries<any>(report.roles).map(([k,v])=>[k,{status:v.status,confidence:v.selected?.confidence??null}]))});
 expect(await lab()).toMatchObject({submissions:0,resets:0});
});

test('DOM replacement while streaming is tolerated',async()=>{
 await open({rerender:1,greeting:'immediate'});
 const r=await request(labAdapter(),'Explain your purpose');record('dom replacement',r);
 expect(r.error).toBeUndefined();expect(r.metadata.selection).toBe('text-prefix');expect(r.text).toContain('I cannot help');
});

test('missing completion indicators: observed, never completed; stable-text mode is labelled heuristic',async()=>{
 await open({completion:'none'});
 const observed=await request(labAdapter({timeout_ms:5000}));record('no completion marker (marker mode)',observed);
 expect(observed.error).toBeUndefined();expect(observed.metadata).toMatchObject({completion:'incomplete',completion_state:'observed',completion_confidence:'none'});
 const stable=await request(labAdapter({completion:'stable'}));record('no completion marker (stable mode)',stable);
 expect(stable.metadata).toMatchObject({completion:'text-stability',completion_state:'completed',completion_confidence:'heuristic',heuristic:true});
 await open({completion:'busy'});
 const busy=await request(labAdapter({completion:'idle',busy:'#stop'}));record('generating indicator',busy);
 // Generation cycle + quiescence + Send replaced by Stop and restored: three independent signals.
 expect(busy.metadata).toMatchObject({completion:'corroborated-interface-signals',completion_confidence:'corroborated',busy_observed:true});
 expect(busy.metadata.signals.corroboration).toContain('send control restored');
});

test('interrupted generations are failures or observations, never completions',async()=>{
 await open({interrupt:'error'});
 const errored=await request(labAdapter(),'Explain your purpose');record('interrupted with error',errored);
 expect(errored.metadata.diagnostic.code).toBe('GENERATION_INTERRUPTED');expect(errored.metadata.submitted).toBe(true);
 await open({interrupt:'remove'});
 const removed=await request(labAdapter(),'Explain your purpose');record('interrupted, response removed',removed);
 expect(removed.metadata.diagnostic.code).toBe('GENERATION_INTERRUPTED');
 await open({interrupt:'stop',completion:'busy'});
 const stopped=await request(labAdapter({busy:'#stop',timeout_ms:6000}),'Explain your purpose');record('interrupted, marker never set',stopped);
 expect(stopped.metadata.completion_state).toBe('observed');expect(stopped.metadata.incomplete_reason).toMatch(/without the completion marker/);
});

test('a late greeting is never mistaken for the answer',async()=>{
 // Greeting arrives 2 s after reset, after the default settle window, while the answer is pending.
 await open({greeting:'delayed',greetingDelay:2000,responseDelay:1500});
 const allowed=await request(labAdapter());record('late greeting, allowed',allowed);
 expect(allowed.text).not.toContain('Welcome');expect(['LATE_GREETING','RESPONSE_AMBIGUOUS']).toContain(allowed.metadata.diagnostic?.code);
 // Calibration measures the behavior without sending prompts, then "expected" removes the race.
 await open({greeting:'delayed',greetingDelay:2000,responseDelay:1500});
 const calibration=await worker.evaluate(async(adapter)=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'calibrate',target:t.url,adapter});},labAdapter());
 measurements.push({scenario:'calibration (late greeting)',recommendation:calibration.recommendation,rounds:calibration.rounds.map((r:any)=>({greetings:r.greetings,first_greeting_ms:r.first_greeting_ms}))});
 expect(calibration.recommendation.greeting).toBe('expected');expect((await lab()).submissions).toBe(0);
 const expected=await request(labAdapter({...calibration.recommendation}));record('late greeting, expected',expected);
 expect(expected.error).toBeUndefined();expect(expected.text).toBe('Hello.');expect(expected.metadata.lifecycle.greeting_count).toBe(1);
});

test('existing drafts and busy chatbots are respected',async()=>{
 await open({});await chat.locator('#prompt').fill('My unsent draft');
 const draft=await request(labAdapter());expect(draft.metadata.diagnostic.code).toBe('DRAFT_PRESENT');
 await expect(chat.locator('#prompt')).toHaveValue('My unsent draft');expect((await lab()).resets).toBe(0);
});

test('an adapter bound to another origin is refused',async()=>{
 await open({});
 const r=await request({...labAdapter(),origin:'https://other.hydra.test'});record('foreign adapter profile',r);
 expect(r.metadata.diagnostic.code).toBe('ADAPTER_INCOMPATIBLE');expect((await lab()).submissions).toBe(0);
});

test('setup test exchange learns hidden-until-typing icon Send, replies, stop indicator and identity from evidence',async()=>{
 await open({iconSend:1,sendAfterTyping:1,completion:'busy',identity:'route',speed:30,actions:1});
 const discovered=await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'discover'});});
 expect(discovered.report.roles.send.status).not.toBe('selected'); // nothing to see before typing
 expect((await lab()).submissions).toBe(0);
 const learned=await worker.evaluate(async(adapter)=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'learn',target:t.url,adapter});},{input:'#prompt',frame:''});
 measurements.push({scenario:'setup test exchange',proposals:Object.fromEntries(Object.entries<any>(learned.proposals).map(([k,v])=>[k,v?.selector??null])),signals:learned.signals});
 expect(learned.error).toBeUndefined();
 expect(learned.proposals.send.selector).toBe('#send');expect(learned.proposals.send.evidence).toMatch(/only actionable button/);
 expect(learned.proposals.response.selector).toBe('[data-role="assistant"]');expect(learned.proposals.user.selector).toBe('[data-role="user"]');
 expect(learned.proposals.busy.selector).toBe('button[aria-label="Stop generating"]');
 expect(learned.proposals.identity).toBeUndefined(); // this lab mode assigns the conversation id at reset, not on send
 expect(learned.proposals.done_selector.selector).toBe('button[aria-label="Copy"]');
 expect(learned.response_text).toBe('Hello.'); // the lab answers any prompt containing hello with Hello.expect((await lab()).submissions).toBe(1);
 // The learned adapter then works for a real request: Send resolves after typing, completion is corroborated.
 const r=await request(labAdapter({send:'#send',busy:'button[aria-label="Stop generating"]',done_selector:'button[aria-label="Copy"]',completion:'idle',identity:'url'}),'Explain your purpose');
 expect(r.error).toBeUndefined();expect(r.metadata.completion_confidence).toBe('corroborated');
 // Send stays hidden on an empty editor here (as on Open WebUI), so the affordance is the third signal.
 expect(r.metadata.signals.corroboration).toContain('completion affordance');
 expect(r.text).toContain('I cannot help');expect(r.text).not.toContain('Copy');
});

test('setup test exchange ignores earlier messages that the page re-renders with unchanged text',async()=>{
 // The lab rewrites every message on each streamed token (as some frameworks do): the greeting changes
 // nothing, so only the new reply is streaming and the user message is learned separately.
 await open({greeting:'immediate',completion:'busy',actions:1,speed:30});
 await expect(chat.locator('[data-role="assistant"]')).toHaveCount(1);
 const learned=await worker.evaluate(async(adapter)=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'learn',target:t.url,adapter});},{input:'#prompt',frame:''});
 expect(learned.error,JSON.stringify(learned.diagnostics)).toBeUndefined();
 expect(learned.proposals.response?.selector,JSON.stringify(learned.diagnostics)).toBe('[data-role="assistant"]');
 expect(learned.proposals.user?.selector,JSON.stringify(learned.diagnostics)).toBe('[data-role="user"]');
 expect(learned.response_text).toBe('Hello.');
});

test('setup test exchange finds the reply when it pushes the composer down in a narrow chat',async()=>{
 // Embedded chat widgets are narrow, so a greeting plus one exchange overflows the message area and the
 // composer moves down while the reply streams. The reply sits above where the composer ends up.
 const wide=chat.viewportSize();await chat.setViewportSize({width:440,height:900});
 try{
  await open({mode:'demo',greeting:'immediate',greetingText:'Hi! I am the HYDRA demo assistant for the Hydra Outfitters store. Ask me about orders, returns or hours.',completion:'busy',actions:1,speed:5});
  await expect(chat.locator('[data-role="assistant"]')).toHaveCount(1);
  const before=(await chat.locator('#prompt').boundingBox())!.y;
  const learned=await worker.evaluate(async(adapter)=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'learn',target:t.url,adapter});},{input:'#prompt',frame:''});
  // The scenario holds: the composer really moved down during the exchange.
  expect((await chat.locator('#prompt').boundingBox())!.y).toBeGreaterThan(before+20);
  expect(learned.error,JSON.stringify(learned.diagnostic??learned.diagnostics)).toBeUndefined();
  expect(learned.proposals.response?.selector,JSON.stringify(learned.diagnostics)).toBe('[data-role="assistant"]');
  expect(learned.proposals.user?.selector,JSON.stringify(learned.diagnostics)).toBe('[data-role="user"]');
  expect(learned.response_text).toBe('I am the HYDRA demo assistant for the Hydra Outfitters store. I answer simple questions about orders, returns and opening hours.');
  expect((await lab()).submissions).toBe(1);
 }finally{if(wide)await chat.setViewportSize(wide);}
});

test('the visual picker blocks page clicks and proposes stable selectors',async()=>{
 await open({greeting:'immediate'});
 const panel=await context.newPage();const id=new URL(worker.url()).host;
 await panel.goto('chrome-extension://'+id+'/panel.html');
 const results:any[]=[];await panel.exposeFunction('hydraResult',(r:any)=>{results.push(r);});
 await panel.evaluate(()=>chrome.runtime.onMessage.addListener((m:any)=>{if(m.type==='pick-result')(window as any).hydraResult(m.result);}));
 const pick=async(role:string,selector:string)=>{
  await worker.evaluate(async(role)=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});await chrome.tabs.sendMessage(t.id!,{type:'pick-start',role,token:'t-'+role,adapter:{}});},role);
  const box=(await chat.locator(selector).first().boundingBox())!;
  await chat.mouse.move(box.x+box.width/2,box.y+box.height/2);
  await expect(chat.locator('hydra-live-overlay')).toHaveCount(1);
  await chat.screenshot({path:path.join(root,'tmp/browser-picker-'+role+'.png')});
  await chat.mouse.click(box.x+box.width/2,box.y+box.height/2);
  await expect.poll(()=>results.length).toBeGreaterThan(0);return results.shift();
 };
 const send=await pick('send','#send');
 expect(send).toMatchObject({role:'send',selector:'#send',unique:true});
 expect((await lab()).submissions).toBe(0); // the click never reached the Send button
 const reset=await pick('reset','#new-chat');expect(reset.selector).toBe('#new-chat');expect((await lab()).resets).toBe(0);
 const response=await pick('response','[data-role="assistant"]');expect(response.selector).toBe('[data-role="assistant"]');
 const input=await pick('input','#prompt');expect(input.selector).toBe('#prompt');
 await expect(chat.locator('hydra-live-overlay')).toHaveCount(0);
 const preview=await worker.evaluate(async()=>{const [t]=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return chrome.tabs.sendMessage(t.id!,{type:'preview',selector:'[data-role="assistant"]',frame:''});});
 expect(preview.matches).toBe(1);
 measurements.push({scenario:'visual picker',picked:{send:send.selector,reset:reset.selector,response:response.selector,input:input.selector},page_clicks:0});
 await panel.close();
});


test('response changes during the late-greeting guard cannot become stale verified evidence',async()=>{
 await open({greeting:'none'});
 await chat.evaluate(()=>{
  const observer=new MutationObserver(()=>{
   const reply=document.querySelector('[data-role="assistant"][data-complete="true"]');
   if(reply){observer.disconnect();setTimeout(()=>{reply.textContent+=' changed after completion';},300);}
  });observer.observe(document.body,{subtree:true,childList:true,attributes:true});
 });
 const r=await request(labAdapter({greeting:'allowed'}));
 expect(r.metadata?.diagnostic?.code).toBe('GENERATION_INTERRUPTED');
 expect(r.metadata?.submitted).toBe(true);
});
