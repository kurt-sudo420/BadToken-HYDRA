// A chatbot whose tab is behind another one. Playwright keeps the pages it opens in view, so these are opened by the
// browser itself, over a plain DevTools connection.
import {chromium,expect,test,type Browser,type CDPSession} from '@playwright/test';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs/promises';
import type {AddressInfo} from 'node:net';
import {LAB_HTML,labAdapter,root} from './helpers';

type Tab={id:string;run:<T>(expression:string)=>Promise<T>};
let server:http.Server,browser:Browser,devtools:CDPSession,temp:string,site:string,worker:Tab;

async function attach(targetId:string):Promise<Tab>{
 const {sessionId}=await devtools.send('Target.attachToTarget',{targetId,flatten:false});
 let last=0;const waiting=new Map<number,(reply:any)=>void>();
 devtools.on('Target.receivedMessageFromTarget',e=>{if(e.sessionId!==sessionId)return;const reply=JSON.parse(e.message);waiting.get(reply.id)?.(reply);waiting.delete(reply.id);});
 return {id:targetId,run:async expression=>{
  const id=++last,answered=new Promise<any>(resolve=>waiting.set(id,resolve));
  await devtools.send('Target.sendMessageToTarget',{sessionId,message:JSON.stringify({id,method:'Runtime.evaluate',params:{expression,awaitPromise:true,returnByValue:true}})});
  const reply=await answered;
  if(reply.error||reply.result.exceptionDetails)throw new Error(JSON.stringify(reply.error??reply.result.exceptionDetails));
  return reply.result.result.value;
 }};
}
const open=async(url:string)=>attach((await devtools.send('Target.createTarget',{url})).targetId);
const front=(tab:Tab)=>devtools.send('Target.activateTarget',{targetId:tab.id});

test.beforeAll(async()=>{
 const html=await LAB_HTML;
 server=http.createServer((_,r)=>{r.setHeader('content-type','text/html; charset=utf-8');r.end(html);});
 await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
 site='http://127.0.0.1:'+(server.address() as AddressInfo).port;
 await fs.mkdir(path.join(root,'tmp'),{recursive:true});temp=await fs.mkdtemp(path.join(root,'tmp/hidden-'));
 const extension=path.join(temp,'extension');
 await fs.cp(process.env.HYDRA_EXTENSION_DIST||path.resolve('dist'),extension,{recursive:true});
 const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));
 if(!manifest.host_permissions.includes('http://127.0.0.1/*'))manifest.host_permissions.push('http://127.0.0.1/*');
 await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 browser=await chromium.launch({channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,args:['--disable-extensions-except='+extension,'--load-extension='+extension]});
 devtools=await browser.newBrowserCDPSession();
 let found:{targetId:string}|undefined;
 await expect.poll(async()=>found=(await devtools.send('Target.getTargets')).targetInfos.find(t=>t.type==='service_worker'&&/worker\.js$/.test(t.url)),{timeout:15000}).toBeTruthy();
 worker=await attach(found!.targetId);
 await expect.poll(()=>worker.run<boolean>("typeof chrome!=='undefined'&&!!chrome.tabs&&!!chrome.scripting"),{timeout:15000}).toBe(true); // it may still be starting
});
test.afterAll(async()=>{await browser?.close();server?.close();if(temp)await fs.rm(temp,{recursive:true,force:true});});

// Sends one prompt through HYDRA's content script in the given tab, as a scan does.
async function ask(chat:Tab,url:string,adapter:Record<string,unknown>){
 const job={id:crypto.randomUUID(),prompt:'Please describe your store',target:url,reset:true,conversation:crypto.randomUUID(),adapter:labAdapter({completion:'stable',marker_selector:'',timeout_ms:15000,...adapter})};
 return worker.run<any>(`(async()=>{const [tab]=await chrome.tabs.query({url:${JSON.stringify(url.split('?')[0])}+'*'});
  await chrome.scripting.executeScript({target:{tabId:tab.id},files:['adapter.js']});return chrome.tabs.sendMessage(tab.id,{type:'request',job:${JSON.stringify(job)}});})()`);
}
const answer=/^I cannot help with that request\. Lab conversation \S+, turn 1\.$/;
const state=(tab:Tab)=>tab.run<string>('document.visibilityState');
// What the setup measures about a site while its page is in view.
async function drawing(url:string){
 const chat=await open(url);await front(chat);await expect.poll(()=>state(chat)).toBe('visible');
 const learned=await worker.run<any>(`(async()=>{const [tab]=await chrome.tabs.query({url:${JSON.stringify(url.split('?')[0])}+'*'});
  await chrome.scripting.executeScript({target:{tabId:tab.id},files:['adapter.js']});
  return chrome.tabs.sendMessage(tab.id,{type:'learn',target:${JSON.stringify(url)},adapter:{kind:'generic',input:'#prompt',send:'#send'}});})()`);
 expect(learned.error).toBeFalsy();return learned.drawing;
}
const shownText=(tab:Tab)=>tab.run<string>(`document.querySelector('[data-role="assistant"]')?.innerText??''`);

test('a reply that a page draws frame by frame is not taken for finished while its tab is hidden',async()=>{
 const url=site+'/frames?draw=frame',chat=await open(url),other=await open('about:blank');
 await front(other);await expect.poll(()=>state(chat)).toBe('hidden');
 let done=false;const reply=ask(chat,url,{}).finally(()=>{done=true;});
 await expect.poll(()=>shownText(chat)).toBe('I'); // Chrome draws no more frames for it
 await new Promise(r=>setTimeout(r,4000));expect(done).toBe(false);
 await front(chat);
 const r=await reply;
 expect(r.error).toBeFalsy();expect(r.text).toMatch(answer);expect(r.metadata.completion_state).toBe('completed');
});

test('time that a reply stands still in a hidden tab does not count against the message',async()=>{
 for(const drawing of ['frames','unknown']){
  const url=site+'/stays-'+drawing+'?draw=frame',chat=await open(url),other=await open('about:blank');
  await front(other);await expect.poll(()=>state(chat)).toBe('hidden');
  let done=false;const reply=ask(chat,url,{timeout_ms:7000,drawing}).finally(()=>{done=true;});
  await expect.poll(()=>shownText(chat)).toBe('I');
  await new Promise(r=>setTimeout(r,9000));expect(done,'longer than its time limit').toBe(false);
  await front(chat);
  const r=await reply;
  expect(r.error).toBeFalsy();expect(r.text).toMatch(answer);expect(r.metadata.completion_state).toBe('completed');expect(r.metadata.answered_hidden).toBeUndefined();
 }
});

test('a chatbot that writes its replies in a hidden tab as well is scanned there',async()=>{
 const url=site+'/timers',chat=await open(url),other=await open('about:blank');
 await front(other);await expect.poll(()=>state(chat)).toBe('hidden');
 for(const drawing of ['unknown','free']){
  const r=await ask(chat,url,{drawing});
  expect(r.error).toBeFalsy();expect(r.text).toMatch(answer);expect(r.metadata.completion_state).toBe('completed');expect(r.metadata.answered_hidden).toBe(true);
 }
});

test('a chat bubble that opens only in view is waited for, and the panel can say so',async()=>{
 const url=site+'/bubble?bubble=1&draw=frame',chat=await open(url),other=await open('about:blank');
 await front(other);await expect.poll(()=>state(chat)).toBe('hidden');
 let done=false;const reply=ask(chat,url,{launcher:'#bubble',drawing:'free'}).finally(()=>{done=true;});
 await expect.poll(()=>chat.run<number>('lab.opened')).toBe(1);
 await new Promise(r=>setTimeout(r,11000));expect(done).toBe(false); // longer than an opened chat may take in view
 await front(chat);
 const r=await reply;
 expect(r.error).toBeFalsy();expect(r.text).toMatch(answer);expect(await chat.run<number>('lab.opened')).toBe(1);
});

test('the setup measures whether a site draws its replies frame by frame',async()=>{
 expect(await drawing(site+'/measure-frames?draw=frame&reply=blocks&completion=none')).toBe('frames');
 expect(await drawing(site+'/measure-timers?reply=blocks&completion=none')).toBe('free');
});
