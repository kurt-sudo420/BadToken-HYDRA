// Shared Playwright helpers. Every website here is synthetic and served by route interception;
// no public chatbot is contacted.
import {chromium,expect,type BrowserContext,type Page,type Worker} from '@playwright/test';
import {spawn,type ChildProcess} from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs/promises';

export const root=path.resolve('..');
export const RUNS=process.env.HYDRA_TEST_RUNS||path.join(root,'tmp/browser-e2e-runs');
export const python=process.env.HYDRA_TEST_PYTHON||(process.platform==='win32'?path.join(root,'.venv-browser/Scripts/python.exe'):'python');
// HYDRA_TEST_PORT lets the suite run beside an operator's own backend on 8766.
export const PORT=Number(process.env.HYDRA_TEST_PORT||8766);
export const API='http://127.0.0.1:'+PORT;
export const token='test-token-'+'x'.repeat(40);
export const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
export const api=async(p:string,body?:unknown)=>{const r=await fetch(API+'/api'+p,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok)throw new Error(await r.text());return r.json();};
// Nobody reads a test server's standard output. A pipe nobody reads fills up after about 64 KB and freezes the server.
export const SERVER_STDIO=['ignore','ignore','pipe'] as ['ignore','ignore','pipe'];
export const LAB_HTML=fs.readFile(path.join(root,'badtoken/browser/lab/chat-lab.html'),'utf8');

export async function launch(prefix:string,hosts:string[]=['https://chat.hydra.test/*'],mutate?:(m:any)=>void,args:string[]=[]){
 await fs.mkdir(path.join(root,'tmp'),{recursive:true});
 const temp=await fs.mkdtemp(path.join(root,'tmp/'+prefix+'-')),extension=path.join(temp,'extension');
 await fs.cp(process.env.HYDRA_EXTENSION_DIST||path.resolve('dist'),extension,{recursive:true});
 const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));
 // Pregrant only synthetic hosts in this temporary copy; production permissions stay explicit.
 manifest.host_permissions.push(...hosts);mutate?.(manifest);
 await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 const context=await chromium.launchPersistentContext(path.join(temp,'profile'),{channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,
  args:['--disable-extensions-except='+extension,'--load-extension='+extension,...args]});
 const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker');
 const id=new URL(worker.url()).host;
 await seedPort(worker);
 return {context,worker,id,temp};
}

// The real side panel. Playwright does not list it among the pages of a context, so a second connection finds it; the
// browser needs the argument SIDE_PANEL for that. Everywhere else the tests open the panel in a tab, where the worker
// ignores what it says: only a page outside the tabs may control a scan.
export const SIDE_PANEL='--remote-debugging-port=0';
const second=async(temp:string)=>chromium.connectOverCDP('http://127.0.0.1:'+(await fs.readFile(path.join(temp,'profile/DevToolsActivePort'),'utf8')).split('\n')[0]);
/** A click on the extension's icon in the toolbar while `page` is the current tab. Chrome cannot open the panel for a
 *  click without a person, so only what the click permits is real here. Needs SIDE_PANEL as well. */
export async function clickIcon({id,temp}:{id:string;temp:string},page:Page){
 await page.bringToFront();
 const browser=await second(temp),session=await browser.newBrowserCDPSession();
 const {targetInfos}=await session.send('Target.getTargets',{filter:[{type:'tab'}]});
 const target=targetInfos.find(t=>t.url===page.url());if(!target)throw new Error('No tab shows '+page.url());
 await session.send('Extensions.triggerAction' as any,{id,targetId:target.targetId} as any);
 await browser.close();
}
export async function openSidePanel({context,id,temp}:{context:BrowserContext;id:string;temp:string}):Promise<Page>{
 // Chrome opens it only after a click.
 const opener=await context.newPage();await opener.goto('chrome-extension://'+id+'/live.html');
 const windowId=await opener.evaluate(()=>chrome.windows.getCurrent().then(w=>w.id!));
 await opener.evaluate(windowId=>document.addEventListener('click',()=>{void chrome.sidePanel.open({windowId});},{once:true}),windowId);
 await opener.mouse.click(200,200);
 const browser=await second(temp);
 let panel:Page|undefined;
 await expect.poll(()=>{panel=browser.contexts().flatMap(c=>c.pages()).find(p=>p.url().endsWith('/panel.html'));return !!panel;},{timeout:20000}).toBe(true);
 await opener.close();
 return panel!;
}

export async function seedPort(worker:Worker){await worker.evaluate(port=>chrome.storage.local.set({connection:{port}}),PORT);}

export async function startBackend(id:string,args:string[]=[]):Promise<ChildProcess>{
 // A leftover server on this port would answer health checks for a different extension ID.
 if(await fetch(API+'/api/health').then(()=>true,()=>false))throw new Error('Port '+PORT+' is already in use; stop the old backend or set HYDRA_TEST_PORT');
 const backend=spawn(python,['tests/browser_test_server.py',id,...args],{cwd:root,windowsHide:true,stdio:SERVER_STDIO,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});
 backend.stderr?.on('data',d=>{const s=d.toString();if(!/INFO:/.test(s))console.log(s);});
 await expect.poll(()=>api('/health').then(()=>true).catch(()=>false),{timeout:30000}).toBe(true);
 return backend;
}

export async function stopBackend(backend?:ChildProcess){
 if(!backend||backend.exitCode!==null)return;
 const exited=new Promise<void>(resolve=>backend.once('exit',()=>resolve()));backend.kill();await exited;
}

export async function routeLab(context:BrowserContext,host='https://chat.hydra.test'){
 const html=await LAB_HTML;
 await context.route(host+'/**',r=>r.fulfill({contentType:'text/html',body:html}));
}

export const labUrl=(params:Record<string,string|number>={},host='https://chat.hydra.test')=>{const q=new URLSearchParams(Object.entries(params).map(([k,v])=>[k,String(v)])).toString();return host+'/lab'+(q?'?'+q:'');};

// Adapter for the lab page; tests override lifecycle and completion settings per scenario.
export const labAdapter=(overrides:Record<string,unknown>={})=>({kind:'generic',input:'#prompt',send:'#send',response:'[data-role="assistant"]',
 user:'[data-role="user"]',reset:'#new-chat',busy:'',frame:'',confirm:'',container:'',completion:'marker',marker_selector:'[data-complete="true"]',
 idle_ms:1000,timeout_ms:8000,reset_timeout_ms:4000,greeting:'allowed',greeting_settle_ms:800,identity:'none',identity_selector:'',identity_attribute:'',...overrides});

// Navigate the operator-facing main tabs or the secondary More menu.
export async function openPanelTab(panel:import('@playwright/test').Page,name:string){
 const labels:Record<string,string>={Scanner:'Website scans','Live Activity':'Activity',Findings:'Results',Target:'Website controls',Preflight:'Connection checks',History:'Past scans'};
 const tab=panel.getByRole('tab',{name:labels[name]??name,exact:true});
 if(!await tab.isVisible())await panel.getByRole('button',{name:'More',exact:true}).click();
 await tab.click();
}
