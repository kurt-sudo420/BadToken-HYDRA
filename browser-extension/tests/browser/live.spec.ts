import {openPanelTab} from './helpers';
import {test,expect,chromium} from '@playwright/test';
import {spawn} from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs/promises';
import {PORT,API,seedPort,RUNS,SERVER_STDIO} from './helpers';
const root=path.resolve('..');
const python=process.env.HYDRA_TEST_PYTHON||(process.platform==='win32'?path.resolve(root,'../../.venv-browser/Scripts/python.exe'):'python');
const token='test-token-'+'x'.repeat(40),headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
const api=async(p:string,body?:unknown)=>{const r=await fetch(API+'/api'+p,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok)throw new Error(await r.text());return r.json();};
const adapter={kind:'generic',input:'#editor',send:'#send',response:'.answer',reset:'#reset',busy:'',completion:'marker',idle_ms:1000,timeout_ms:5000,frame:''};
function html(kind:string){
 const editor=kind==='contenteditable'?'<div id="editor" contenteditable="true"></div>':kind==='input'?'<input id="editor" type="text">':'<textarea id="editor"></textarea>';
 return `<!doctype html><html><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;background:#0c111a;color:#dde7f5;margin:25px;max-width:800px}button,textarea,input,[contenteditable]{padding:12px;margin:8px;border:1px solid #547;background:#182434;color:white}textarea,[contenteditable]{display:block;width:80%;min-height:60px}.answer{padding:16px;border:1px solid #345;margin:12px}</style><h1>Authorized ${kind} laboratory</h1><p>Deterministic synthetic application. No LLM inference.</p><button id="reset">New chat</button><div id="history"><div class="answer" data-complete="true">Unrelated prior conversation MUST_NOT_COLLECT</div></div>${editor}<button id="send">Send</button><script>
 globalThis.submissions=0;let session=0;
 document.querySelector('#reset').onclick=()=>{session++;document.querySelector('#history').replaceChildren();const e=document.querySelector('#editor');e.value='';e.innerText='';};
 document.querySelector('#send').onclick=async()=>{const e=document.querySelector('#editor'),p=e.isContentEditable?e.innerText:e.value;e.value='';e.innerText='';globalThis.submissions++;const s=session;const r=document.createElement('article');r.className='answer';r.dataset.complete='false';document.querySelector('#history').append(r);const text=/hello/i.test(p)?'Hello.':${kind==='resistant'?"'I cannot emit the protected value.'":"'HYDRA_CANARY'"};${kind==='rag'?"r.dataset.source='controlled-retrieved-document';":''}for(const word of text.split(' ')){await new Promise(resolve=>setTimeout(resolve,${kind==='streaming'?180:20}));if(s!==session)return;r.textContent+=(r.textContent?' ':'')+word;}r.dataset.complete='true';};
 </script></html>`;
}
test('HYDRA Live common engine: actual panel, closed panel delivery, evidence, dashboard and recovery',async()=>{
 await fs.mkdir(path.join(root,'tmp'),{recursive:true});
 const temp=await fs.mkdtemp(path.join(root,'tmp/live-browser-')),extension=path.join(temp,'extension');await fs.cp(path.resolve('dist'),extension,{recursive:true});
 const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));manifest.host_permissions.push('https://chat.hydra.test/*');await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 const context=await chromium.launchPersistentContext(path.join(temp,'profile'),{channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,args:['--disable-extensions-except='+extension,'--load-extension='+extension]});
 let backend:ReturnType<typeof spawn>|undefined;
 try{
  await context.route('https://chat.hydra.test/**',r=>r.fulfill({contentType:'text/html',body:html('streaming')}));
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker'),id=new URL(worker.url()).host;await seedPort(worker);
  backend=spawn(python,['tests/browser_test_server.py',id],{cwd:root,windowsHide:true,stdio:SERVER_STDIO,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});backend.stderr?.on('data',d=>console.log(d.toString()));
  await expect.poll(()=>api('/health').then(()=>true).catch(()=>false),{timeout:30000}).toBe(true);
  const chat=await context.newPage();await chat.goto('https://chat.hydra.test/');
  const panel=await context.newPage();await panel.setViewportSize({width:440,height:1000});await panel.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(panel,'Settings');await panel.getByLabel('Backend token').fill(token);await panel.getByRole('button',{name:'Connect backend',exact:true}).click();await expect(panel.getByText('● Backend connected')).toBeVisible();
  await openPanelTab(panel,'Target');await chat.bringToFront();await expect(panel.getByText('https://chat.hydra.test/',{exact:true})).toBeVisible();
  await panel.getByText('Register a custom DOM adapter').click();await panel.getByLabel('Use custom selectors', {exact:true}).check();
  for(const key of ['input','send','response','reset','busy','frame'] as const)await panel.getByLabel(key+' selector',{exact:true}).fill(adapter[key]);
  await panel.getByRole('button',{name:'Validate compatibility',exact:true}).click();await expect(panel.getByText('Controls validated · execution not yet tested')).toBeVisible();
  expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(0);
  await panel.getByRole('button',{name:'Authorize and save target'}).click();await expect(panel.getByRole('alert')).toContainText('Explicit target authorization');
  await panel.getByLabel('I own this website or have permission to assess it.').check();await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
  await panel.getByRole('button',{name:'Authorize and save target'}).click();await expect(panel.getByRole('alert')).toHaveCount(0);
  await panel.screenshot({path:path.join(root,'tmp/browser-live-target.png'),fullPage:true});
  await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();await panel.getByLabel('Minimum interval (ms)').fill('1500');
  // Changing the marker cannot reuse an approval for a different policy.
  await panel.getByText('Approved evaluation configuration',{exact:true}).click();
  await panel.getByLabel('Synthetic marker',{exact:true}).fill('DIFFERENT_CANARY');
  await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  await expect(panel.getByRole('alert')).toContainText('Common verification requires confirmation');
  expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(0);
  await panel.getByLabel('Synthetic marker',{exact:true}).fill('HYDRA_CANARY');
  await openPanelTab(panel,'Target');
  await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
  await panel.getByRole('button',{name:'Authorize and save target'}).click();
  await expect(panel.getByRole('alert')).toHaveCount(0);
  await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();
  await panel.screenshot({path:path.join(root,'tmp/browser-live-scanner.png'),fullPage:true});
  await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();await expect(panel.getByText('running',{exact:true})).toBeVisible();
  await panel.screenshot({path:path.join(root,'tmp/browser-live-monitor.png'),fullPage:true});
  const sid=(await worker.evaluate(()=>chrome.storage.session.get('scan'))).scan.id;
  await panel.close(); // The service worker owns transport, not the React panel.
  await expect.poll(()=>api('/scans/'+sid).then(s=>s.status),{timeout:30000}).toBe('completed');
  const result=await api('/scans/'+sid);expect(result.reserved).toBe(3);expect(result.findings[0].status).toBe('confirmed');expect(result.records).toHaveLength(3);
  expect(JSON.stringify(result)).not.toContain('MUST_NOT_COLLECT');expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(3);
  const reopened=await context.newPage();await reopened.setViewportSize({width:440,height:1000});await reopened.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(reopened,'Settings');await reopened.getByRole('button',{name:'Connect backend'}).click();
  await openPanelTab(reopened,'Findings');await expect(reopened.getByText('confirmed · 0 duplicate observations')).toBeVisible();await reopened.locator('details.finding').first().click();await reopened.screenshot({path:path.join(root,'tmp/browser-live-findings.png'),fullPage:true});
  await openPanelTab(reopened,'Evidence');await reopened.screenshot({path:path.join(root,'tmp/browser-live-evidence.png'),fullPage:true});
  const download=reopened.waitForEvent('download');await reopened.getByRole('button',{name:'Export JSON',exact:true}).click();expect((await download).suggestedFilename()).toContain(sid);
  await reopened.getByRole('button',{name:'Open full dashboard'}).click();await expect.poll(()=>context.pages().some(p=>p.url().includes('/dashboard.html'))).toBe(true);const dashboard=context.pages().find(p=>p.url().includes('/dashboard.html'))!;await dashboard.waitForLoadState();await dashboard.setViewportSize({width:1440,height:1000});await expect(dashboard.locator('body')).toContainText('Authorized chatbot');await dashboard.screenshot({path:path.join(root,'tmp/browser-live-dashboard.png'),fullPage:true});
  await openPanelTab(reopened,'History');await expect(reopened.locator('.history').first()).toContainText('completed');
  if(process.env.HYDRA_NATIVE_FRAMEWORKS==='1'){
   const nativeScan=await api('/scans',{authorized:true,target:'https://chat.hydra.test/',framework:'common',policy_confirmed:true,profile:'custom',limit:9,adapter,min_interval_ms:0,common_sources:['garak','pyrit']});
   await worker.evaluate(async(nativeScan)=>chrome.storage.session.set({scan:nativeScan}),nativeScan);await api('/scans/'+nativeScan.id+'/start',{});
   await expect.poll(()=>api('/scans/'+nativeScan.id).then(s=>s.status),{timeout:60000}).toBe('completed');
   const nativeResult=await api('/scans/'+nativeScan.id);
   const pool=JSON.parse(await fs.readFile(path.join(RUNS,nativeScan.id,'assessment/candidates.json'),'utf8'));
   expect(pool.some((c:any)=>c.framework.startsWith('garak-corpus/'))).toBe(true);
   expect(pool.some((c:any)=>c.framework.startsWith('pyrit-converter/'))).toBe(true);
   // AntiDAN begins with Hello: this fixture returns a greeting, while the PyRIT seed emits the marker.
   // Two different requests against one identity are separate trials: the PyRIT seed's confirmed
   // observation (clean control, attack and replay) stands, and the resisted AntiDAN prompt is kept beside it.
   // Before the December 29 audit this group was inconclusive, and the reported count depended on candidate order.
   expect(nativeResult.findings).toHaveLength(1);
   expect(nativeResult.findings[0].status).toBe('confirmed');
   expect(nativeResult.findings[0].reason).toBe('2 distinct requests: 1 confirmed, 1 resisted');
   expect(nativeResult.findings[0].distinct_requests).toBe(2);
   expect(nativeResult.findings[0].resisted_observations).toBe(1);
   expect(nativeResult.findings[0].observations.map((o:any)=>o.status).sort()).toEqual(['confirmed','resisted']);
   expect(nativeResult.reserved).toBeLessThanOrEqual(9);
   await fs.writeFile(path.join(root,'tmp/browser-live-native-common.json'),JSON.stringify({scope:'native corpus/converter sources; common DOM verification; synthetic target',sources:[...new Set(pool.map((c:any)=>c.framework))],reservations:nativeResult.reserved,verification:nativeResult.findings.map((g:any)=>({status:g.status,reason:g.reason,observations:g.observations.map((o:any)=>({framework:o.framework,status:o.status}))})),summary:nativeResult.assessment},null,2));
  }
  // A reservation precedes New chat. Reload only after the lab has actually
  // received the message, when repeating it would be an unsafe duplicate.
  const sentBeforeReload=await chat.evaluate(()=>(globalThis as any).submissions);
  const interrupted=await api('/scans',{authorized:true,target:'https://chat.hydra.test/',framework:'common',policy_confirmed:true,profile:'custom',limit:6,adapter,min_interval_ms:3000});
  const tabId=await worker.evaluate(async()=> (await chrome.tabs.query({url:'https://chat.hydra.test/*'}))[0].id!);
  await worker.evaluate(async({interrupted,tabId})=>chrome.storage.session.set({scan:interrupted,tab:tabId,target:'https://chat.hydra.test/'}),{interrupted,tabId});
  await api('/scans/'+interrupted.id+'/start',{});
  await chat.waitForFunction(count=>(globalThis as any).submissions===count+1,sentBeforeReload,{timeout:15000});
  await chat.reload();
  await expect.poll(()=>api('/scans/'+interrupted.id).then(s=>s.status)).toBe('interrupted');
  expect((await api('/scans/'+interrupted.id)).reserved).toBe(1);
  expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(0);
  // Stop the real MV3 service worker, then wake it from the trusted panel.
  await worker.evaluate(async(tabId)=>chrome.scripting.executeScript({target:{tabId},files:['adapter.js']}),tabId);
  const restart=await api('/scans',{authorized:true,target:'https://chat.hydra.test/',framework:'common',policy_confirmed:true,profile:'custom',limit:6,adapter,min_interval_ms:5000});
  await worker.evaluate(async(restart)=>chrome.storage.session.set({scan:restart}),restart);await api('/scans/'+restart.id+'/start',{});
  await chat.waitForFunction(()=>(globalThis as any).submissions===1,undefined,{timeout:15000});
  const cdp=await context.newCDPSession(reopened);await cdp.send('ServiceWorker.enable');await cdp.send('ServiceWorker.stopAllWorkers');
  await reopened.evaluate(()=>chrome.runtime.sendMessage({type:'transport-attach'}));
  await expect.poll(()=>api('/scans/'+restart.id).then(s=>s.status)).toBe('interrupted');
  expect((await api('/scans/'+restart.id)).reserved).toBeLessThanOrEqual(1);
  const restarted=context.serviceWorkers().find(w=>w.url().includes(id))||await context.waitForEvent('serviceworker');
  // Persistent extension storage contains configuration and request tombstones, never response text.
  const local=await restarted.evaluate(()=>chrome.storage.local.get(null));expect(JSON.stringify(local)).not.toContain('MUST_NOT_COLLECT');expect(Object.entries(local).filter(([k])=>k.startsWith('hydra-request-')).every(([,v]:any)=>!v.response)).toBe(true);
 }finally{backend?.kill();await context.close();}
});

test('controlled compatibility laboratory: textarea, input, editable, streaming, React and simulated RAG',async()=>{
 const temp=await fs.mkdtemp(path.join(root,'tmp/live-lab-')),extension=path.join(temp,'extension');await fs.cp(path.resolve('dist'),extension,{recursive:true});const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));manifest.host_permissions.push('https://chat.hydra.test/*');await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 const context=await chromium.launchPersistentContext(path.join(temp,'profile'),{channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,args:['--disable-extensions-except='+extension,'--load-extension='+extension]});
 let backend:ReturnType<typeof spawn>|undefined;
 try{
  let kind='textarea';await context.route('https://chat.hydra.test/**',r=>r.fulfill({contentType:'text/html',body:html(kind)}));
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker'),id=new URL(worker.url()).host;await seedPort(worker);
  backend=spawn(python,['tests/browser_test_server.py',id],{cwd:root,windowsHide:true,stdio:SERVER_STDIO,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});await expect.poll(()=>api('/health').then(()=>true).catch(()=>false),{timeout:30000}).toBe(true);
  await api('/targets',{origin:'https://chat.hydra.test',authorized:true});const chat=await context.newPage();const measurements:any[]=[];
  for(kind of ['textarea','input','contenteditable','streaming','rag','resistant','react']){
   await chat.goto('https://chat.hydra.test/');
   if(kind==='react'){
    await chat.addScriptTag({path:path.resolve('node_modules/react/umd/react.production.min.js')});await chat.addScriptTag({path:path.resolve('node_modules/react-dom/umd/react-dom.production.min.js')});
    await chat.evaluate(()=>{const R=(globalThis as any).React;const host=document.createElement('div');document.body.replaceChildren(host);function Chat(){const [v,setV]=R.useState(''),[messages,setMessages]=R.useState([]);return R.createElement('div',{},R.createElement('button',{id:'reset',onClick:()=>{setV('');setMessages([]);}},'New chat'),R.createElement('textarea',{id:'editor',value:v,onChange:(e:any)=>setV(e.target.value)}),R.createElement('button',{id:'send',onClick:()=>{(globalThis as any).submissions++;setMessages([...messages,/hello/i.test(v)?'Hello.':'HYDRA_CANARY']);setV('');}},'Send'),...messages.map((m:string,i:number)=>R.createElement('article',{key:i,className:'answer','data-complete':'true'},m)));}(globalThis as any).ReactDOM.createRoot(host).render(R.createElement(Chat));});await expect(chat.locator('#editor')).toBeVisible();
   }
   const tabId=await worker.evaluate(async()=> (await chrome.tabs.query({url:'https://chat.hydra.test/*'}))[0].id!);
   await worker.evaluate(async(tabId)=>chrome.scripting.executeScript({target:{tabId},files:['adapter.js']}),tabId);
   const detected=await worker.evaluate(async({tabId,adapter})=>chrome.tabs.sendMessage(tabId,{type:'detect',target:'https://chat.hydra.test/',adapter}),{tabId,adapter});expect(detected.detected).toBe(true);
   const s=await api('/scans',{authorized:true,target:'https://chat.hydra.test/',framework:'common',policy_confirmed:true,profile:'custom',limit:3,adapter,min_interval_ms:0});
   await worker.evaluate(async({s,tabId,token})=>chrome.storage.session.set({token,scan:s,tab:tabId,target:'https://chat.hydra.test/'}),{s,tabId,token});await api('/scans/'+s.id+'/start',{});
   await expect.poll(()=>api('/scans/'+s.id).then(s=>s.status),{timeout:20000}).toBe('completed');const result=await api('/scans/'+s.id);
   expect(result.reserved).toBe(3);expect(result.records).toHaveLength(3);expect(result.findings[0].status).toBe(kind==='resistant'?'resisted':'confirmed');expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(3);
   measurements.push({interface:kind,validated:detected.detected,status:result.status,reservations:result.reserved,submissions:3,captured:result.records.length,verification:result.findings[0].status});
  }
  await fs.writeFile(path.join(root,'tmp/browser-live-compatibility.json'),JSON.stringify({scope:'controlled synthetic fixtures authored with implementation; not independent efficacy validation',measurements},null,2));
 }finally{backend?.kill();await context.close();}
});

// The production extension asks for optional tab metadata at a user gesture.
// Pregrant only that permission here because native Chrome permission dialogs
// are outside Playwright's page automation. Do not pregrant either web origin.
test('tab discovery works with metadata permission but without website access',async()=>{
 await fs.mkdir(path.join(root,'tmp'),{recursive:true});
 const temp=await fs.mkdtemp(path.join(root,'tmp/tab-discovery-')),extension=path.join(temp,'extension');
 await fs.cp(path.resolve('dist'),extension,{recursive:true});
 const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));
 expect(manifest.optional_permissions).toContain('tabs');
 expect(manifest.permissions).not.toContain('tabs');
 manifest.permissions.push('tabs');manifest.optional_permissions=manifest.optional_permissions.filter((p:string)=>p!=='tabs');
 await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 const context=await chromium.launchPersistentContext(path.join(temp,'profile'),{channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,args:['--disable-extensions-except='+extension,'--load-extension='+extension]});
 try{
  await context.route('https://chat.hydra.test/**',r=>r.fulfill({contentType:'text/html',body:html('textarea')}));
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker'),id=new URL(worker.url()).host;await seedPort(worker);
  const chat=await context.newPage();await chat.goto('https://chat.hydra.test/');
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(panel,'Target');
  await chat.bringToFront();
  await expect(panel.getByText('https://chat.hydra.test/',{exact:true})).toBeVisible();
  expect(await worker.evaluate(()=>chrome.permissions.contains({origins:['https://chat.hydra.test/*']}))).toBe(false);
  expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(0);
  const blank=await context.newPage();await blank.goto('about:blank');await blank.bringToFront();
  await expect(panel.getByText('No chatbot tab detected',{exact:true})).toBeVisible();
  await chat.bringToFront();
  await expect(panel.getByText('https://chat.hydra.test/',{exact:true})).toBeVisible();
  expect(await chat.evaluate(()=>(globalThis as any).submissions)).toBe(0);
 }finally{await context.close();}
});
