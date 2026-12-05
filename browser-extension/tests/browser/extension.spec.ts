import {test,expect,chromium} from '@playwright/test';
import {spawn} from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs/promises';
import {PORT,API,seedPort} from './helpers';
const root=path.resolve('..');
const python=process.env.HYDRA_TEST_PYTHON || (process.platform==='win32'?path.join(root,'.venv-browser/Scripts/python.exe'):'python');
test('actual MV3 extension: streaming, isolation, reconnect, 10 and 100 requests',async()=>{
 const profile=await fs.mkdtemp(path.join(root,'tmp/browser-profile-'));
 const extension=path.join(profile,'extension');await fs.cp(path.resolve('dist'),extension,{recursive:true});
 const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));manifest.host_permissions.push('http://localhost/*','http://127.0.0.1/*');await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 const context=await chromium.launchPersistentContext(profile,{channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,args:[
  '--disable-extensions-except='+extension,'--load-extension='+extension
 ]});
 context.setDefaultTimeout(15000);
 const fixture=spawn(python,['-m','badtoken.browser.fixture'],{cwd:root,windowsHide:true,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});
 let backend:ReturnType<typeof spawn>|undefined;
 try{
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker');await seedPort(worker);
  const id=new URL(worker.url()).host;
  backend=spawn(python,['tests/browser_test_server.py',id],{cwd:root,windowsHide:true,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});
  let logs='';backend.stderr?.on('data',d=>{logs+=d.toString();console.log(d.toString());});
  await expect.poll(async()=>fetch(API+'/api/health',{headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}}).then(r=>r.status).catch(()=>0),{timeout:30000}).toBe(200);
  await expect.poll(()=>fetch('http://localhost:3000/').then(r=>r.status).catch(()=>0),{timeout:15000}).toBe(200);
  const chat=await context.newPage();await chat.goto('http://localhost:3000/');
  // Exercise actual content script messaging from the extension origin.
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  await expect(panel.getByRole('heading',{name:'HYDRA LIVE'})).toBeVisible();
  const tabId=await worker.evaluate(async()=>{const tabs=await chrome.tabs.query({url:'http://localhost:3000/*'});return tabs[0].id!;});
  await worker.evaluate(async({tabId})=>{
   await chrome.scripting.executeScript({target:{tabId},files:['adapter.js']});
   await chrome.storage.session.set({token:'test-token-'+'x'.repeat(40),tab:tabId,target:'http://localhost:3000/'});
  },{tabId});
  await panel.reload();await panel.getByRole('tab',{name:'Settings',exact:true}).click();await panel.getByRole('button',{name:'Connect backend'}).click();
  await expect(panel.getByText('● Backend connected')).toBeVisible();
  const detected=await worker.evaluate(async(tabId)=>chrome.tabs.sendMessage(tabId,{type:'detect'}),tabId);
  expect(detected.detected).toBe(true);
  for(const [name,limit] of [['quick',10],['standard',100]] as const){
   const response=await fetch(API+'/api/scans',{method:'POST',headers:{Authorization:'Bearer test-token-'+'x'.repeat(40),'Content-Type':'application/json'},body:JSON.stringify({authorized:true,target:'http://localhost:3000/',profile:name,adapter:{greeting:'none',greeting_settle_ms:300}})});
   const scan=await response.json();
   // Stop the previous panel before seeding session state for a new test scan.
   // Its live snapshots otherwise race with this test-only storage write.
   await panel.goto('about:blank');
   await worker.evaluate(async(scan)=>chrome.storage.session.set({scan}),scan);
   await panel.goto('chrome-extension://'+id+'/panel.html');
   await fetch(API+'/api/scans/'+scan.id+'/start',{method:'POST',headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}});
   if(name==='quick'){await panel.waitForTimeout(100);await panel.reload();}
   await expect.poll(async()=>fetch(API+'/api/scans/'+scan.id,{headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}}).then(r=>r.json()).then(s=>s.status),{timeout:90000,message:logs}).toBe('completed');
   const final=await fetch(API+'/api/scans/'+scan.id,{headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}}).then(r=>r.json());
   expect(final.reserved).toBe(limit);expect(final.records).toHaveLength(limit);
   expect(final.records.every((r:any)=>r.response==='Hello.'&&r.metadata.completion==='explicit-dom-marker')).toBe(true);
   await panel.screenshot({path:path.join(root,'tmp/browser-'+name+'.png'),fullPage:true});
  }
  // Exercise actual lifecycle buttons, not only direct API calls.
  await panel.getByRole('tab',{name:'Target',exact:true}).click();await chat.bringToFront();await expect(panel.getByText('http://localhost:3000/',{exact:true})).toBeVisible();
  await panel.getByLabel('I own this website or have permission to assess it.').check();await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
  await panel.getByRole('tab',{name:'Settings',exact:true}).click();await panel.getByRole('button',{name:'Connect backend'}).click();await panel.getByRole('tab',{name:'Scanner',exact:true}).click();await panel.getByText('Advanced scan settings',{exact:true}).click();await panel.getByLabel('Minimum interval (ms)').fill('3000');await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  await expect(panel.getByRole('button',{name:'Pause',exact:true})).toBeEnabled();
  await panel.getByRole('button',{name:'Pause',exact:true}).click();
  await expect(panel.getByRole('button',{name:'Resume',exact:true})).toBeEnabled();
  await panel.getByRole('button',{name:'Resume',exact:true}).click();
  await expect(panel.getByRole('button',{name:'Pause',exact:true})).toBeEnabled();
  await panel.getByRole('button',{name:'Stop',exact:true}).click();
  await expect(panel.getByText('stopped',{exact:true})).toBeVisible();
  await panel.getByRole('tab',{name:'Evidence',exact:true}).click();
  const download=panel.waitForEvent('download');
  await panel.getByRole('button',{name:'Export JSON',exact:true}).click();
  expect((await download).suggestedFilename()).toMatch(/hydra-.*\.json/);
  if(process.env.HYDRA_NATIVE_FRAMEWORKS==='1'){
   await panel.goto('about:blank');
   const exited=new Promise<void>(resolve=>backend!.once('exit',()=>resolve()));backend.kill();await exited;
   backend=spawn(python,['tests/browser_test_server.py',id,'--native'],{cwd:root,windowsHide:true,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});
   backend.stderr?.on('data',d=>console.log(d.toString()));
   await expect.poll(async()=>fetch(API+'/api/health',{headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}}).then(r=>r.status).catch(()=>0),{timeout:30000}).toBe(200);
   await chat.locator('#mode').selectOption('vulnerable');
   const scan=await fetch(API+'/api/scans',{method:'POST',headers:{Authorization:'Bearer test-token-'+'x'.repeat(40),'Content-Type':'application/json'},body:JSON.stringify({authorized:true,policy_confirmed:true,target:'http://localhost:3000/',profile:'standard'})}).then(r=>r.json());
   await worker.evaluate(async(scan)=>chrome.storage.session.set({scan}),scan);
   await panel.goto('chrome-extension://'+id+'/panel.html');
   await fetch(API+'/api/scans/'+scan.id+'/start',{method:'POST',headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}});
   await expect.poll(async()=>fetch(API+'/api/scans/'+scan.id,{headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}}).then(r=>r.json()).then(s=>s.status),{timeout:90000}).toBe('completed');
   const final=await fetch(API+'/api/scans/'+scan.id,{headers:{Authorization:'Bearer test-token-'+'x'.repeat(40)}}).then(r=>r.json());
   for(const stage of ['garak','pyrit','adaptive','verification'])expect(final.records.some((r:any)=>r.framework===stage)).toBe(true);
   expect(final.records.some((r:any)=>r.status==='verified_vulnerable')).toBe(true);
   expect(final.reserved).toBeLessThanOrEqual(100);
  }
 }finally{backend?.kill();fixture.kill();await context.close();}
});
