// Optional Windows acceptance check. Load the registered build as-is in a fresh
// browser profile. Do not visit a website, start an assessment or print secrets.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {chromium,expect} from '@playwright/test';

const dist=path.resolve(process.argv[2]||'dist');
const parent=path.resolve('../tmp');
await fs.mkdir(parent,{recursive:true});
const profile=await fs.mkdtemp(path.join(parent,'native-check-'));
const options={channel:process.env.HYDRA_BROWSER_CHANNEL||'msedge',headless:true,
 args:['--disable-extensions-except='+dist,'--load-extension='+dist]};
async function check(){
 const context=await chromium.launchPersistentContext(profile,options);
 try{
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker',{timeout:15000});
  const id=new URL(worker.url()).host;
  console.log('Checking extension',id);
  const open=async()=>{
   const page=await context.newPage();
   await page.goto('chrome-extension://'+id+'/panel.html');
   await expect(page.getByText('● Backend connected')).toBeVisible({timeout:30000});
   return page;
  };
  const first=await open();
  const port=await worker.evaluate(async()=>{
   const session=await chrome.storage.session.get(['token','managed','scan']);
   const local=await chrome.storage.local.get(null);
   if(!session.managed||!session.token||session.scan||JSON.stringify(local).includes(session.token))
    throw new Error('Unexpected session or stored credentials');
   const port=local.connection.port;
   const response=await fetch('http://127.0.0.1:'+port+'/api/health',{headers:{Authorization:'Bearer '+session.token}});
   if(!response.ok||(await response.json()).active_scan!==null)throw new Error('Backend is not idle');
   return port;
  });
  assert.ok([8766,8767,8768,8769].includes(port));
  await first.close();
  await open();
  assert.equal(await worker.evaluate(async()=>(await chrome.storage.local.get('connection')).connection.port),port);
  assert.equal(await worker.evaluate(async()=>!!(await chrome.storage.session.get('scan')).scan),false);
  console.log('Connected automatically, reopened on the same port, no scan started.');
  return port;
 }finally{await context.close();}
}
for(let boot=0;boot<2;boot++){
 const port=await check();
 await expect.poll(()=>fetch('http://127.0.0.1:'+port+'/api/health',{signal:AbortSignal.timeout(800)})
  .then(()=>true,()=>false),{timeout:15000}).toBe(false);
 console.log('Backend stopped on browser exit.');
}
