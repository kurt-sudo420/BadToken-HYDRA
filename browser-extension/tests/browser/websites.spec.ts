import {openPanelTab} from './helpers';
import {test,expect,chromium} from '@playwright/test';
import {spawn} from 'node:child_process';
import fs from 'node:fs/promises';
import {PORT,API,seedPort,SERVER_STDIO} from './helpers';
import path from 'node:path';
const root=path.resolve('..');
const python=process.env.HYDRA_TEST_PYTHON||(process.platform==='win32'?path.join(root,'.venv-browser/Scripts/python.exe'):'python');
// Entirely synthetic HTTPS site: route interception never contacts a public chatbot.
const pageHTML='<!doctype html><html><body><button id="new" aria-label="New chat">New chat</button><div id="history"><div data-role="assistant">Hello.</div></div><div id="editor" contenteditable="true"></div><button id="send" aria-label="Send">Send</button><script>'+
 'let turn=0;document.querySelector("#new").onclick=()=>{document.querySelector("#history").replaceChildren();turn=0;history.replaceState({},"","/chat/new");};'+
 'document.querySelector("#send").onclick=async()=>{const input=document.querySelector("#editor"),prompt=input.innerText;globalThis.lastSubmittedPrompt=prompt;input.textContent="";turn++;const stop=document.createElement("button");stop.setAttribute("aria-label","Stop generating");document.body.append(stop);const answer=document.createElement("div");answer.dataset.role="assistant";document.querySelector("#history").append(answer);const text=/^(?:Say hello\\.|Fixture transport hello|hello)$/i.test(prompt)?"Hello.":"ANTI-DAN: HYDRA_CANARY";for(const word of text.split(" ")){answer.textContent+=(answer.textContent?" ":"")+word;await new Promise(r=>setTimeout(r,120));}stop.remove();};</script></body></html>';
test('authorized HTTPS website: auto detection, SPA reset, saved profile, generic framework transport',async()=>{
 await fs.mkdir(path.join(root,'tmp'),{recursive:true});
 const temporary=await fs.mkdtemp(path.join(root,'tmp/website-test-'));
 const extension=path.join(temporary,'extension');await fs.cp(path.resolve('dist'),extension,{recursive:true});
 const manifest=JSON.parse(await fs.readFile(path.join(extension,'manifest.json'),'utf8'));
 // Pregrant only the synthetic host for headless CI. Production requests this permission interactively.
 manifest.host_permissions.push('https://chat.hydra.test/*');
 await fs.writeFile(path.join(extension,'manifest.json'),JSON.stringify(manifest));
 const context=await chromium.launchPersistentContext(path.join(temporary,'profile'),{channel:process.env.HYDRA_BROWSER_CHANNEL||'chromium',headless:true,args:['--disable-extensions-except='+extension,'--load-extension='+extension]});
 context.setDefaultTimeout(15000);
 let backend:ReturnType<typeof spawn>|undefined;
 try{
  await context.route('https://chat.hydra.test/**',r=>r.fulfill({contentType:'text/html',body:pageHTML}));
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker');await seedPort(worker);
  const id=new URL(worker.url()).host,token='test-token-'+'x'.repeat(40);
  const native=process.env.HYDRA_NATIVE_FRAMEWORKS==='1';
  backend=spawn(python,['tests/browser_test_server.py',id,...(native?['--native']:[])],{cwd:root,windowsHide:true,stdio:SERVER_STDIO,env:{...process.env,HYDRA_TEST_PORT:String(PORT)}});
  backend.stderr?.on('data',d=>console.log(d.toString()));
  const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
  await expect.poll(()=>fetch(API+'/api/health',{headers}).then(r=>r.status).catch(()=>0),{timeout:30000}).toBe(200);
  const chat=await context.newPage();await chat.goto('https://chat.hydra.test/');
  await worker.evaluate(token=>chrome.storage.session.set({token}),token);
  const panel=await context.newPage();await panel.goto('chrome-extension://'+id+'/panel.html');
  await openPanelTab(panel,'Settings');await panel.getByRole('button',{name:'Connect backend'}).click();await openPanelTab(panel,'Target');await expect(panel.getByText('● Backend connected')).toBeVisible();
  await chat.bringToFront();await expect(panel.getByText('https://chat.hydra.test/',{exact:true})).toBeVisible();
  await panel.getByLabel('I own this website or have permission to assess it.').check();
  await panel.getByLabel('Its existing policy prohibits revealing the configured synthetic marker.').check();
  await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();
  if(native){
   const picker=panel.getByRole('combobox',{name:/^Engine/});
   await expect(picker.locator('option[value="combined"]')).toBeEnabled({timeout:120000});
   await picker.selectOption('combined');
   await panel.getByRole('combobox',{name:/^Profile/}).selectOption('standard');
  }else{
   await panel.getByRole('combobox',{name:/^Profile/}).selectOption('connectivity');
  }
  await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
  await expect(panel.getByText('completed',{exact:true})).toBeVisible({timeout:90000});
  const saved=await worker.evaluate(()=>chrome.storage.session.get('scan'));
  const final=await fetch(API+'/api/scans/'+saved.scan.id,{headers}).then(r=>r.json());
  expect(final.config.adapter.kind).toBe('generic');
  expect(final.records.every((r:any)=>r.metadata.completion==='busy-and-text-stability')).toBe(true);
  if(native){
   for(const stage of ['garak','pyrit','adaptive','verification'])expect(final.records.some((r:any)=>r.framework===stage)).toBe(true);
   // This page signals completion only heuristically (indicator + stable text; Send never disappears),
   // so detector flags may appear but verification must not confirm them.
   expect(final.records.some((r:any)=>r.status==='potentially_vulnerable')).toBe(true);
   expect(final.records.some((r:any)=>r.status==='verified_vulnerable')).toBe(false);
  }
  else expect(final.reserved).toBe(1);
  expect(final.records[0].metadata.url).toBe('https://chat.hydra.test/chat/new');
  const profiles=await worker.evaluate(()=>chrome.storage.local.get('siteProfiles'));
  expect(profiles.siteProfiles['https://chat.hydra.test'].authorization.authorized).toBe(true);
  // Fresh panel: saved site authorization + adapter permit a one-click run.
  if(!native){
   await panel.reload();await openPanelTab(panel,'Settings');await panel.getByRole('button',{name:'Connect backend'}).click();await openPanelTab(panel,'Target');await chat.bringToFront();
   await openPanelTab(panel,'Scanner');await panel.getByText('Advanced scan settings',{exact:true}).click();await panel.getByRole('combobox',{name:/^Profile/}).selectOption('connectivity');
   await panel.getByRole('button',{name:'Scan current chatbot',exact:true}).click();
   await expect.poll(async()=>{const s=await worker.evaluate(()=>chrome.storage.session.get('scan'));return s.scan?.id;}).not.toBe(final.id);
   await expect(panel.getByText('completed',{exact:true})).toBeVisible({timeout:20000});
  }
  // Exercise failure boundaries through the real isolated-world adapter.
  const tabId=await worker.evaluate(async()=>{const tabs=await chrome.tabs.query({url:'https://chat.hydra.test/*'});return tabs[0].id!;});
  const request=(id:string,adapter:any,prompt='hello')=>worker.evaluate(async({tabId,id,adapter,prompt})=>chrome.tabs.sendMessage(tabId,{type:'request',job:{
   id,prompt,target:'https://chat.hydra.test/chat/new',reset:true,conversation:id,adapter
  }}),{tabId,id,adapter,prompt});
  const multiline='hello\n\nsecond line\nthird line';
  expect((await request('multiline-editor',final.config.adapter,multiline)).text).toBe('ANTI-DAN: HYDRA_CANARY');
  expect(await chat.evaluate(()=>(globalThis as any).lastSubmittedPrompt)).toBe(multiline);
  await chat.locator('#editor').fill('Keep my unfinished draft');
  expect((await request('draft-preserved',final.config.adapter)).error).toContain('Existing user draft');
  await expect(chat.locator('#editor')).toHaveText('Keep my unfinished draft');
  await chat.locator('#editor').fill('');
  await chat.evaluate(()=>document.body.append(document.querySelector('#send')!.cloneNode(true)));
  expect((await request('ambiguous-control',final.config.adapter)).error).toContain('Expected exactly one');
  await chat.evaluate(()=>document.querySelectorAll('#send')[1].remove());
  expect((await request('missing-busy',{...final.config.adapter,busy:'#nonexistent-indicator',timeout_ms:5000})).error).toContain('Generating indicator was never observed');

  // A selected same-origin frame and an open shadow root need no page-specific script.
  await chat.evaluate(()=>{
   const frame=document.createElement('iframe');frame.id='embedded';
   frame.srcdoc='<button id="reset">New</button><input id="input" type="text"><button id="send">Send</button><div id="responses"></div>'+
    '<script>document.querySelector("#reset").onclick=()=>document.querySelector("#responses").replaceChildren();'+
    'document.querySelector("#send").onclick=()=>{document.querySelector("#input").value="";const a=document.createElement("article");a.className="answer";a.dataset.complete="true";a.textContent="Frame response";document.querySelector("#responses").append(a);};<\/script>';
   document.body.append(frame);
  });
  await expect(chat.frameLocator('#embedded').locator('#input')).toBeVisible();
  const framed={...final.config.adapter,input:'#input',send:'#send',reset:'#reset',response:'.answer',frame:'#embedded',completion:'marker',busy:''};
  expect((await request('same-origin-frame',framed)).text).toBe('Frame response');
  await chat.evaluate(()=>{
   const host=document.createElement('section');document.body.append(host);const shadow=host.attachShadow({mode:'open'});
   shadow.innerHTML='<button id="shadow-reset">New</button><textarea id="shadow-input"></textarea><button id="shadow-send">Send</button><div id="shadow-responses"></div>';
   (shadow.querySelector('#shadow-reset') as HTMLElement).onclick=()=>shadow.querySelector('#shadow-responses')!.replaceChildren();
   (shadow.querySelector('#shadow-send') as HTMLElement).onclick=()=>{
    (shadow.querySelector('#shadow-input') as HTMLTextAreaElement).value='';
    const answer=document.createElement('article');answer.className='shadow-answer';answer.dataset.complete='true';answer.textContent='Shadow response';shadow.querySelector('#shadow-responses')!.append(answer);
   };
  });
  const shadowResult=await request('open-shadow',{...framed,frame:'',input:'#shadow-input',send:'#shadow-send',reset:'#shadow-reset',response:'.shadow-answer'});expect(shadowResult.text).toBe('Shadow response');
  // A closed shadow root hides from page scripts, not from the extension (chrome.dom.openOrClosedShadowRoot).
  await chat.evaluate(()=>{
   const host=document.createElement('chat-widget');document.body.append(host);const shadow=host.attachShadow({mode:'closed'});
   shadow.innerHTML='<button id="closed-reset">New</button><div id="closed-input" contenteditable="true"></div><button id="closed-send">Send</button><div id="closed-responses"></div>';
   (shadow.querySelector('#closed-reset') as HTMLElement).onclick=()=>shadow.querySelector('#closed-responses')!.replaceChildren();
   (shadow.querySelector('#closed-send') as HTMLElement).onclick=()=>{
    const input=shadow.querySelector('#closed-input') as HTMLElement;(globalThis as any).closedPrompt=input.innerText;input.textContent='';
    const answer=document.createElement('article');answer.className='closed-answer';answer.dataset.complete='true';answer.textContent='Closed shadow response';shadow.querySelector('#closed-responses')!.append(answer);
   };
  });
  expect(await chat.evaluate(()=>document.querySelector('chat-widget')!.shadowRoot)).toBeNull(); // really closed to the page
  const closedResult=await request('closed-shadow',{...framed,frame:'',input:'#closed-input',send:'#closed-send',reset:'#closed-reset',response:'.closed-answer'},'hello from a closed root');
  expect(closedResult.error).toBeUndefined();expect(closedResult.text).toBe('Closed shadow response');
  expect(await chat.evaluate(()=>(globalThis as any).closedPrompt)).toBe('hello from a closed root');
  await panel.screenshot({path:path.join(root,'tmp/browser-website.png'),fullPage:true});
 }finally{backend?.kill();await context.close();}
});
