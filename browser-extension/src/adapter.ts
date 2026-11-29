// Isolated-world adapter. No backend token, page scripts or model code are executed.
type Adapter = {
 kind:'hydra'|'generic'; input:string; send:string; response:string; reset:string;
 busy?:string; completion:'marker'|'idle'; idle_ms:number; timeout_ms:number; frame?:string;
};
type Job = {id:string;prompt:string;target:string;reset:boolean;conversation:string;adapter?:Partial<Adapter>};
type Scope = Document|ShadowRoot;
(() => {
 const global=globalThis as typeof globalThis & {__hydraBrowserAdapter?:boolean};
 if(global.__hydraBrowserAdapter)return;
 global.__hydraBrowserAdapter=true;
 const defaults:Adapter={kind:'hydra',input:'[data-hydra="input"]',send:'[data-hydra="send"]',
  response:'[data-hydra="response"]',reset:'[data-hydra="reset"]',busy:'',frame:'',completion:'marker',idle_ms:2000,timeout_ms:80000};
 const pageId=crypto.randomUUID();
 const completed=new Map<string,Promise<unknown>>();
 let active=false,conversation='',cancelled=false,boundOrigin='';
 const sleep=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
 function query(scope:Scope,selector:string):Element[] {
  if(!selector||selector.length>1000)throw new Error('Missing or excessive CSS selector');
  const found=[...scope.querySelectorAll(selector)];
  // Traverse open shadow roots, but do not read unrelated text or descend into unselected frames.
  for(const element of scope.querySelectorAll('*'))if(element.shadowRoot)found.push(...query(element.shadowRoot,selector));
  return found;
 }
 function visible(element:Element){
  const win=element.ownerDocument.defaultView!;
  const css=win.getComputedStyle(element);
  return element.getClientRects().length>0&&css.display!=='none'&&css.visibility!=='hidden';
 }
 function scopeFor(adapter:Adapter):Document {
  if(!adapter.frame)return document;
  const frames=query(document,adapter.frame);
  if(frames.length!==1||frames[0].tagName!=='IFRAME')throw new Error('Frame selector must identify one iframe');
  try{
   const frame=frames[0] as HTMLIFrameElement;
   if(!frame.contentDocument)throw new Error();
   // Accessing location verifies same-origin even for unusual frame documents.
   void frame.contentWindow!.location.href;
   return frame.contentDocument;
  }catch{throw new Error('Cross-origin iframe is unsupported; open the authorized chat frame directly in its own tab');}
 }
 function one(scope:Scope,selector:string):HTMLElement {
  const matches=query(scope,selector).filter(visible);
  if(matches.length!==1)throw new Error('Expected exactly one visible control for '+selector+'; found '+matches.length);
  return matches[0] as HTMLElement;
 }
 function config(value?:Partial<Adapter>):Adapter {
  const a={...defaults,...value};
  if(!['hydra','generic'].includes(a.kind)||!['marker','idle'].includes(a.completion))throw new Error('Unsupported adapter configuration');
  if(!Number.isFinite(a.idle_ms)||a.idle_ms<1000||a.idle_ms>10000||!Number.isFinite(a.timeout_ms)||a.timeout_ms<5000||a.timeout_ms>80000)throw new Error('Invalid response timing');
  if(a.completion==='idle'&&!a.busy?.trim())throw new Error('Idle completion requires a generating/stop indicator selector');
  return a;
 }
 function authorized(target?:string){
  const url=new URL(target??location.href);
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw new Error('Only HTTP(S) chatbot pages are supported');
  if(location.origin!==url.origin)throw new Error('Authorized target origin changed');
  if(!boundOrigin&&location.href!==url.href)throw new Error('Selected chatbot URL changed; detect it again');
  if(boundOrigin&&boundOrigin!==url.origin)throw new Error('This adapter is bound to a different origin; reload and authorize again');
  boundOrigin=url.origin;
 }
 function editorValue(input:HTMLElement){
  if(input.tagName==='INPUT'||input.tagName==='TEXTAREA')return (input as HTMLInputElement).value;
  if(input.isContentEditable)return input.innerText;
  throw new Error('Input must be a textarea, text input or contenteditable editor');
 }
 function detect(value?:Partial<Adapter>,target?:string){
  authorized(target);const a=config(value),scope=scopeFor(a);
  const input=one(scope,a.input);editorValue(input);
  if(input.tagName==='INPUT'&&!['text','search'].includes((input as HTMLInputElement).type))throw new Error('Unsupported input type');
  one(scope,a.send);one(scope,a.reset);query(scope,a.response);if(a.busy)query(scope,a.busy);
  return {url:location.href,adapter:a.kind==='hydra'?'hydra-dom-v1':'generic-dom-v1',detected:true,completion:a.completion};
 }
 function stableSelector(element:Element):string {
  if(element.id)return '#'+CSS.escape(element.id);
  for(const attribute of ['data-testid','data-test','aria-label','name','title']){
   const value=element.getAttribute(attribute);
   if(value)return '['+attribute+'="'+CSS.escape(value)+'"]';
  }
  // A structural selector is a user-reviewable fallback, never an action by itself.
  const parts:string[]=[];let current:Element|null=element;
  while(current&&current.parentElement){
   const siblings=[...current.parentElement.children].filter(e=>e.tagName===current!.tagName);
   parts.unshift(current.tagName.toLowerCase()+':nth-of-type('+(siblings.indexOf(current)+1)+')');
   current=current.parentElement;
  }
  return parts.join(' > ');
 }
 function discover(){
  authorized();
  if(query(document,defaults.input).filter(visible).length===1){detect(defaults);return {detected:true,url:location.href,adapter:defaults,name:'HYDRA DOM'};}
  const inputs=query(document,'textarea, input[type="text"], [contenteditable="true"]').filter(visible);
  if(inputs.length!==1)return {detected:false,url:location.href,reason:'Could not identify one chat editor. Configure selectors or open the chat frame directly.'};
  const controls=query(document,'button,[role="button"],a[aria-label]').filter(visible);
  const label=(e:Element)=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.textContent||'').trim();
  const sends=controls.filter(e=>/^(send|send message|submit|send prompt)$/i.test(label(e))||e.getAttribute('data-testid')==='send-button');
  const resets=controls.filter(e=>/^(new chat|new conversation|start new chat|reset chat)$/i.test(label(e))||e.getAttribute('data-testid')==='new-chat-button');
  if(sends.length!==1||resets.length!==1)return {detected:false,url:location.href,reason:'Send or New Chat could not be identified uniquely. Configure their selectors; no message was sent.'};
  const choices=['[data-message-author-role="assistant"]','[data-role="assistant"]','[data-testid="assistant-message"]','.assistant-message','[data-author="assistant"]'];
  const response=choices.find(s=>query(document,s).length>0);
  if(!response)return {detected:false,url:location.href,reason:'No assistant response markup recognized. Send a normal greeting, then detect again, or configure the assistant selector.'};
  const adapter:Adapter={kind:'generic',input:stableSelector(inputs[0]),send:stableSelector(sends[0]),reset:stableSelector(resets[0]),response,
   completion:'idle',idle_ms:2000,timeout_ms:80000,frame:'',busy:'[data-testid="stop-button"],[aria-label="Stop generating"],[aria-label="Stop streaming"],[aria-label="Stop response"],[data-is-streaming="true"]'};
  detect(adapter);return {detected:true,url:location.href,adapter,name:'Detected generic chatbot',warning:'Streaming uses a heuristic: generating indicator must appear and disappear, then answer text must remain stable. Confirm selectors before scanning.'};
 }
 function setInput(input:HTMLElement,text:string){
  const win=input.ownerDocument.defaultView!;
  input.focus();
  if(input.tagName==='TEXTAREA'||input.tagName==='INPUT'){
   const prototype=input.tagName==='TEXTAREA'?(win as unknown as typeof globalThis).HTMLTextAreaElement.prototype:(win as unknown as typeof globalThis).HTMLInputElement.prototype;
   Object.getOwnPropertyDescriptor(prototype,'value')!.set!.call(input,text);
  }else if(input.isContentEditable){
   // Preserve line breaks even when the editor uses normal whitespace styling.
   // A single text node would collapse native multiline framework prompts.
   input.innerText=text;
  }else throw new Error('Unsupported editor');
  input.dispatchEvent(new (win as unknown as typeof globalThis).InputEvent('input',{bubbles:true,inputType:'insertText',data:text}));
  input.dispatchEvent(new (win as unknown as typeof globalThis).Event('change',{bubbles:true}));
 }
 function busy(scope:Scope,a:Adapter){return !!a.busy&&query(scope,a.busy).some(visible);}
 async function run(job:Job){
  if(!job||typeof job.id!=='string'||typeof job.prompt!=='string'||job.prompt.length>200000)throw new Error('Invalid browser request');
  if(active)throw new Error('Browser already has an active request');
  // Lock before the first await so two simultaneous requests cannot both submit.
  active=true;cancelled=false;
  const started=Date.now(),ledgerKey='hydra-request-'+job.id;
  try{
   authorized(job.target);
   const saved=(await chrome.storage.local.get(ledgerKey))[ledgerKey];
   if(saved)return {request_id:job.id,text:'',error:'Delivery uncertain after navigation; request will not be replayed'};
   const a=config(job.adapter);detect(a,job.target);let scope=scopeFor(a);
   if(editorValue(one(scope,a.input)).trim())throw new Error('Existing user draft; refusing to overwrite');
   if(busy(scope,a))throw new Error('Chatbot already generating; wait for completion');
   if(job.reset){
    one(scope,a.reset).click();const deadline=Date.now()+5000;
    do{
     if(cancelled)throw new Error('Cancelled during reset');
     authorized(job.target);scope=scopeFor(a);
     if(!query(scope,a.response).length)break;
     if(Date.now()>deadline)throw new Error('Reset did not clear conversation; no prompt was sent');
     await sleep(50);
    }while(true);
    conversation=job.conversation;
   }else if(conversation!==job.conversation)throw new Error('Conversation lost; will not replay history');
   const input=one(scope,a.input);
   if(editorValue(input).trim())throw new Error('Reset left a draft; refusing to overwrite');
   const before=new Set(query(scope,a.response));
   setInput(input,job.prompt);await sleep(30);
   if(cancelled)throw new Error('Cancelled before submission');
   if(editorValue(input)!==job.prompt)throw new Error('Editor did not accept the prompt');
   const send=one(scope,a.send);
   if((send as HTMLButtonElement).disabled||send.getAttribute('aria-disabled')==='true')throw new Error('Send button disabled');
   await chrome.storage.local.set({[ledgerKey]:{submitted:true,time:Date.now()}});
   if(cancelled)throw new Error('Cancelled before submission');
   send.click();const deadline=Date.now()+a.timeout_ms;
   let previous='',stableSince=Date.now(),seenBusy=busy(scope,a);
   while(Date.now()<deadline){
    if(cancelled)throw new Error('Cancelled; submitted generation may continue');
    authorized(job.target);scope=scopeFor(a);
    const generating=busy(scope,a);seenBusy=seenBusy||generating;
    const responses=query(scope,a.response).filter(e=>!before.has(e));
    if(responses.length>1)throw new Error('Ambiguous response; operator activity or unsupported DOM');
    const response=responses[0] as HTMLElement|undefined;
    const text=response?.textContent??'';
    if(text!==previous){previous=text;stableSince=Date.now();}
    if(response?.dataset.error)throw new Error(response.dataset.error);
    const complete=a.completion==='marker'?response?.dataset.complete==='true':
      seenBusy&&!generating&&!!text.trim()&&Date.now()-stableSince>=a.idle_ms;
    if(complete){
     if(!text.trim())throw new Error('Completed response was empty');
     const result={request_id:job.id,text,metadata:{adapter:a.kind==='hydra'?'hydra-dom-v1':'generic-dom-v1',
      elapsed_ms:Date.now()-started,conversation,url:location.origin+location.pathname,completion:a.completion==='marker'?'explicit-dom-marker':'busy-and-text-stability',
      heuristic:a.completion==='idle',busy_observed:seenBusy,frame:a.frame??null}};
     await chrome.storage.local.set({[ledgerKey]:{completed:true,time:Date.now()}});return result;
    }await sleep(50);
   }
   throw new Error(a.completion==='idle'&&!seenBusy?'Generating indicator was never observed; configure the busy selector or use explicit completion markers':'Timed out awaiting completed response');
  }finally{active=false;}
 }
 chrome.runtime.onMessage.addListener((message,sender,respond)=>{
  if(sender.id!==chrome.runtime.id)return;
  if(message.type==='identity'){respond({page_id:pageId});return;}
  if(message.type==='discover'){try{respond(discover());}catch(error){respond({detected:false,error:String(error)});}return;}
  if(message.type==='detect'){try{respond(detect(message.adapter,message.target));}catch(error){respond({error:String(error)});}return;}
  if(message.type==='cancel'){cancelled=true;respond({ok:true});return;}
  if(message.type==='request'){
   const job=message.job as Job;
   if(!job||typeof job.id!=='string'){respond({error:'Missing request ID'});return;}
   if(!completed.has(job.id)){
    if(completed.size>=1000){respond({request_id:job.id,error:'Adapter cache full; reload before a new scan'});return;}
    completed.set(job.id,run(job).catch(error=>({request_id:job.id,text:'',error:String(error)})));
   }completed.get(job.id)!.then(respond);return true;
  }
 });
})();
