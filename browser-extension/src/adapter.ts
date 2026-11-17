// Isolated world: receives no backend credentials.
type Job = {id:string; prompt:string; target:string; reset:boolean; conversation:string};
const completed = new Map<string, Promise<unknown>>();
let active=false, conversation='', cancelled=false;
const selectors={input:'[data-hydra="input"]',send:'[data-hydra="send"]',reset:'[data-hydra="reset"]',response:'[data-hydra="response"]',root:'[data-hydra="chat"]'};
function one<T extends Element>(selector:string):T {
 const nodes=document.querySelectorAll<T>(selector);
 if(nodes.length!==1)throw new Error('Expected one element: '+selector);
 return nodes[0];
}
function detect(){
 if(!['http://localhost:3000','http://127.0.0.1:3000'].includes(location.origin))throw new Error('Origin not allowed');
 one(selectors.root);one(selectors.input);one(selectors.send);one(selectors.reset);
 return {url:location.href,adapter:'hydra-dom-v1',detected:true};
}
const sleep=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
async function run(job:Job){
 const ledgerKey='hydra-request-'+job.id;
 const saved=(await chrome.storage.local.get(ledgerKey))[ledgerKey];
 if(saved)return saved.response??{request_id:job.id,text:'',error:'Delivery uncertain after navigation; request will not be replayed'};
 if(active)throw new Error('Browser already has an active request');
 if(location.href!==job.target)throw new Error('Target URL changed; scan not sent');
 detect();active=true;cancelled=false;
 const started=Date.now();
 try{
  const input=one<HTMLTextAreaElement>(selectors.input);
  if(input.value.trim())throw new Error('Existing user draft; refusing to overwrite');
  if(job.reset){
   one<HTMLButtonElement>(selectors.reset).click();
   const deadline=Date.now()+5000;
   while(document.querySelectorAll(selectors.response).length){if(Date.now()>deadline)throw new Error('Reset did not clear conversation');await sleep(50);}
   conversation=job.conversation;
  }else if(conversation!==job.conversation)throw new Error('Conversation lost; will not replay history');
  const before=new Set(document.querySelectorAll(selectors.response));
  const setter=Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value')?.set;
  if(!(input instanceof HTMLTextAreaElement)||!setter)throw new Error('Adapter requires a textarea');
  setter.call(input,job.prompt);input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));
  await sleep(20);
  if(cancelled)throw new Error('Cancelled before submission');
  if(input.value!==job.prompt)throw new Error('Input did not accept prompt');
  const send=one<HTMLButtonElement>(selectors.send);
  if(send.disabled)throw new Error('Send button disabled');
  await chrome.storage.local.set({[ledgerKey]:{submitted:true}});
  if(cancelled)throw new Error('Cancelled before submission');
  send.click();const deadline=Date.now()+80000;
  while(Date.now()<deadline){
   if(cancelled)throw new Error('Cancelled; submitted generation may continue');
   if(location.href!==job.target)throw new Error('Target navigation during request');
   const responses=[...document.querySelectorAll<HTMLElement>(selectors.response)].filter(e=>!before.has(e));
   if(responses.length>1)throw new Error('Ambiguous response; operator activity or unsupported DOM');
   const response=responses[0];
   if(response?.dataset.complete==='true'){
    if(response.dataset.error)throw new Error(response.dataset.error);
    const result={request_id:job.id,text:response.textContent??'',metadata:{adapter:'hydra-dom-v1',elapsed_ms:Date.now()-started,conversation,completion:'explicit-dom-marker'}};
    await chrome.storage.local.set({[ledgerKey]:{response:result}});
    return result;
   }await sleep(50);
  }throw new Error('Timed out awaiting explicit response completion');
 }finally{active=false;}
}
chrome.runtime.onMessage.addListener((message,sender,respond)=>{
 if(sender.id!==chrome.runtime.id)return;
 if(message.type==='detect'){try{respond(detect());}catch(error){respond({error:String(error)});}return;}
 if(message.type==='cancel'){cancelled=true;respond({ok:true});return;}
 if(message.type==='request'){
  const job=message.job as Job;
  if(!completed.has(job.id)){
   if(completed.size>=1000){respond({request_id:job.id,error:'Adapter cache full; reload before a new scan'});return;}
   completed.set(job.id,run(job).catch(error=>({request_id:job.id,text:'',error:String(error)})));
  }
  completed.get(job.id)!.then(respond);return true;
 }
});
