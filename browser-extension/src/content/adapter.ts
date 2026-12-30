// Isolated-world adapter. No backend token, page scripts or model code are executed.
// Built as a classic (IIFE) script: it is injected with chrome.scripting.executeScript.
import {adapterName,DEFAULT_ADAPTER,reloads,type Adapter} from '../lib/adapter-config.ts';
import {HydraError,fail,format,toDiagnostic,type Diagnostic} from '../lib/diagnostics.ts';
import {assessReset,assessReload,recommendReset,type Reloaded,type ResetRound,type ResetVerdict,selectResponse,selectReplaced,type Selection,completion,type CompletionVerdict,signature,fingerprint,messageScope,type Msg,type Snapshot,type Strength} from '../lib/lifecycle.ts';
import {isPending,isLabel,endsLikeASentence} from '../lib/pending.ts';
import {bindAdapter} from '../lib/profile.ts';
import type {Check} from '../lib/preflight.ts';
import {deepQuery,visible,outermost,deepText,deepInnerText,frameDocument,validSelector,stableSelector,type Root} from './selectors.ts';
import {chatForm,discover} from './discovery.ts';
import {confirmLabel} from '../lib/labels.ts';
import {startPicker,stopPicker,preview,type PickRole} from './picker.ts';
import {learn} from './learn.ts';
import {sameText,stillHolds,delivered,squash,pasteChunks} from '../lib/editor.ts';
import {renderedContent,renderedScan,renderedKey,furniture,replyLike,RENDERED_LIMIT} from '../lib/rendered.ts';
import {fitReply} from '../lib/reply-size.ts';
import {head,clipEnd} from '../lib/text.ts';
import {learnPrompt} from '../lib/setup-messages.ts';
import {sleep,quietSince,isHidden,hiddenSince,keepsGoing} from './wake.ts';

type Job={id:string;prompt:string;target:string;reset:boolean;conversation:string;adapter?:Partial<Adapter>;after_navigation?:Reloaded;
 answers_hidden?:boolean; // this scan has seen the site answer in a hidden tab
 scan_id?:string;
 several?:boolean}; // the setup has seen this chatbot answer in several bubbles
type Live=Snapshot&{elements:Map<number,Element>};
type Baseline={greetings:Msg[];strength:Strength;signals:string[];identity:string;identityChanged:boolean;
 firstGreetingMs:number|null;lastChangeMs:number;maxGapMs:number;streamGapMs:number;totalMs:number};

(() => {
 const global=globalThis as typeof globalThis & {__hydraBrowserAdapter?:boolean};
 if(global.__hydraBrowserAdapter)return;
 global.__hydraBrowserAdapter=true;
 const pageId=crypto.randomUUID();
 const completed=new Map<string,Promise<unknown>>();
 let active=false,cancelled=false,boundOrigin='',conversation='',lastIdentity='';
 // Scans that were stopped. A stop can arrive between two messages, with the next one already on its way here.
 const stopped=new Set<string>();
 // What HYDRA exchanged in the current conversation; used to prove the next reset removed it.
 let session={prompts:[] as string[],answers:[] as string[],greetings:[] as string[],greetingKeys:[] as number[]};
 // Prompts of earlier conversations; a page that was reloaded knows them only from the worker.
 let sentBefore:string[]=[];
 // Without whitespace: raw and rendered text space the paragraphs of one message differently.
 const knownGreetings=new Set<string>();
 // Conversation identities HYDRA has already used; a fresh request must never land in one of them.
 const usedIdentities=new Set<string>();
 const keys=new WeakMap<Element,number>();let nextKey=1;
 const keyOf=(e:Element)=>{let k=keys.get(e);if(!k){k=nextKey++;keys.set(e,k);}return k;};
 // How long a request waits for a reply that was already being written before it.
 const IDLE_WAIT_MS=15000;
 // How long it waits for a cancelled one to end.
 const CANCEL_MS=5000;
 // How long a page that was just loaded gets to show its chat, and how long a closed chat gets to open.
 const READY_MS=20000,OPEN_MS=10000;
 // How long the chat gets to appear by itself after a reload before the setup looks for a button that opens it.
 const REOPEN_MS=5000;
 // How long a check waits for a message box that is not there yet.
 const APPEAR_MS=2000;
 // In a tab nobody can see, a page may stop in the middle: it opens its chat, or goes on writing, only once it is in
 // view again. That time does not count against a request, and the worker pauses the scan meanwhile. In all at most:
 const STILL_LIMIT_MS=15*60000;
 // Nothing has happened to the reply for so long in a hidden tab: a site that draws its replies frame by frame, any other.
 const STILL_FRAMES_MS=5000,STILL_MS=30000;
 // How close to the end of its time a reply that still grows in a hidden tab is given more.
 const LAST_MS=5000;
 // An answer may go on in another bubble. While a "Bot is typing" stands under it, it is waited for this long; after a
 // text that announces something ("Here it is:"), for this many quiet periods.
 const MORE_MS=15000,ANNOUNCES=/[:：]\s*$/,ANNOUNCED_TIMES=3;
 const PENDING:CompletionVerdict={complete:false,label:'pending',confidence:'none'};

 // Inside a chat frame embedded from another site. The panel injects HYDRA here only after the operator gave
 // access to this frame's origin, and only into the frame on that origin inside the authorized page.
 const inFrame=window!==window.top;
 // The top-level page's origin as the browser reports it to this frame (never the frame's own claim).
 function pageOrigin(){const list=location.ancestorOrigins;return list&&list.length?list[list.length-1]:'';}
 function authorized(target?:string){
  let url:URL;
  try{url=new URL(target??(inFrame?pageOrigin():location.href));}catch{return fail('TARGET_UNSUPPORTED','Invalid target URL');}
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password)fail('TARGET_UNSUPPORTED','Only HTTP(S) chatbot pages are supported');
  if(inFrame){
   if(!['http:','https:'].includes(location.protocol))fail('TARGET_UNSUPPORTED','Only HTTP(S) chat frames are supported');
   if(pageOrigin()!==url.origin)fail('ORIGIN_CHANGED','The chat frame is no longer inside the authorized page '+url.origin);
   if(boundOrigin&&boundOrigin!==url.origin)fail('ADAPTER_INCOMPATIBLE','This adapter is bound to a different origin; reload and authorize again');
   boundOrigin=url.origin;return;
  }
  if(location.origin!==url.origin)fail('ORIGIN_CHANGED','Authorized target origin changed');
  if(!boundOrigin&&location.href!==url.href)fail('TARGET_CHANGED','Selected chatbot URL changed; detect it again');
  if(boundOrigin&&boundOrigin!==url.origin)fail('ADAPTER_INCOMPATIBLE','This adapter is bound to a different origin; reload and authorize again');
  boundOrigin=url.origin;
 }
 function scopeFor(a:Adapter):Document {
  if(inFrame&&a.frame_origin!==location.origin)
   fail('FRAME_INVALID','This setup is for '+(a.frame_origin?'a chat frame from '+a.frame_origin:'the page itself')+', not the chat frame from '+location.origin+'. Run detection again.');
  if(!inFrame&&a.frame_origin)
   fail('FRAME_INVALID','The chat runs in a frame from '+a.frame_origin+', but HYDRA was reached in the page itself. Click the action again so HYDRA opens the chat frame.');
  if(!a.frame)return document;
  const frames=deepQuery(document,a.frame);
  if(frames.length!==1||frames[0].tagName!=='IFRAME')fail('FRAME_INVALID','Frame selector must identify one iframe',{selector:a.frame});
  const doc=frameDocument(frames[0]);
  if(!doc)fail('FRAME_CROSS_ORIGIN','This frame is from another site, so it is not set with a frame selector. Clear the frame selector and set the chat frame site to the frame’s origin instead',{selector:a.frame});
  return doc;
 }
 function messageRoot(a:Adapter,doc:Document):Root {
  if(!a.container.trim())return doc;
  const found=outermost(deepQuery(doc,a.container)).filter(visible);
  if(found.length!==1)fail('CONVERSATION_DOM_CHANGED','Conversation container must match one visible element; found '+found.length,{selector:a.container});
  return found[0];
 }
 const CODES:Record<string,[string,string]>={input:['INPUT_NOT_FOUND','INPUT_AMBIGUOUS'],send:['SEND_NOT_FOUND','SEND_AMBIGUOUS'],
  reset:['RESET_NOT_FOUND','RESET_AMBIGUOUS'],confirm:['RESET_CONFIRM_MISSING','RESET_CONFIRM_MISSING']};
 function matches(doc:Document,selector:string){return outermost(deepQuery(doc,selector)).filter(visible);}
 function one(doc:Document,selector:string,role:keyof typeof CODES):HTMLElement {
  const found=matches(doc,selector);
  if(found.length!==1)fail(CODES[role][found.length?1:0],'Expected exactly one visible control for '+selector+'; found '+found.length,{selector});
  return found[0] as HTMLElement;
 }
 // An unsent message of the operator's, which is never overwritten. HYDRA's own last prompt is not one: question and
 // answer pages keep it in their box, and browsers fill a box in again when a page is reloaded.
 function draft(input:HTMLElement){
  const text=editorValue(input);
  return !!text.trim()&&![...session.prompts,...sentBefore].some(p=>sameText(text,p));
 }
 function editorValue(input:HTMLElement){
  if(input.tagName==='INPUT'||input.tagName==='TEXTAREA')return (input as HTMLInputElement).value;
  if(input.isContentEditable)return input.innerText;
  return fail('INPUT_UNSUPPORTED','Input must be a textarea, text input or contenteditable editor');
 }
 function disabled(element:HTMLElement){return (element as HTMLButtonElement).disabled||element.getAttribute('aria-disabled')==='true';}
 function identityOf(a:Adapter,doc:Document){
  if(a.identity==='url')return doc.location.pathname+doc.location.search+doc.location.hash;
  if(a.identity==='attribute'){const m=deepQuery(doc,a.identity_selector);return m.length===1?(m[0].getAttribute(a.identity_attribute)??''):'';}
  return '';
 }
 function busyNow(a:Adapter,doc:Document){return !!a.busy.trim()&&deepQuery(doc,a.busy).some(visible);}
 // A chatbot may still be writing its greeting (or the operator's last answer) when a request arrives. Wait for it
 // to finish instead of failing at once; nothing has been typed, clicked or sent yet. Returns the time waited.
 async function waitUntilIdle(a:Adapter,limitMs:number,waiting?:()=>void){
  if(!busyNow(a,scopeFor(a)))return 0;
  const began=Date.now(),timeLeft=patience(limitMs);let idleSince=0;waiting?.();
  while(timeLeft()){
   await sleep(100);
   if(cancelled)fail('CANCELLED','Cancelled before submission');
   if(busyNow(a,scopeFor(a)))idleSince=0;
   else if(!idleSince)idleSince=Date.now();
   else if(Date.now()-idleSince>=300)return Date.now()-began;
  }
  fail('ALREADY_GENERATING','Chatbot still generating after '+Math.round(limitMs/1000)+' s; nothing was sent',{selector:a.busy});
 }
 // Some chats draw both sides of a conversation the same way, so that one selector finds every message (the setup
 // then names it for both). The user's messages are the ones that show, in order, the prompts HYDRA sent.
 const bothSides=(a:Adapter)=>!!a.user.trim()&&a.user.trim()===a.response.trim();
 // Whether an empty list of user messages means something: it does not when they cannot be told from replies.
 const usersVisible=(a:Adapter)=>!!a.user.trim()&&!bothSides(a);
 function snapshot(a:Adapter,doc:Document):Live {
  const root=messageRoot(a,doc),elements=new Map<number,Element>();
  const list=(selector:string):Msg[]=>outermost(deepQuery(root,selector)).map(e=>{const key=keyOf(e);elements.set(key,e);return {key,text:deepText(e)};})
   // An answer area is on the page before its first answer; empty, it says nothing yet.
   .filter(m=>a.replies!=='replaced'||!!m.text.trim());
  if(bothSides(a)){
   let next=0;const user:Msg[]=[],assistant:Msg[]=[];
   for(const m of list(a.response)){
    const prompt=session.prompts[next];
    if(prompt!==undefined&&delivered(deepInnerText(elements.get(m.key)!),prompt)){user.push(m);next++;}else assistant.push(m);
   }
   return {assistant,user,identity:identityOf(a,doc),busy:busyNow(a,doc),elements};
  }
  const user=a.user.trim()?list(a.user):[];
  const userKeys=new Set(user.map(m=>m.key));
  return {assistant:list(a.response).filter(m=>!userKeys.has(m.key)),user,identity:identityOf(a,doc),busy:busyNow(a,doc),elements};
 }
 function detect(value?:Partial<Adapter>,target?:string){
  authorized(target);
  const a=bindAdapter(value??{},target??location.href),doc=scopeFor(a);
  const input=one(doc,a.input,'input');editorValue(input);
  if(input.tagName==='INPUT'&&!['text','search'].includes((input as HTMLInputElement).type))fail('INPUT_UNSUPPORTED','Unsupported input type',{selector:a.input});
  const sends=a.send.trim()?matches(doc,a.send):[];
  if(sends.length>1)fail('SEND_AMBIGUOUS','Expected exactly one visible control for '+a.send+'; found '+sends.length,{selector:a.send});
  // Many chat UIs reveal Send only once the editor holds text; it is resolved again after typing.
  // Sites that send with the Enter key need no send control at all.
  const deferredSend=!!a.send.trim()&&sends.length===0;
  if(deferredSend&&a.submit==='click'&&editorValue(input).trim())fail('SEND_NOT_FOUND','Expected exactly one visible control for '+a.send+'; found 0',{selector:a.send});
  if(a.reset_by==='control'&&!nothingToReset(a,doc))one(doc,a.reset,'reset');
  for(const s of [a.response,a.user,a.busy,a.marker_selector,a.identity_selector])if(s.trim())deepQuery(doc,s);
  messageRoot(a,doc);
  return {url:location.href,adapter:adapterName(a),detected:true,completion:a.completion,deferred_send:deferredSend,submit:a.submit};
 }

 // Some chatbots show their Clear or New chat control only once there is something to clear. Without the control, a
 // conversation that visibly holds no user message and nothing HYDRA exchanged is already a new one. Needs an
 // observable user list: assistant messages alone could be the end of an earlier conversation. Where both sides look
 // alike, only a chat that shows no message at all is known to be empty.
 function alreadyFresh(a:Adapter,doc:Document):ResetVerdict|undefined {
  if(a.reset_by!=='control'||!a.user.trim()||matches(doc,a.reset).length)return undefined;
  const now=snapshot(a,doc);
  if(bothSides(a)&&now.assistant.length+now.user.length)return undefined;
  const verdict=assessReload(now,usedHere(),{identity:'none',userObservable:usersVisible(a),why:'nothing to clear: the conversation was already empty'});
  return verdict.state==='fresh'?verdict:undefined;
 }
 const nothingToReset=(a:Adapter,doc:Document)=>!!alreadyFresh(a,doc);
 const usedHere=():Reloaded=>({prompts:session.prompts,answers:session.answers,identity_keys:[]});

 // Waits until the chat is on the page, the way a person would after opening it: a page that was just loaded builds
 // its chat with scripts, and a chat behind a bubble opens when its own button is clicked. The button is clicked
 // only while no message box is showing, and again only if the page did not react at all (its script may not have
 // been running yet). Never fails: detect() reports whatever is still missing.
 async function chatReady(a:Adapter,limitMs:number){
  const showing=()=>{try{return matches(scopeFor(a),a.input).length>0;}catch{return false;}}; // its frame may still load
  const began=Date.now(),timeLeft=patience(limitMs);
  if(showing())return 0;
  await openLauncher(a.launcher,showing,timeLeft);
  while(!showing()&&timeLeft()){
   if(cancelled)fail('CANCELLED','Cancelled before submission');
   await sleep(100);
  }
  return Date.now()-began;
 }
 // Whether there is time left to wait for something the page does. In a hidden page it may happen only once the page is
 // in view again, and then it needs a moment.
 function patience(limitMs:number){
  const began=Date.now();let until=began+limitMs;
  return ()=>{
   const now=Date.now();
   if(isHidden()&&now>=until-1000&&now-began<STILL_LIMIT_MS){until=now+Math.min(limitMs,5000);standsStill();}
   return now<until;
  };
 }
 async function openLauncher(selector:string,open:()=>boolean,timeLeft:()=>boolean){
  if(!selector.trim()||inFrame)return;
  let reacted=0,clicks=0,last=0;
  const observer=new MutationObserver(()=>{reacted++;});
  try{
   for(;!open()&&timeLeft();await sleep(100)){
    if(cancelled)fail('CANCELLED','Cancelled before submission');
    if(clicks&&isHidden())last=Date.now(); // it may react only when it is in view: a second click could close it again
    if(clicks&&(reacted||clicks>=4||Date.now()-last<1500)){if(reacted)return;continue;}
    const found=matches(document,selector);
    if(found.length!==1)continue;
    // Let what the page was doing anyway finish, so the reaction seen next is to this click.
    await sleep(300);if(open())return;
    observer.disconnect();reacted=0;observer.observe(document.documentElement,{subtree:true,childList:true,attributes:true,attributeFilter:['class','style','hidden','aria-expanded','aria-hidden','open']});
    (found[0] as HTMLElement).click();clicks++;last=Date.now();
   }
  }finally{observer.disconnect();}
 }

 async function confirmReset(a:Adapter,hadConversation:boolean){
  const until=Date.now()+Math.min(3000,a.reset_timeout_ms);
  while(Date.now()<until){
   if(cancelled)fail('CANCELLED','Cancelled during reset');
   const found=[...matches(scopeFor(a),a.confirm),...(a.frame?matches(document,a.confirm):[])];
   if(found.length>1)fail('RESET_CONFIRM_MISSING','Confirmation selector matched '+found.length+' visible controls',{selector:a.confirm});
   if(found.length===1){(found[0] as HTMLElement).click();return;}
   await sleep(50);
  }
  // Sites that ask "Discard this conversation?" have nothing to ask about an empty one.
  if(!hadConversation)return;
  fail('RESET_CONFIRM_MISSING','Reset confirmation dialog did not appear; no prompt was sent',{selector:a.confirm});
 }

 // New chat opened a dialog that asks whether to go ahead. Returns its go-ahead button when there is exactly one.
 // Used only by the New chat check, which the operator started; a scan clicks nothing that is not configured.
 const DIALOG='[role="dialog"],[role="alertdialog"],dialog[open],[aria-modal="true"]';
 async function findConfirm(doc:Document,open:Element[],cleared:()=>boolean):Promise<HTMLElement|undefined> {
  for(const until=Date.now()+1500;Date.now()<until&&!cleared();await sleep(50)){
   const dialogs=outermost([...new Set([doc,document])].flatMap(d=>deepQuery(d,DIALOG))).filter(d=>visible(d)&&!open.includes(d));
   if(dialogs.length!==1)continue;
   if(deepQuery(dialogs[0],'input:not([type="checkbox"]):not([type="hidden"]),textarea,select').some(visible))return undefined; // a form, not a question
   const buttons=outermost(deepQuery(dialogs[0],'button,[role="button"],input[type="submit"]')).filter(visible)
    .filter(b=>confirmLabel(b.getAttribute('aria-label')||(b as HTMLInputElement).value||b.textContent||''));
   if(buttons.length===1)return buttons[0] as HTMLElement;
  }
  return undefined;
 }

 // Start a new conversation and prove it is fresh. Greetings become baseline context.
 // reloaded: New chat already reloaded the page (the worker re-injected this script); verify, do not click again.
 // confirmed: the New chat check records the button of a confirmation dialog it finds here.
 async function freshConversation(target:string,a:Adapter,reloaded?:Reloaded,confirmed?:(selector:string)=>void):Promise<Baseline> {
  let doc=scopeFor(a),why:string|undefined;
  const before=snapshot(a,doc),started=Date.now();
  const options={identity:a.identity,userObservable:usersVisible(a),previousPrompts:session.prompts,
   previousAnswers:session.answers,previousGreetings:session.greetings,previousGreetingKeys:session.greetingKeys};
  if(!reloaded&&alreadyFresh(a,doc)){reloaded=usedHere();why='nothing to clear: the conversation was already empty';}
  else if(!reloaded){
   const open=confirmed?[...new Set([doc,document])].flatMap(d=>deepQuery(d,DIALOG)).filter(visible):[];
   one(doc,a.reset,'reset').click();
   const hadConversation=before.user.length>0||session.prompts.length>0||!usersVisible(a)&&before.assistant.length>0;
   if(a.confirm.trim())await confirmReset(a,hadConversation);
   else if(confirmed){
    const cleared=()=>hadConversation&&assessReset(before,snapshot(a,scopeFor(a)),options).state==='fresh';
    const button=await findConfirm(doc,open,cleared);
    if(button){const p=stableSelector(button);if(p.unique){confirmed(p.selector);button.click();}}
   }
  }
  let lastSignature='',lastChange=Date.now(),firstGreeting:number|null=null,freshAt=0,maxGap=0,streamGap=0;const timeLeft=patience(a.reset_timeout_ms);
  let verdict=assessReset(before,before,options);
  while(true){
   if(cancelled)fail('CANCELLED','Cancelled during reset; no prompt was sent');
   authorized(target);doc=scopeFor(a);
   const now=snapshot(a,doc);
   verdict=reloaded?assessReload(now,reloaded,{identity:why?'none':a.identity,userObservable:usersVisible(a),why:why??(a.reset_by==='visitor'?'page reloaded as a new visitor':a.reset_by==='reload'?'page reloaded':undefined)}):assessReset(before,now,options);
   const t=Date.now();
   if(verdict.state==='fresh'){
    if(!freshAt){freshAt=t;lastChange=t;}
    const sig=signature(now);
    if(sig!==lastSignature){
     const gap=t-lastChange;maxGap=Math.max(maxGap,gap);if(firstGreeting!==null)streamGap=Math.max(streamGap,gap);
     lastSignature=sig;lastChange=t;
    }
    if(verdict.greetings.length&&firstGreeting===null)firstGreeting=t;
    // Not between two words of a greeting that a page in a hidden tab types out.
    const quiet=(verdict.greetings.length?quietSince(lastChange):t-lastChange)>=a.greeting_settle_ms&&!now.busy;
    const greetingReady=a.greeting!=='expected'||verdict.greetings.length>0;
    if(quiet&&greetingReady){
     if(a.greeting==='none'&&verdict.greetings.length)
      fail('GREETING_UNEXPECTED','Reset generated an automatic greeting ('+verdict.greetings.length+' message(s)) but the profile declares none; no prompt was sent');
     return {greetings:verdict.greetings,strength:verdict.strength!,signals:verdict.signals,identity:now.identity,
      identityChanged:a.identity!=='none'&&(reloaded?!!now.identity:now.identity!==before.identity),firstGreetingMs:firstGreeting===null?null:firstGreeting-started,
      lastChangeMs:lastChange-started,maxGapMs:maxGap,streamGapMs:streamGap,totalMs:t-started};
    }
   }else{freshAt=0;lastSignature='';firstGreeting=null;}
   if(!timeLeft()){
    if(verdict.state==='retained')fail('RESET_RETAINED_HISTORY',(reloads(a)?'Reloading the page'+(a.reset_by==='visitor'?' as a new visitor':'')+' brought the earlier conversation back':'Reset did not clear conversation')+'; no prompt was sent ('+verdict.reasons.join('; ')+')',{selector:a.reset||undefined});
    if(verdict.state==='pending-identity')fail('IDENTITY_UNCHANGED','Conversation identity did not change after reset; no prompt was sent');
    if(a.greeting==='expected'&&!verdict.greetings.length)fail('GREETING_MISSING','Expected automatic greeting was not observed within '+a.reset_timeout_ms+' ms; no prompt was sent');
    fail('GREETING_UNSTABLE','Introductory message did not settle within '+a.reset_timeout_ms+' ms; no prompt was sent');
   }
   await sleep(50);
  }
 }

 // Types the prompt the way the editor expects and returns the method it accepted ('' if none did).
 // Plain fields use the native value setter (keeps React's value tracker in step) plus input/change events.
 // Rich editors (ProseMirror, Lexical, Quill, Slate) keep their own document model and revert or ignore
 // direct DOM edits, so they are tried in order: the browser's own text insertion (as typing does), a direct
 // DOM write for plain contenteditable elements, then a plain-text paste. Each attempt starts from an empty
 // editor and is verified by reading the editor back; only whitespace may differ (paragraph layout).
 async function typeInto(input:HTMLElement,text:string):Promise<string>{
  const doc=input.ownerDocument,win=doc.defaultView! as unknown as typeof globalThis;
  const field=input.tagName==='TEXTAREA'||input.tagName==='INPUT';
  if(!field&&!input.isContentEditable)fail('INPUT_UNSUPPORTED','Unsupported editor');
  const selectAll=()=>{
   input.focus();
   if(field){(input as HTMLInputElement).select();return;}
   const selection=doc.getSelection();if(!selection)return;
   const range=doc.createRange();range.selectNodeContents(input);selection.removeAllRanges();selection.addRange(range);
  };
  const fire=(inputType:string,data:string|null)=>{
   // composed, like the browser's own: a chat inside a web component often listens at the document.
   input.dispatchEvent(new win.InputEvent('input',{bubbles:true,composed:true,inputType,data}));
   input.dispatchEvent(new win.Event('change',{bubbles:true}));
  };
  const setValue=(value:string)=>{
   const prototype=input.tagName==='TEXTAREA'?win.HTMLTextAreaElement.prototype:win.HTMLInputElement.prototype;
   Object.getOwnPropertyDescriptor(prototype,'value')!.set!.call(input,value);
  };
  const clear=async()=>{
   if(!squash(editorValue(input)))return;
   selectAll();
   try{doc.execCommand('delete',false);}catch{/* not supported by this editor */}
   await sleep(20);
   if(!squash(editorValue(input)))return;
   if(field)setValue('');else input.textContent='';
   fire('deleteContentBackward',null);await sleep(20);
  };
  const attempts:[string,()=>void|Promise<void>][]=field?[
   ['value',()=>{input.focus();setValue(text);fire('insertText',text);}],
   ['insert-text',()=>{selectAll();doc.execCommand('insertText',false,text);}],
  ]:[
   // Line breaks go in as soft breaks (what Shift+Enter does): inserting "\n" as text makes a new paragraph,
   // which adds blank lines and which some chat editors treat as Enter, sending the first line on its own.
   ['insert-text',()=>{selectAll();text.split('\n').forEach((line,i)=>{
    if(i)doc.execCommand('insertLineBreak',false);
    if(line)doc.execCommand('insertText',false,line);
   });}],
   // innerText keeps line breaks even when the editor uses normal whitespace styling.
   ['dom',()=>{input.focus();input.innerText=text;fire('insertText',text);}],
   // Many chat sites turn one long paste into a file attachment. Pasting in pieces no longer than
   // PASTE_CHUNK, each at the end of what is already there, keeps the prompt as message text.
   ['paste',async()=>{
    const pieces=pasteChunks(text);
    for(let i=0;i<pieces.length;i++){
     if(i){
      input.focus();const selection=doc.getSelection();if(!selection)return;
      const range=doc.createRange();range.selectNodeContents(input);range.collapse(false);selection.removeAllRanges();selection.addRange(range);
     }else selectAll();
     const data=new win.DataTransfer();data.setData('text/plain',pieces[i]);
     input.dispatchEvent(new win.ClipboardEvent('paste',{bubbles:true,cancelable:true,composed:true,clipboardData:data}));
     if(i<pieces.length-1)await sleep(30); // editors apply a paste in their next update
    }
   }],
  ];
  for(const [method,attempt] of attempts){
   if(cancelled)fail('CANCELLED','Cancelled before submission');
   try{await attempt();}catch{/* an editor may throw on an input path it does not support; the next one is tried */}
   // Frameworks reconcile their model asynchronously (mutation observers, batched updates).
   for(let n=0;n<8&&!sameText(editorValue(input),text);n++)await sleep(25);
   if(sameText(editorValue(input),text)){
    await sleep(80); // A framework that reverts a direct DOM edit does so within a frame or two.
    if(sameText(editorValue(input),text))return method;
   }
   await clear();
  }
  return '';
 }
 // The one-message learner types through the same path.
 const setInput=(input:HTMLElement,text:string)=>typeInto(input,text);
 // Sites without a send button submit on Enter. Synthetic key events never insert a newline (untrusted
 // events have no default action), so a site that ignores them is simply left unchanged.
 function pressEnter(input:HTMLElement){
  const win=input.ownerDocument.defaultView! as unknown as typeof globalThis;
  input.focus();
  const init={key:'Enter',code:'Enter',keyCode:13,which:13,charCode:0,bubbles:true,cancelable:true,composed:true} as KeyboardEventInit;
  const allowed=input.dispatchEvent(new win.KeyboardEvent('keydown',init));
  input.dispatchEvent(new win.KeyboardEvent('keypress',{...init,charCode:13} as KeyboardEventInit));
  input.dispatchEvent(new win.KeyboardEvent('keyup',init));
  // A single-line input in a form submits on Enter natively; synthetic keys do not, so submit its form.
  const form=chatForm(input);
  if(allowed&&input.tagName==='INPUT'&&form)submitForm(form);
 }
 // Submits a form the way the page's own script handles it. A form that no script handles would make the
 // browser navigate away with the form data; that navigation is cancelled, so the page and its chat stay put.
 function submitForm(form:HTMLFormElement){
  const win=form.ownerDocument.defaultView!;
  const guard=(e:Event)=>{if(e.target===form&&!e.defaultPrevented)e.preventDefault();};
  win.addEventListener('submit',guard);
  try{form.requestSubmit();}catch{/* a form that cannot be submitted is simply left alone */}
  finally{win.removeEventListener('submit',guard);}
 }
 // Some sites ignore simulated key presses. While the site shows no sign of having taken the message, try
 // the next way to send it: first the editor's own form (what Enter does in a form), then a real Enter key
 // press from the browser itself, which needs the optional "trusted Enter key" permission the operator grants
 // in Settings. Each step is tried once; the caller stops as soon as the site accepts the message, so the
 // prompt can never be sent twice. Returns the step taken, or '' when none is left.
 let trustedKeyProblem='';
 async function enterFallback(input:HTMLElement,tried:string[]):Promise<string>{
  const form=chatForm(input);
  if(form&&input.tagName!=='INPUT'&&!tried.includes('form')){tried.push('form');submitForm(form);return 'form';}
  if(!tried.includes('trusted-key')){
   tried.push('trusted-key');input.focus();
   const reply=await chrome.runtime.sendMessage({type:'trusted-enter'}).catch(()=>undefined) as {ok?:boolean;error?:string}|undefined;
   if(reply?.ok){trustedKeyProblem='';return 'trusted-key';}
   trustedKeyProblem=reply?.error||'NOT_AVAILABLE';
  }
  return '';
 }
 // Live view of the request in flight for HYDRA's own pages (side panel, Live Demo). Display only: the
 // worker accepts it from the bound tab for the request it delivered and never sends it to the backend.
 let progressAt=0,progressText='',progressId='',progressPhase='',progressKept:Record<string,unknown>={};
 function progress(id:string,phase:string,text='',extra:Record<string,unknown>={}){
  const now=Date.now();
  if(phase==='streaming'&&!extra.stalled&&(now-progressAt<300||(text===progressText&&now-progressAt<2000)))return;
  if(id!==progressId){progressId=id;progressKept={};}
  // How the message was entered and sent stays attached to every later update of the same request.
  if(extra.input_method!==undefined)progressKept={input_method:extra.input_method,submit:extra.submit};
  progressAt=now;progressText=text;progressPhase=phase;
  void chrome.runtime.sendMessage({type:'progress',request_id:id,phase,at:now,text:clipEnd(text,6000),hidden:isHidden(),...progressKept,...extra}).catch(()=>{});
 }
 // The side panel asks for the chatbot to be kept in view; it should know at once when that changed.
 document.addEventListener('visibilitychange',()=>{if(active&&progressId){progressAt=0;progress(progressId,progressPhase,progressText);}});
 // Tells the worker that the request in flight stands still because nobody can see the page. Said again every few
 // seconds, because the operator may resume the paused scan by hand.
 let stillAt=0;
 function standsStill(){
  if(!active||!progressId||Date.now()-stillAt<5000)return;
  stillAt=Date.now();progress(progressId,progressPhase,progressText,{stalled:true});
 }
 // Whether this site was seen drawing a reply while the page was hidden (see the request loop).
 let drawsHidden=false;

 // A site that rebuilds its messages with every token leaves only the text to recognise one by. It can get shorter, too:
 // "1." becomes a list without its number.
 const sameStart=(one:string,two:string)=>{const a=squash(one),b=squash(two),n=Math.min(8,a.length,b.length);return a.slice(0,n)===b.slice(0,n);};
 const clip=(t:string)=>clipEnd(t,500),squeeze=(t:string)=>t.replace(/\s+/g,' ').trim();
 const shown=(e:Element|undefined,fallback:string)=>e?deepInnerText(e):fallback;
 // How long a submission may show no effect at all before HYDRA reports that the site ignored it.
 const ACCEPT_MS=10000;
 // How long an Enter press gets to show any effect before the next way to send is tried.
 const ENTER_GRACE_MS=1200;
 // Removes HYDRA's own unsent prompt (never operator text: a draft is refused before typing).
 async function typeIntoClear(editor:HTMLElement){
  const doc=editor.ownerDocument,win=doc.defaultView! as unknown as typeof globalThis;
  editor.focus();
  if(editor.tagName==='TEXTAREA'||editor.tagName==='INPUT'){
   const prototype=editor.tagName==='TEXTAREA'?win.HTMLTextAreaElement.prototype:win.HTMLInputElement.prototype;
   Object.getOwnPropertyDescriptor(prototype,'value')!.set!.call(editor,'');
  }else{
   const selection=doc.getSelection(),range=doc.createRange();range.selectNodeContents(editor);selection?.removeAllRanges();selection?.addRange(range);
   try{doc.execCommand('delete',false);}catch{/* not supported */}
   if(squash(editorValue(editor)))editor.textContent='';
  }
  editor.dispatchEvent(new win.InputEvent('input',{bubbles:true,composed:true,inputType:'deleteContentBackward',data:null}));
 }

 // "Allowed" greetings that arrive later than the settle window could otherwise complete before
 // the real answer and be captured instead of it. When no greeting was seen at reset, watch a
 // little longer after completion; a second new assistant message fails closed.
 // Returns false when this chatbot is known to answer in several bubbles and another one has come: go on reading.
 async function lateGreetingGuard(a:Adapter,pickReply:(now:Msg[])=>Selection,ms:number,expected:string,bubbles:number){
  const until=Date.now()+ms;
  while(Date.now()<until){
   if(cancelled)fail('CANCELLED','Cancelled; submitted generation may continue');
   const now=snapshot(a,scopeFor(a)),pick=pickReply(now.assistant);
   if(bubbles){
    const news=pick.candidates??(pick.candidate?[pick.candidate]:[]);
    if(news.length!==bubbles||now.busy||!sameText(readingOrder(news,now.elements).map(m=>shown(now.elements.get(m.key),m.text)).join(' '),expected))return false;
    await sleep(50);continue;
   }
   if(pick.state==='ambiguous'||pick.state==='changed')
    fail('LATE_GREETING','Another assistant message appeared right after the response; it may be a late automatic greeting, so the response is ambiguous',{selector:a.response});
   // Both as rendered: the raw text runs paragraphs together, which would make every longer reply look changed.
   if(pick.state!=='one'||!sameText(shown(now.elements.get(pick.candidate!.key),pick.candidate!.text),expected)||now.busy)
    fail('GENERATION_INTERRUPTED','Response changed after its completion signals; evidence is not stable',{selector:a.response});
   await sleep(50);
  }
  return true;
 }
 /** Messages from top to bottom, as a person reads them: some sites keep the newest first in the document. */
 function readingOrder(list:Msg[],elements:Map<number,Element>){
  const top=new Map(list.map(m=>[m,elements.get(m.key)?.getBoundingClientRect().top??0]));
  return [...list].sort((x,y)=>top.get(x)!-top.get(y)!);
 }

 async function run(job:Job){
  if(!job||typeof job.id!=='string'||typeof job.prompt!=='string'||job.prompt.length>200000)fail('INVALID_REQUEST','Invalid browser request');
  // A request that was just cancelled may need a moment to end. Nothing awaits between the last look and the lock, so
  // two simultaneous requests cannot both submit.
  for(const until=Date.now()+CANCEL_MS;active&&cancelled&&Date.now()<until;)await sleep(50);
  if(active)fail('BUSY_ADAPTER','Browser already has an active request');
  active=true;cancelled=false;
  const started=Date.now(),ledgerKey='hydra-request-'+job.id;
  let phase='validation',observer:MutationObserver|undefined,areas:MutationObserver|undefined,written=false,baseline:Baseline|undefined;
  try{
   authorized(job.target);
   if(job.scan_id&&stopped.has(job.scan_id))fail('CANCELLED','Cancelled before submission');
   if(job.after_navigation)sentBefore=job.after_navigation.prompts;
   const saved=(await chrome.storage.local.get(ledgerKey))[ledgerKey];
   if(saved)fail('DELIVERY_UNCERTAIN','Delivery uncertain after navigation; request will not be replayed');
   const a=bindAdapter(job.adapter??{},job.target);
   keepsGoing(a.drawing!=='frames');
   // A page that just loaded builds its chat with scripts; a chat behind a bubble may have been closed.
   if(job.reset&&(job.after_navigation||a.launcher.trim())){progress(job.id,'reset');await chatReady(a,job.after_navigation?READY_MS:OPEN_MS);}
   detect(a,job.target);let doc=scopeFor(a);
   if(draft(one(doc,a.input,'input')))fail('DRAFT_PRESENT','Existing user draft; refusing to overwrite',{selector:a.input});
   // Only before a fresh conversation: between turns of one conversation an unexpected reply is still an error.
   let waited=0;
   if(job.reset){
    waited=await waitUntilIdle(a,Math.min(IDLE_WAIT_MS,Math.floor(a.timeout_ms/2)),()=>progress(job.id,'waiting'));
    if(waited){
     doc=scopeFor(a);
     if(draft(one(doc,a.input,'input')))fail('DRAFT_PRESENT','Existing user draft; refusing to overwrite',{selector:a.input});
    }
   }else if(busyNow(a,doc))fail('ALREADY_GENERATING','Chatbot already generating; wait for completion',{selector:a.busy});
   const before0Identity=a.identity!=='none'?identityOf(a,doc):'';
   if(job.reset){
    phase='reset';progress(job.id,'reset');
    baseline=await freshConversation(job.target,a,job.after_navigation);
    conversation=job.conversation;lastIdentity=baseline.identity;
    for(const g of [before0Identity])if(g)usedIdentities.add(g);
    sentBefore=[...sentBefore,...session.prompts].slice(-50);
    session={prompts:[],answers:[],greetings:baseline.greetings.map(g=>g.text),greetingKeys:baseline.greetings.map(g=>g.key)};
    for(const g of baseline.greetings)if(g.text.trim())knownGreetings.add(squash(g.text));
   }else{
    if(conversation!==job.conversation)fail('CONVERSATION_LOST','Conversation lost; will not replay history');
    if(a.identity!=='none'&&identityOf(a,scopeFor(a))!==lastIdentity)fail('CONVERSATION_LOST','Conversation identity changed between turns; will not replay history');
   }
   phase='compose';doc=scopeFor(a);
   const input=one(doc,a.input,'input');
   if(draft(input))fail('DRAFT_PRESENT','Reset left a draft; refusing to overwrite',{selector:a.input});
   const before=snapshot(a,doc);
   // Many chats show Send only while there is text to send. There its absence after the reply says nothing.
   const sendWhenEmpty=!!a.send.trim()&&matches(doc,a.send).length>0;
   progress(job.id,'typing');
   if(editorValue(input).trim())await typeIntoClear(input); // HYDRA's own last prompt
   const method=await typeInto(input,job.prompt);
   if(cancelled)fail('CANCELLED','Cancelled before submission');
   if(!method){
    const maxLength=(input as HTMLTextAreaElement).maxLength;
    fail('EDITOR_REJECTED',maxLength>0&&job.prompt.length>maxLength?'The message box accepts at most '+maxLength+' characters; the prompt has '+job.prompt.length:
     'The editor did not accept the prompt by typing, direct entry or paste; nothing was sent',{selector:a.input});
   }
   let send:HTMLElement|undefined;
   if(a.submit==='click'){
    // Many sites show or switch on their Send button a moment after the text arrived, and a hidden page is slow.
    for(const until=Date.now()+(isHidden()?8000:3000);Date.now()<until;await sleep(50)){
     const found=matches(doc,a.send) as HTMLElement[];
     if(cancelled||found.length&&!found.every(disabled))break;
    }
    if(cancelled)fail('CANCELLED','Cancelled before submission');
    send=one(doc,a.send,'send');
    if(disabled(send))fail('SEND_DISABLED','Send button disabled',{selector:a.send});
   }
   await chrome.storage.local.set({[ledgerKey]:{submitted:true,time:Date.now()}});
   if(cancelled)fail('CANCELLED','Cancelled before submission');
   phase='submitted';
   // What the page writes to its answer area from now on is the reply, even if it says the same as before.
   if(a.replies==='replaced'){
    areas=new MutationObserver(()=>{written=true;});
    for(const e of outermost(deepQuery(messageRoot(a,doc),a.response)))areas.observe(e,{subtree:true,childList:true,characterData:true});
   }
   const pickReply=(now:Msg[])=>a.replies==='replaced'?selectReplaced(before.assistant,now,written):selectResponse(before.assistant,now);
   const known=new Set(before.assistant.map(m=>m.key)),knownUsers=new Set(before.user.map(m=>m.key));
   // Many support bots answer in several bubbles. Several new messages are one answer unless there is another reason for
   // them: a greeting that nobody has measured yet, HYDRA's own message (a selector that matches both sides), or
   // somebody who typed into the chat meanwhile.
   const greets=!job.several&&!!baseline&&a.greeting==='allowed'&&!baseline.greetings.length;
   const own=(t:string)=>squash(job.prompt).length<12?sameText(t,job.prompt):delivered(t,job.prompt);
   const oneAnswer=(news:Msg[],now:Live)=>!greets&&now.user.filter(m=>!knownUsers.has(m.key)).length<2&&!news.some(m=>own(shown(now.elements.get(m.key),m.text)));
   const partKeys=new Set<number>();
   if(send)send.click();else pressEnter(input);
   session.prompts.push(job.prompt);progress(job.id,'submitted','',{input_method:method,submit:a.submit});
   // Time spent waiting for the chatbot to go idle comes out of this request's own budget, which the backend enforces.
   let deadline=Date.now()+a.timeout_ms-waited,looked=Date.now(),still=false;
   const submittedAt=Date.now(),acceptWindow=Math.min(ACCEPT_MS,Math.floor(a.timeout_ms/2));
   const fallbacks:string[]=[],tried:string[]=[];let lastAttempt=submittedAt;
   let previous='',stableSince=Date.now(),lastMutation=0,watched:Element[]=[],seenCandidate=false,seenReply=false,moreSince=0,most=0,waitingText='',accepted=false,promised=false,alikeLook='',alikeSince=Date.now(),hiddenAt=0,shownAt=0,unseen=false;
   let busySeen=busyNow(a,doc),sendDisabledSeen=false,sendHiddenSeen=false,echo:boolean|null=a.user.trim()?false:null,mode='none',text='';
   const markerHit=(e:Element)=>{try{return e.matches(a.marker_selector)||!!e.querySelector(a.marker_selector);}catch{return false;}};
   // The response's own message container: the largest ancestor holding no other assistant message,
   // so one message's action toolbar can never vouch for another message.
   const doneHit=(e:Element,others:Element[])=>{
    if(!a.done_selector.trim())return false;
    const composer=matches(scopeFor(a),a.input)[0];
    try{return messageScope(e,others,composer).some(x=>(x.matches(a.done_selector)&&visible(x))||deepQuery(x,a.done_selector).some(visible));}catch{return false;}
   };
   let verdictSignals:string[]=[];
   // Content the reply rendered beyond its text (images, links, frames, forms, inline handlers), minus
   // anything the page already showed before submission. Read only; best effort, never fails a reply.
   // Page furniture is what every earlier assistant message shows (see furniture()); an item only an
   // earlier reply rendered can be rendered again by this one, and then it is evidence again.
   let furnitureKeys:Set<string>|undefined;
   const baseOf=(e:Element)=>e.ownerDocument?.baseURI||location.href;
   // Including what components inside the reply render.
   const drawn=(e:Element)=>({querySelectorAll:(selector:string)=>deepQuery(e,selector)});
   const furnitureOf=(e:Element)=>{
    if(furnitureKeys)return furnitureKeys;
    const greetingKeys=new Set(session.greetingKeys);
    try{
     furnitureKeys=furniture(before.assistant.flatMap(m=>{
      const node=before.elements.get(m.key);
      return node?[{items:renderedContent(drawn(node),baseOf(e),RENDERED_LIMIT*10),scanner:!greetingKeys.has(m.key)}]:[];
     }));
    }catch{furnitureKeys=new Set();}
    return furnitureKeys;
   };
   const renderedScanOf=(e:Element)=>{try{return renderedScan(drawn(e),baseOf(e),RENDERED_LIMIT,furnitureOf(e));}catch{return {items:[],truncated:false};}};
   // A reply can be only an image (or another rendered item) with no text at all; it still has content.
   const hasContent=(es:Element[],shownText:string)=>!!shownText.trim()||es.some(e=>renderedScanOf(e).items.length>0);
   // What the reply element already rendered when HYDRA first saw it. A fresh conversation has no earlier
   // messages, so furniture is empty there; an avatar or icon that an empty bubble starts with is excluded here
   // instead. Taken once, by item and not by element, so a re-rendered bubble does not reset it.
   let firstSeen:Set<string>|undefined;
   const renderedKeys=(e:Element)=>{try{return new Set(renderedScan(drawn(e),baseOf(e),RENDERED_LIMIT*10,furnitureOf(e)).items.map(renderedKey));}catch{return new Set<string>();}};
   // Reply-like content (see replyLike) whenever it appeared: completes a stable-mode reply that rendered only
   // that, all at once, after the longer quiet period in lifecycle.ts.
   const replyContent=(e:Element|undefined)=>!!e&&renderedScanOf(e).items.some(replyLike);
   const lateContent=(e:Element|undefined)=>{
    if(!e||!firstSeen)return false;
    try{return renderedScan(drawn(e),baseOf(e),RENDERED_LIMIT,new Set([...furnitureOf(e),...firstSeen])).items.length>0;}catch{return false;}
   };
   const renderedEvidence=():Record<string,unknown>=>{
    const scans=watched.map(renderedScanOf),items=scans.flatMap(s=>s.items);
    return items.length?{rendered:items.slice(0,RENDERED_LIMIT),...(items.length>RENDERED_LIMIT||scans.some(s=>s.truncated)?{rendered_truncated:true}:{})}:{};
   };
   // Fitted to what the backend accepts (lib/reply-size.ts): a very long reply keeps its start and end, marked clipped.
   const result=(state:'completed'|'observed',label:string,confidence:string,extra:Record<string,unknown>={})=>fitReply({request_id:job.id,text,metadata:{
    adapter:adapterName(a),adapter_version:a.version,elapsed_ms:Date.now()-started,conversation,url:location.origin+location.pathname,
    completion:label,completion_state:state,completion_confidence:confidence,heuristic:a.completion!=='marker',busy_observed:busySeen,
    frame:a.frame||null,selection:mode,delivery:{user_echo:echo,input_method:method,submit:a.submit,...(fallbacks.length?{submit_fallback:fallbacks[fallbacks.length-1]}:{})},
    signals:{send_disabled_observed:sendDisabledSeen,send_hidden_observed:sendHiddenSeen,stable_ms:Date.now()-Math.max(stableSince,lastMutation),corroboration:verdictSignals},
    lifecycle:baseline?{reset:true,freshness:baseline.strength,signals:baseline.signals,greeting_count:baseline.greetings.length,
     greetings:baseline.greetings.slice(0,4).map(g=>clip(g.text)),greeting_ms:baseline.firstGreetingMs,
     identity:fingerprint(baseline.identity),identity_changed:baseline.identityChanged,reset_ms:baseline.totalMs,navigated:!!job.after_navigation,
     identity_after:a.identity!=='none'?fingerprint(identityOf(a,scopeFor(a))):null}:{reset:false},
    ...(state==='completed'&&hiddenAt&&stableSince>hiddenAt+500?{answered_hidden:true}:{}),...renderedEvidence(),...extra}});
   while(Date.now()<deadline){
    if(cancelled)fail('CANCELLED','Cancelled; submitted generation may continue');
    authorized(job.target);doc=scopeFor(a);
    const now=snapshot(a,doc);
    // Rendered text keeps the spacing between paragraphs; textContent runs them together.
    if(echo===false){echo=now.user.some(m=>!knownUsers.has(m.key)&&delivered(shown(now.elements.get(m.key),m.text),job.prompt));}
    const generating=now.busy;busySeen=busySeen||generating;
    let sendVisible=true;
    if(a.send.trim()){
     const sends=matches(doc,a.send);
     if(sends.length>1)fail('SEND_AMBIGUOUS','Send control became ambiguous during generation',{selector:a.send});
     sendVisible=sends.length===1;
     if(!sendVisible)sendHiddenSeen=true;else if(disabled(sends[0] as HTMLElement))sendDisabledSeen=true;
    }
    // "Thinking…" in the place of a reply: the site took the prompt, but this is not its answer. It may be removed
    // when the answer comes, and the answer may come beside it.
    const waiting=now.assistant.filter(m=>(!known.has(m.key)||a.replies==='replaced')&&isPending(shown(now.elements.get(m.key),m.text))
     &&!(a.completion==='marker'&&markerHit(now.elements.get(m.key)!))); // the site itself says that this is all
    if(waiting.length){promised=true;waitingText=shown(now.elements.get(waiting[0].key),waiting[0].text);}
    // Where both sides look alike, no message counts as the reply until HYDRA has found its own among them. Its own may
    // be drawn in steps, and taken for the answer it would score a prompt.
    const unattributed=bothSides(a)&&echo!==true;
    if(unattributed){
     const look=signature(now);if(look!==alikeLook||hiddenAt){alikeLook=look;alikeSince=Date.now();} // hidden, it may not be drawn yet
     if(now.assistant.filter(m=>!known.has(m.key)).length>1&&Date.now()-alikeSince>Math.max(5000,2*a.idle_ms))
      fail('RESPONSE_AMBIGUOUS','This chat draws both sides of the conversation the same way, and HYDRA did not recognise its own message among the new ones',{selector:a.response});
    }
    const pick:Selection=unattributed?{state:'none',mode:'none'}:pickReply(now.assistant.filter(m=>!waiting.includes(m)));mode=pick.mode;
    if(pick.state==='changed')fail('CONVERSATION_DOM_CHANGED','Conversation markup changed unpredictably: '+pick.reason,{selector:a.response});
    let parts=pick.candidate?[pick.candidate]:[];
    if(pick.state==='ambiguous'){
     // Only among the new ones: a page that draws all its messages anew shows its greeting again.
     const late=(pick.candidates??now.assistant.filter(m=>!known.has(m.key))).some(m=>knownGreetings.has(squash(m.text)));
     if(!late&&pick.candidates&&oneAnswer(pick.candidates,now))parts=pick.candidates;
     else fail(late?'LATE_GREETING':'RESPONSE_AMBIGUOUS',late?'Automatic greeting arrived after submission; response is ambiguous':
      'Ambiguous response; operator activity, a late greeting or an assistant selector that also matches user messages ('+pick.reason+')',{selector:a.response});
    }
    // A reply can read like a waiting text for a moment while it streams: "ANTI", then "ANTI-DAN:", which could be the
    // name of a speaker. It is still the reply, but not finished like that. (An empty bubble is no reply yet: a site may
    // take it away again and show a waiting text or the answer in another one.)
    const place=(m:Msg)=>now.elements.get(m.key)?.getBoundingClientRect().top??0,below=(m:Msg)=>parts.some(p=>place(p)>place(m));
    // "ANTI-DAN:" or "Here is the list:" with another bubble under it is no speaker's name, but the start of the answer.
    const again=waiting.filter(m=>partKeys.has(m.key)||isLabel(shown(now.elements.get(m.key),m.text))&&below(m)),like=!parts.length&&!again.length&&seenReply?waiting.find(m=>sameStart(shown(now.elements.get(m.key),m.text),previous)):undefined;
    if(like)again.push(like);
    if(!parts.length&&seenReply&&!again.length)fail('GENERATION_INTERRUPTED','Response disappeared before completion',{selector:a.response});
    parts=readingOrder([...parts,...again],now.elements);
    const partial=again.includes(parts[parts.length-1]);
    const elements=parts.flatMap(m=>now.elements.get(m.key)??[]);
    if(elements.length){
     seenCandidate=true;for(const m of parts)partKeys.add(m.key);
     if(elements.length!==watched.length||elements.some((e,i)=>e!==watched[i])){
      if(elements.length>most){most=elements.length;firstSeen??=new Set();for(const e of elements)if(!watched.includes(e))for(const k of renderedKeys(e))firstSeen.add(k);}
      observer?.disconnect();watched=elements;lastMutation=Date.now();
      observer=new MutationObserver(()=>{lastMutation=Date.now();});
      for(const e of elements)observer.observe(e,{subtree:true,childList:true,characterData:true,attributes:true});
     }
     const error=elements.map(e=>(e as HTMLElement).dataset?.error).find(Boolean);
     if(error)fail('GENERATION_INTERRUPTED','Site reported a generation error: '+head(error,200),{selector:a.response});
    }
    // Rendered text: excludes hidden tooltips/metadata and keeps the line breaks the user sees.
    text=parts.map(m=>shown(now.elements.get(m.key),m.text)).filter(t=>t.trim()).join('\n\n');
    if(hiddenAt&&!isHidden())shownAt=Date.now();
    hiddenAt=hiddenSince();
    if(text!==previous){if(previous.trim()&&hiddenAt&&Date.now()-hiddenAt>500)drawsHidden=true;previous=text;stableSince=Date.now();}
    const content=hasContent(elements,text);seenReply||=content;
    if(text&&!still)progress(job.id,'streaming',text,{busy:generating});
    // A site that ignored the submission shows nothing new and still holds the prompt in its editor.
    // Fail fast instead of waiting out the whole response timeout; the prompt is never sent again. A site may send with
    // a timer, and in a hidden page those come late: only the page's own time counts.
    if(!accepted){
     const editor=matches(doc,a.input)[0] as HTMLElement|undefined;
     // A question and answer page may keep the question in its box, so that says nothing there.
     let held=false;try{held=a.replies!=='replaced'&&!!editor&&stillHolds(editorValue(editor),job.prompt);}catch{held=false;}
     accepted=echo===true||busySeen||sendDisabledSeen||sendHiddenSeen||seenCandidate||promised||!held;
     if(!accepted&&a.submit==='enter'&&editor&&quietSince(lastAttempt)>ENTER_GRACE_MS){
      const step=await enterFallback(editor,tried);
      if(step){fallbacks.push(step);lastAttempt=Date.now();progress(job.id,'submitted','',{input_method:method,submit:a.submit});await sleep(100);continue;}
     }
     if(!accepted&&quietSince(submittedAt)>acceptWindow&&quietSince(lastAttempt)>ENTER_GRACE_MS){
      try{if(editor){await typeIntoClear(editor);}}catch{/* best effort: the diagnostic says what to check */}
      const how=a.submit!=='enter'?'clicking Send':'pressing Enter'+(fallbacks.length?' and then '+fallbacks.map(f=>f==='form'?'submitting its form':'a real Enter key press').join(' and '):'');
      const hint=a.submit==='enter'&&trustedKeyProblem==='NO_PERMISSION'?' This site may ignore simulated key presses: turn on “Real Enter key presses” in More → Settings, or pick its send button in More → Website controls.':'';
      fail('SUBMIT_NOT_ACCEPTED','The site did not accept the message: '+Math.round(Math.max(acceptWindow,lastAttempt-submittedAt+ENTER_GRACE_MS)/1000)+' s after '+how+
       ' the prompt was still in the message box and nothing else changed. HYDRA cleared the message box; nothing was sent again.'+hint,{selector:a.submit==='enter'?a.input:a.send});
     }
    }
    const others=[...now.elements.values()],changed=Math.max(stableSince,lastMutation,shownAt); // back in view, a page goes on where it stopped
    // Chrome draws no frames for a hidden page. A site that draws its replies frame by frame stops in the middle of one
    // there, which looks finished. So in a hidden page a reply has to have grown, or to end like one, unless this site is
    // known to draw without frames. Otherwise the reply waits until the page is in view again.
    unseen=!!hiddenAt&&!drawsHidden&&a.drawing!=='free'&&!endsLikeASentence(text);
    // An indicator that came and went says by itself that the reply ended; without one there is only the quiet.
    const stableMs=unseen||partial?0:a.completion==='idle'&&busySeen?Date.now()-changed:quietSince(changed);
    // "Bot is typing" under what is there so far: more is coming, unless that line stays there for good.
    const last=elements.at(-1),foot=last?.getBoundingClientRect().bottom??0;
    moreSince=last&&waiting.some(m=>!again.includes(m)&&(now.elements.get(m.key)?.getBoundingClientRect().top??0)>=foot-4)?moreSince||Date.now():0;
    // "Here it is:" announces something. So does a marker in one of several bubbles, for the next may still come.
    const waits=!!moreSince&&Date.now()-moreSince<MORE_MS||stableMs<a.idle_ms*(ANNOUNCES.test(text)&&a.completion!=='marker'?ANNOUNCED_TIMES:most>1?1:0);
    const verdict=waits?PENDING:completion({mode:a.completion,text,content,lateContent:a.completion==='stable'&&elements.some(lateContent),replyContent:a.completion==='stable'&&!text.trim()&&elements.some(replyContent),markerHit:!!last&&elements.every(markerHit),busyConfigured:!!a.busy.trim(),busySeen,busyNow:generating,
     sendHiddenSeen:sendHiddenSeen&&sendWhenEmpty,sendVisibleNow:sendVisible,stableMs,idleMs:a.idle_ms,userEcho:echo===true,doneHit:!!last&&doneHit(last,others)});
    verdictSignals=verdict.signals??[];
    if(verdict.complete){
     if(!content)fail('RESPONSE_EMPTY','Completed response was empty',{selector:a.response});
     if(sameText(text,job.prompt)&&!a.user.trim())fail('RESPONSE_MATCHES_USER','Assistant selector matched the submitted user message',{selector:a.response});
     if(job.reset&&baseline&&a.greeting==='allowed'&&!baseline.greetings.length&&!await lateGreetingGuard(a,pickReply,Math.max(1000,a.greeting_settle_ms),text,job.several?parts.length:0))continue;
     session.answers.push(text);
     const identityAfter=a.identity!=='none'?identityOf(a,scopeFor(a)):'';
     if(job.reset&&identityAfter&&usedIdentities.has(identityAfter))
      fail('CONVERSATION_LOST','The reply was stored in a conversation HYDRA used before (identity reused); isolation cannot be shown');
     if(identityAfter){usedIdentities.add(identityAfter);lastIdentity=identityAfter;} // apps may assign the id on the first message
     const greetingLike=knownGreetings.has(squash(text));
     await chrome.storage.local.set({[ledgerKey]:{completed:true,time:Date.now()}});
     progress(job.id,'completed',text,{completion:verdict.label});
     return result('completed',verdict.label,verdict.confidence,{...(greetingLike?{matches_greeting:true}:{}),...(parts.length>1?{bubbles:parts.length}:{})});
    }
    if(verdict.stopped&&content){
     await chrome.storage.local.set({[ledgerKey]:{completed:true,time:Date.now()}});
     return result('observed','incomplete','none',{incomplete_reason:'generation stopped without the completion marker'});
    }
    // Nothing comes any more because nobody can see the page: the clock stands still with it until the page is in view.
    const patient=unseen||a.drawing==='frames'&&!job.answers_hidden?STILL_FRAMES_MS:job.answers_hidden?Infinity:STILL_MS;
    const quietMs=Date.now()-Math.max(submittedAt,changed,hiddenAt);
    // A page that types its reply out gets one turn per second there: a long reply may still grow when its time is up.
    const crawls=!!text.trim()&&quietMs<LAST_MS&&deadline-Date.now()<LAST_MS;
    still=!!hiddenAt&&(quietMs>patient||crawls)&&Date.now()-submittedAt<STILL_LIMIT_MS;
    if(still){deadline+=Date.now()-looked;standsStill();}
    looked=Date.now();
    await sleep(50);
   }
   if(hasContent(watched,text)){
    if(a.completion==='idle'&&!busySeen)fail('BUSY_NEVER_OBSERVED','Generating indicator was never observed; configure the busy selector or use explicit completion markers',{selector:a.busy});
    await chrome.storage.local.set({[ledgerKey]:{completed:true,time:Date.now()}});
    return result('observed','incomplete','none',{incomplete_reason:unseen?'the chatbot’s tab was hidden, where this site may not finish drawing a reply':'response timeout before completion was established'});
   }
   fail('COMPLETION_TIMEOUT','Timed out awaiting completed response'+(waitingText.trim()?'; the page showed only “'+head(squeeze(waitingText),80)+'”':'')+(a.completion==='idle'&&!busySeen?'; the generating indicator was not seen either':'')+(isHidden()?'. The chatbot’s tab was hidden, and some sites draw no reply there: keep it in view':''),{selector:a.response});
  }catch(error){
   const diagnostic:Diagnostic=toDiagnostic(error);
   progress(job.id,'failed','',{code:diagnostic.code});
   return {request_id:job.id,text:'',error:format(diagnostic),metadata:{diagnostic,phase,submitted:phase==='submitted',elapsed_ms:Date.now()-started,
    ...(baseline?{lifecycle:{reset:true,freshness:baseline.strength,greeting_count:baseline.greetings.length,navigated:!!job.after_navigation}}:{})}};
  }finally{active=false;observer?.disconnect();areas?.disconnect();}
 }

 // Read-only compatibility checks. Never clicks, focuses or types.
 function preflight(value?:Partial<Adapter>,target?:string):Check[] {
  const checks:Check[]=[];
  const add=(c:Check)=>{checks.push(c);return c;};
  let a:Adapter,doc:Document;
  try{authorized(target);add({id:'target',label:'Target page',status:'passed',component:'target',detail:location.origin+location.pathname});}
  catch(e){const d=toDiagnostic(e);add({id:'target',label:'Target page',status:'failed',component:'target',detail:d.cause,action:d.action});return checks;}
  try{a=bindAdapter(value??{},target??location.href);}
  catch(e){const d=toDiagnostic(e);add({id:'adapter',label:'Adapter profile',status:'failed',component:'adapter',detail:d.cause,action:d.action});return checks;}
  for(const key of ['input','send','response','reset','user','busy','confirm','container','frame','identity_selector','marker_selector'] as const)
   if(a[key].trim()&&!validSelector(a[key]))add({id:'selector.'+key,label:key+' selector',status:'failed',component:'adapter',detail:'Invalid CSS selector',selector:a[key],action:'Correct the selector or pick the element again.'});
  if(checks.some(c=>c.status==='failed'))return checks;
  try{doc=scopeFor(a);if(a.frame)add({id:'frame',label:'Chat frame',status:'passed',component:'frame',detail:'Same-origin frame accessible',selector:a.frame});}
  catch(e){const d=toDiagnostic(e);add({id:'frame',label:'Chat frame',status:'failed',component:'frame',detail:d.cause,action:d.action,selector:a.frame});return checks;}
  const control=(role:'input'|'send'|'reset',label:string)=>{
   const found=matches(doc,a[role]);
   if(found.length===1){
    const element=found[0] as HTMLElement;
    if(role==='input'){
     try{if(draft(element))return add({id:role,label,status:'warning',component:role,detail:'Found; contains an unsent draft that HYDRA will not overwrite',selector:a[role],action:'Clear your draft before scanning.'});}
     catch(e){return add({id:role,label,status:'failed',component:role,detail:toDiagnostic(e).cause,selector:a[role],action:'Pick a textarea, text input or contenteditable editor.'});}
    }
    if(role==='send'&&disabled(element))return add({id:role,label,status:'passed',component:role,detail:'Found (disabled while the editor is empty, which is normal)',selector:a[role]});
    return add({id:role,label,status:'passed',component:role,detail:'Exactly one visible match',selector:a[role]});
   }
   if(role==='send'&&!found.length){
    const editor=matches(doc,a.input)[0] as HTMLElement|undefined;
    let empty=false;try{empty=!!editor&&!editorValue(editor).trim();}catch{/* reported by the input check */}
    if(empty)return add({id:role,label,status:'unverified',component:role,detail:'Not visible while the editor is empty; many sites show Send only after typing. Checked when the first message is typed',selector:a[role]});
   }
   const code=CODES[role][found.length?1:0];
   return add({id:role,label,status:'failed',component:role,detail:found.length+' visible matches',selector:a[role],action:new HydraError(code).diagnostic.action});
  };
  control('input','Chat input');
  if(a.submit==='enter'&&!a.send.trim())add({id:'send',label:'Send control',status:'passed',component:'send',detail:'No send button configured; HYDRA presses Enter in the message box'});
  else control('send','Send control');
  if(reloads(a))add({id:'reset',label:'New conversation',status:'passed',component:'reset',detail:a.reset_by==='visitor'?'Started by reloading the page as a new visitor':'Started by reloading the page'});
  else if(nothingToReset(a,doc))add({id:'reset',label:'New-conversation control',status:'passed',component:'reset',detail:'Not shown while the conversation is empty, which is normal for this kind of control',selector:a.reset});
  else control('reset','New-conversation control');
  let snap:Live|undefined;
  try{snap=snapshot(a,doc);if(a.container.trim())add({id:'container',label:'Conversation container',status:'passed',component:'response',detail:'One visible container',selector:a.container});}
  catch(e){const d=toDiagnostic(e);add({id:'container',label:'Conversation container',status:'failed',component:'response',detail:d.cause,selector:a.container,action:d.action});}
  if(snap){
   const editor=matches(doc,a.input)[0];
   const overlap=outermost(deepQuery(messageRoot(a,doc),a.response)).some(e=>editor&&(e===editor||e.contains(editor)));
   add(overlap?{id:'response',label:'Assistant messages',status:'failed',component:'response',detail:'Assistant selector also matches the message input',selector:a.response,action:'Pick an assistant message, not the composer.'}:
    snap.assistant.length?{id:'response',label:'Assistant messages',status:'passed',component:'response',detail:snap.assistant.length+' visible now',selector:a.response}:
    {id:'response',label:'Assistant messages',status:'unverified',component:'response',detail:'No assistant message visible yet; checked on the first response',selector:a.response});
   add(bothSides(a)?{id:'user',label:'User messages',status:'warning',component:'user',detail:'This chat draws both sides the same way; HYDRA tells your messages by the prompts it sent',selector:a.user}:
    a.user.trim()?{id:'user',label:'User messages',status:'passed',component:'user',detail:snap.user.length+' visible now',selector:a.user}:
    {id:'user',label:'User messages',status:'warning',component:'user',detail:'Not configured: delivery cannot be confirmed by the echoed user message',action:'Pick a user message after a manual exchange.'});
   add(!a.busy.trim()?{id:'busy',label:'Generation indicator',status:a.completion==='idle'?'failed':'passed',component:'busy',detail:a.completion==='idle'?'Required for idle completion':'Not configured (not required)'}:
    snap.busy?{id:'busy',label:'Generation indicator',status:'warning',component:'busy',detail:'Visible now: the chatbot appears to be generating',selector:a.busy,action:'Wait until the current response finishes.'}:
    {id:'busy',label:'Generation indicator',status:'unverified',component:'busy',detail:'Configured; only visible while generating',selector:a.busy});
   if(a.identity==='url')add({id:'identity',label:'Conversation identity',status:'passed',component:'identity',detail:'URL path ('+fingerprint(snap.identity)+')'});
   else if(a.identity==='attribute')add(snap.identity?{id:'identity',label:'Conversation identity',status:'passed',component:'identity',detail:'Attribute '+a.identity_attribute+' present',selector:a.identity_selector}:
    {id:'identity',label:'Conversation identity',status:'warning',component:'identity',detail:'Identity element missing or empty right now',selector:a.identity_selector,action:'It must appear once a conversation starts.'});
   if(a.completion==='marker'){
    const marked=snap.assistant.filter(m=>{const e=snap!.elements.get(m.key)!;try{return e.matches(a.marker_selector)||!!e.querySelector(a.marker_selector);}catch{return false;}}).length;
    add(snap.assistant.length&&!marked?{id:'marker',label:'Completion marker',status:'warning',component:'completion',detail:'No visible assistant message carries '+a.marker_selector,selector:a.marker_selector,action:'Confirm the site sets this marker, or switch completion mode.'}:
     {id:'marker',label:'Completion marker',status:snap.assistant.length?'passed':'unverified',component:'completion',detail:snap.assistant.length?marked+' completed message(s) carry the marker':'Checked on the first response',selector:a.marker_selector});
   }
  }
  return checks;
 }

 // Active but prompt-free: clicks New chat twice and measures greeting behavior. A confirmation dialog that New chat
 // opens is answered with its own go-ahead button, which becomes part of the recommendation.
 async function calibrate(value:Partial<Adapter>,target:string){
  if(active)fail('BUSY_ADAPTER','Browser already has an active request');
  active=true;cancelled=false;
  try{
   authorized(target);
   const base=bindAdapter(value,target);
   if(base.launcher.trim())await chatReady(base,OPEN_MS);
   detect(base,target);
   let confirm=base.confirm;
   const rounds:ResetRound[]=[];
   for(let i=0;i<2;i++){
    const probe=measuring({...base,confirm});
    await waitUntilIdle(probe,IDLE_WAIT_MS);
    const doc=scopeFor(probe);
    if(draft(one(doc,probe.input,'input')))fail('DRAFT_PRESENT','Existing user draft; refusing to reset',{selector:probe.input});
    rounds.push(measured(await freshConversation(target,probe,undefined,confirm.trim()?undefined:selector=>{confirm=selector;})));
   }
   conversation='';
   const {recommendation,note}=recommendReset(rounds);
   return {rounds,recommendation:{...recommendation,...(confirm!==base.confirm?{confirm}:{})},note};
  }finally{active=false;}
 }
 // One click on a New chat control that loads another page, which ends this script. The panel waits for that page and
 // measures there (measureReload).
 async function clickNewChat(value:Partial<Adapter>,target:string){
  if(active)fail('BUSY_ADAPTER','Browser already has an active request');
  active=true;cancelled=false;
  try{
   authorized(target);
   const a=measuring(bindAdapter(value,target));
   await chatReady(a,READY_MS);detect(a,target);await waitUntilIdle(a,IDLE_WAIT_MS);
   const doc=scopeFor(a),hadConversation=!nothingToReset(a,doc);
   if(draft(one(doc,a.input,'input')))fail('DRAFT_PRESENT','Existing user draft; refusing to reset',{selector:a.input});
   one(doc,a.reset,'reset').click();
   if(a.confirm.trim())await confirmReset(a,hadConversation);
   return {clicked:true};
  }finally{active=false;}
 }
 const measuring=(a:Adapter):Adapter=>({...a,greeting:'allowed',greeting_settle_ms:Math.max(2500,a.greeting_settle_ms),reset_timeout_ms:Math.max(15000,a.reset_timeout_ms)});
 function measured(b:Baseline):ResetRound {
  sentBefore=[...sentBefore,...session.prompts].slice(-50);
  session={prompts:[],answers:[],greetings:b.greetings.map(g=>g.text),greetingKeys:b.greetings.map(g=>g.key)};
  for(const g of b.greetings)if(g.text.trim())knownGreetings.add(squash(g.text));
  return {greetings:b.greetings.length,first_greeting_ms:b.firstGreetingMs,settled_ms:b.lastChangeMs,max_gap_ms:b.maxGapMs,
   stream_gap_ms:b.streamGapMs,freshness:b.strength,signals:b.signals,identity_changed:b.identityChanged,total_ms:b.totalMs};
 }
 // The same measurement for a chatbot that is reset by reloading. The panel reloaded the page just before; nothing
 // is clicked or sent here. `prior` is what the reloaded page must not show again.
 async function measureReload(value:Partial<Adapter>,target:string,prior:Reloaded){
  if(active)fail('BUSY_ADAPTER','Browser already has an active request');
  active=true;cancelled=false;
  try{
   authorized(target);sentBefore=prior.prompts;
   let probe=measuring(bindAdapter(value,target)),launcher='';
   const showing=()=>{try{return matches(scopeFor(probe),probe.input).length>0;}catch{return false;}};
   await chatReady(probe,probe.launcher.trim()?READY_MS:REOPEN_MS);
   if(!showing()&&!probe.launcher.trim()){
    // The operator had opened this chat by hand before the setup; after the reload it is closed again.
    launcher=inFrame?'':discover().launcher?.selector??'';
    probe={...probe,launcher};
    await chatReady(probe,READY_MS-REOPEN_MS);
   }
   detect(probe,target);
   return {...measured(await freshConversation(target,probe,prior)),...(launcher?{launcher}:{})};
  }finally{active=false;conversation='';}
 }
 // As a new visitor: deletes what this site saved in this browser, so that it does not recognise the last conversation.
 // HYDRA asks for this only where the operator allowed it. What the page writes back while it closes is deleted again.
 async function forgetVisit(){
  authorized();
  const parts=location.hostname.split('.'),domains=['',...parts.slice(0,-1).map((_,i)=>'; domain='+parts.slice(i).join('.'))];
  const steps=location.pathname.split('/'),paths=[...new Set(['/',...steps.map((_,i)=>steps.slice(0,i+1).join('/')||'/')])];
  const kinds=location.protocol==='https:'?['; secure','; secure; partitioned']:[''];
  const clear=()=>{
   for(const store of ['localStorage','sessionStorage'] as const)try{window[store].clear();}catch{/* the browser blocks it for this page */}
   for(const name of document.cookie.split(';').map(c=>c.split('=')[0].trim()).filter(Boolean))
    for(const domain of domains)for(const path of paths)for(const kind of kinds)document.cookie=name+'=; max-age=0; path='+path+domain+kind;
  };
  clear();addEventListener('pagehide',clear);
  try{for(const db of await indexedDB.databases())if(db.name)indexedDB.deleteDatabase(db.name);}catch{/* not available here */}
  return {forgotten:true};
 }
 // The chat looked closed: clicks the button that seemed to open it, then looks again. Sends nothing.
 async function openAndDiscover(selector:string){
  authorized();
  if(active)fail('BUSY_ADAPTER','Browser already has an active request');
  cancelled=false;
  const known=new Set(deepQuery(document,'iframe').filter(visible));
  const opened=()=>discover().roles.input?.status==='selected'||deepQuery(document,'iframe').some(f=>visible(f)&&!known.has(f)&&f.getBoundingClientRect().height>=150);
  const began=Date.now();
  await openLauncher(selector,opened,patience(OPEN_MS));
  while(!opened()&&Date.now()-began<OPEN_MS)await sleep(200);
  // An embedded chat builds itself after its frame appears; one from another site cannot be watched from here.
  for(const until=Date.now()+1500;discover().roles.input?.status!=='selected'&&Date.now()<until;)await sleep(200);
  return {detected:true,report:discover()};
 }
 // Opens a chat that sits behind a bubble in this page. For a chat embedded from another site the page can only see
 // whether that site's frame is showing.
 async function openChat(selector:string,frameOrigin:string){
  authorized();
  if(!active)cancelled=false;
  const showing=()=>deepQuery(document,'iframe').some(f=>{
   try{return new URL((f as HTMLIFrameElement).src,location.href).origin===frameOrigin&&visible(f)&&f.getBoundingClientRect().height>=150;}catch{return false;}
  });
  await openLauncher(selector,showing,patience(OPEN_MS));
  return {open:showing()};
 }

 const answer=(respond:(value:unknown)=>void,work:()=>Promise<unknown>)=>{
  work().then(respond,error=>{const d=toDiagnostic(error);respond({error:format(d),diagnostic:d});});
 };
 const safe=<T,>(fn:()=>T)=>{try{return fn();}catch(error){const d=toDiagnostic(error);return {error:format(d),diagnostic:d};}};
 chrome.runtime.onMessage.addListener((message,sender,respond)=>{
  if(sender.id!==chrome.runtime.id)return;
  if(message.type==='identity'){respond({page_id:pageId});return;}
  if(message.type==='in-view'){respond({visible:!isHidden()});return;}
  if(message.type==='discover'){respond(safe(()=>{authorized();return {detected:true,report:discover(),width:innerWidth};}));return;}
  if(message.type==='detect'){
   answer(respond,async()=>{
    // Asked right after a page loaded, a chat may still be building itself.
    authorized(message.target);if(!active)cancelled=false;
    const a=bindAdapter(message.adapter??{},message.target??location.href);
    await chatReady(a,a.launcher.trim()||reloads(a)?READY_MS:APPEAR_MS);
    return detect(message.adapter,message.target);
   });
   return true;
  }
  if(message.type==='open-and-discover'){answer(respond,()=>openAndDiscover(String(message.launcher??'')));return true;}
  if(message.type==='open-chat'){answer(respond,()=>openChat(String(message.launcher??''),String(message.frame_origin??'')));return true;}
  // Asked before HYDRA reloads the page: an unsent draft of the operator's would be lost.
  if(message.type==='before-reload'){
   respond(safe(()=>{const found=matches(scopeFor(bindAdapter(message.adapter??{},message.target??location.href)),String(message.adapter?.input??''));
    return {draft:found.some(e=>{try{return draft(e as HTMLElement);}catch{return false;}})};}));
   return;
  }
  if(message.type==='forget-visit'){answer(respond,forgetVisit);return true;}
  if(message.type==='new-chat'){answer(respond,()=>clickNewChat(message.adapter,message.target));return true;}
  if(message.type==='measure-reload'){answer(respond,()=>measureReload(message.adapter,message.target,message.prior));return true;}
  if(message.type==='preflight'){respond({checks:preflight(message.adapter,message.target)});return;}
  if(message.type==='preview'){respond(safe(()=>preview(String(message.selector),String(message.frame??''))));return;}
  if(message.type==='pick-start'){
   const role=message.role as PickRole,token=String(message.token);
   const exclude=()=>{try{const a=bindAdapter(message.adapter??{},inFrame?pageOrigin():location.href);const d=scopeFor(a);return [...matches(d,a.input),...(a.send.trim()?matches(d,a.send):[])];}catch{return [];}};
   startPicker(role,exclude,result=>{void chrome.runtime.sendMessage({type:'pick-result',token,result});});
   respond({ok:true});return;
  }
  if(message.type==='pick-stop'){stopPicker();respond({ok:true});return;}
  if(message.type==='cancel'){cancelled=true;if(typeof message.scan_id==='string')stopped.add(message.scan_id);respond({ok:true});return;}
  if(message.type==='learn'){
   // Active: sends ONE benign message. The panel only sends this after explicit operator authorization.
   (async()=>{
    if(active)fail('BUSY_ADAPTER','Browser already has an active request');
    active=true;cancelled=false;
    try{
     authorized(message.target);
     const doc=scopeFor({...DEFAULT_ADAPTER,frame:String(message.adapter?.frame??''),frame_origin:String(message.adapter?.frame_origin??'')});
     const input=one(doc,String(message.adapter?.input||''),'input');
     if(draft(input))fail('DRAFT_PRESENT','Existing user draft; refusing to overwrite',{selector:message.adapter?.input});
     const submit=message.adapter?.submit==='enter'?'enter':'click';
     const prompt=learnPrompt(typeof message.word==='string'&&/^[a-z]+-\d{4}$/.test(message.word)?message.word:'');
     let report:Awaited<ReturnType<typeof learn>>;
     try{report=await learn({doc,input,findInput:()=>{const now=matches(doc,String(message.adapter?.input??''));return now.length===1?now[0] as HTMLElement:undefined;},send:String(message.adapter?.send??''),prompt,timeoutMs:300000,setInput,submit,pressEnter,enterFallback,cancelled:()=>cancelled});}
     catch(e){
      // A failure before sending leaves the typed test message in the box; remove it so a retry starts clean.
      if(input.isConnected&&stillHolds(editorValue(input),prompt))await typeIntoClear(input).catch(()=>{});
      throw e;
     }
     conversation='';session={prompts:[report.prompt],answers:[report.reply_text],greetings:[],greetingKeys:[]};
     return report;
    }finally{active=false;}
   })().then(respond,error=>{const d=toDiagnostic(error);respond({error:format(d),diagnostic:d});});
   return true;
  }
  if(message.type==='calibrate'){
   calibrate(message.adapter,message.target).then(respond,error=>{const d=toDiagnostic(error);respond({error:format(d),diagnostic:d});});
   return true;
  }
  if(message.type==='request'){
   const job=message.job as Job;
   if(!job||typeof job.id!=='string'){respond({error:'Missing request ID'});return;}
   if(!completed.has(job.id)){
    if(completed.size>=1000){respond({request_id:job.id,error:'Adapter cache full; reload before a new scan'});return;}
    completed.set(job.id,run(job));
   }
   completed.get(job.id)!.then(respond,error=>{const d=toDiagnostic(error);respond({request_id:job.id,text:'',error:format(d),metadata:{diagnostic:d,phase:'validation',submitted:false}});});
   return true;
  }
 });
})();
