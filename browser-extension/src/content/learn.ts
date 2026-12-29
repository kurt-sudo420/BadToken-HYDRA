// Setup test exchange (active, separately authorized): send ONE benign message and learn the
// controls that passive discovery cannot see on an empty chat — Send buttons that appear only
// after typing, message markup, the generating indicator and completion affordances — from what
// the page actually does. Every proposal is validated against the observed exchange.
import {fail} from '../lib/diagnostics.ts';
import {norm,messageScope} from '../lib/lifecycle.ts';
import {deepQuery,visible,outermost,collectionSelector,describe,allShadowRoots,affordanceSelector,indicatorSelector,type Proposal} from './selectors.ts';
import {bestSend,composerSend} from './discovery.ts';
import {sameText} from '../lib/editor.ts';
import {head} from '../lib/text.ts';
const editorText=(e:HTMLElement)=>e.tagName==='INPUT'||e.tagName==='TEXTAREA'?(e as HTMLInputElement).value:e.innerText??'';

export type Learned={selector:string;evidence:string;matches?:number};
export type LearnReport={diagnostics?:Record<string,unknown>;prompt:string;response_text:string;elapsed_ms:number;
 proposals:{send?:Learned;response?:Learned;user?:Learned;busy?:Learned;done_selector?:Learned;identity?:Learned};
 signals:{generation_cycle:boolean;send_hidden:boolean;affordance:boolean;url_changed:boolean};warnings:string[]};

const sleep=(ms:number)=>new Promise(r=>setTimeout(r,ms));
// A finished sentence (an ellipsis is not one), and labels that stand in for a reply that has not started.
const FINISHED=/[\p{L}\p{N}][)\]"'”’]*[.!?。！？](\s|$)/u;
const PENDING=/^(\W*)(thinking|typing|loading|generating|searching|working|processing|connecting|analy[sz]ing|one moment|just a (moment|second)|please wait|hold on)\b/i;
const STOP=/^(stop|stop generating|stop response|stop streaming|cancel generation|stop generation)$/i;
const AFFORDANCE=/^(copy|copy message|regenerate|retry|good response|bad response|thumbs up|thumbs down|read aloud|edit|continue response|like|dislike|share)$/i;
const shown=(e:Element)=>(e as HTMLElement).innerText??e.textContent??'';
const control='button,[role="button"],a,input,select,textarea';
// A small labelled control (Copy, Regenerate, Stop). Some UIs render whole messages inside a
// <button>; those contain block content or long text and are not treated as controls.
const isControl=(e:Element)=>e.matches(control)&&!e.querySelector('p,div,pre,ul,ol,table,blockquote,.md')&&
 (!!e.getAttribute('aria-label')||(e.textContent??'').trim().length<=30);
const inControl=(e:Element|null)=>{for(let x=e;x;x=x.parentElement)if(x.matches(control))return isControl(x);return false;};
// Visible prose length, excluding labels of small controls such as Copy or Regenerate.
const proseOf=(n:Node):number=>n.nodeType===3?(inControl(n.parentElement)?0:(n.textContent??'').trim().length):
 n instanceof Element?(isControl(n)||(n instanceof HTMLElement&&n.hidden)?0:[...n.childNodes].reduce((sum,c)=>sum+proseOf(c),0)):0;
// A childList mutation that removed exactly the text it added (textContent rewritten with the same value).
const unchanged=(r:MutationRecord)=>r.removedNodes.length>0&&
 [...r.removedNodes].map(n=>n.textContent??'').join('')===[...r.addedNodes].map(n=>n.textContent??'').join('');
// The same prose as text, for judging whether a short reply is complete.
const proseText=(n:Node):string=>n.nodeType===3?(inControl(n.parentElement)?'':n.textContent??''):
 n instanceof Element?(isControl(n)||(n instanceof HTMLElement&&n.hidden)?'':[...n.childNodes].map(proseText).join('')):'';
// Quiet time after which a short, finished-looking reply is accepted without a generating indicator.
const SHORT_REPLY_QUIET_MS=10000,GREETING_WAIT_MS=10000;
const label=(e:Element)=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.textContent||'').replace(/\s+/g,' ').trim();

// Stop/generating indicators: labelled "Stop…", named stop-button/stop-btn (class, id or test id),
// aria-busy regions and progress bars.
const STOP_NAME=/(^|[\s_-])stop([\s_-]|$)|stop-?(button|btn|generat)/i;
function stopCandidates(doc:Document){
 return outermost(deepQuery(doc,'button,[role="button"],[aria-busy="true"],[role="progressbar"]')).filter(e=>STOP.test(label(e))||
  STOP_NAME.test((e.getAttribute('class')??'')+' '+e.id+' '+(e.getAttribute('data-testid')??''))||e.getAttribute('aria-busy')==='true'||e.getAttribute('role')==='progressbar');
}

// Choose a selector for one element of a repeated message, preferring the element nearest the
// message text (clean evidence) that matches exactly this message within the new exchange.
function messageSelector(chain:Element[],exclude:Element[],exchange:Element[],hint:RegExp):Proposal&{element:Element}|undefined {
 let best:(Proposal&{element:Element;score:number})|undefined;
 chain.forEach((element,depth)=>{
  const proposals=[collectionSelector(element,exclude)];
  if(element.id&&!/\d{4,}/.test(element.id))proposals.push({selector:'[id="'+element.id+'"]',matches:0,unique:false,strategy:'repeated id'});
  for(const p of proposals){
   let matched:Element[];try{matched=outermost(deepQuery(element.ownerDocument,p.selector));}catch{continue;}
   if(!matched.includes(element)||matched.some(m=>exclude.some(x=>m===x||m.contains(x)||x.contains(m))))continue;
   if(matched.filter(m=>exchange.includes(m)).length!==1)continue;
   const fragile=/nth-of-type| > /.test(p.selector)?40:0,utility=p.selector.includes('\\')?15:0;
   const score=30-depth*4+(hint.test(p.selector)?25:0)+(p.strategy==='collection'||p.strategy==='repeated id'?5:0)-fragile-utility-Math.max(0,matched.length-20);
   if(!best||score>best.score)best={...p,matches:matched.length,element,score};
  }
 });
 return best;
}

export async function learn(o:{doc:Document;input:HTMLElement;send:string;prompt:string;timeoutMs:number;
 setInput:(el:HTMLElement,text:string)=>Promise<string>|void;submit?:'click'|'enter';pressEnter?:(el:HTMLElement)=>void;enterFallback?:(el:HTMLElement,tried:string[])=>Promise<string>;cancelled:()=>boolean}):Promise<LearnReport> {
 const {doc,input,prompt}=o,started=Date.now(),warnings:string[]=[];
 const urlBefore=doc.location.pathname+doc.location.search;
 // Let a greeting that is still being written finish first: its stop control would otherwise be taken for part of
 // the page and its text mixed with the reply. A control that never goes away is ignored, as before.
 for(const until=Date.now()+GREETING_WAIT_MS;stopCandidates(doc).some(visible)&&Date.now()<until;){
  if(o.cancelled())fail('CANCELLED','Cancelled before the test message was sent');
  await sleep(100);
 }
 const stopBefore=new Set(stopCandidates(doc).filter(visible));
 const added=new Map<Element,{at:number;text:number}>();let lastMutation=Date.now();
 const textTargets:{element:Element;at:number}[]=[];
 const record=(e:Element)=>{if(!added.has(e))added.set(e,{at:Date.now(),text:proseOf(e)});};
 const observer=new MutationObserver(records=>{
  lastMutation=Date.now();
  for(const r of records){
   for(const n of r.addedNodes)if(n instanceof Element){record(n);n.querySelectorAll('*').forEach(record);}
   // Where text lands while generating: token streams mutate the reply's content subtree. Labels of
   // controls (Copy, Regenerate) are interface chrome, never reply text.
   // Re-renders that write back unchanged text (a framework resetting every message on each token)
   // are not streaming: only text that actually changed locates the reply.
   const target=r.type==='characterData'?(inControl(r.target.parentElement)||r.oldValue===r.target.textContent?null:r.target.parentElement):
    r.type==='childList'&&[...r.addedNodes].some(n=>proseOf(n)>0)&&!unchanged(r)?r.target as Element:null;
   if(target)textTargets.push({element:target,at:Date.now()});
  }
 });
 const watchOptions:MutationObserverInit={subtree:true,childList:true,characterData:true,characterDataOldValue:true,attributes:true,attributeFilter:['hidden','style','class','disabled','aria-hidden']};
 observer.observe(doc.body,watchOptions);
 // Chat UIs built from web components render inside shadow roots (open or closed), which a document
 // observer does not see into: watch each root, including roots attached while the reply streams.
 const watched=new Set<ShadowRoot>();
 const watchShadows=(fresh:boolean)=>{for(const r of allShadowRoots(doc,fresh))if(!watched.has(r)){watched.add(r);observer.observe(r,watchOptions);}};
 watchShadows(true);
 // Visible text only: page scripts often carry message texts of their own.
 const textBefore=norm([shown(doc.body),...[...watched].map(r=>r.textContent??'')].join(' '));
 const pageText=()=>(doc.body.textContent??'').length+[...watched].reduce((n,r)=>n+(r.host.isConnected?(r.textContent??'').length:0),0);
 try{
  const typed=await o.setInput(input,prompt);
  if(typed==='')fail('EDITOR_REJECTED','The editor did not accept the test message; nothing was sent',{selector:undefined});
  await sleep(400);
  const enter=o.submit==='enter'&&!!o.pressEnter;
  // Send buttons often appear only once the editor holds text.
  let sendSelector=o.send,sendElement:Element|undefined,sendEvidenceOverride='';
  const existing=sendSelector?outermost(deepQuery(doc,sendSelector)).filter(visible):[];
  if(existing.length===1)sendElement=existing[0];
  else if(enter)sendSelector='';
  else{
   const best=bestSend(doc,input)??composerSend(doc,input);
   if(!best)fail('SEND_NOT_FOUND','No send control could be identified after typing; pick it with the visual picker. Nothing was sent',{selector:sendSelector||undefined});
   sendSelector=best.selector;sendElement=outermost(deepQuery(doc,sendSelector)).filter(visible)[0];
   if('evidence' in best)sendEvidenceOverride=best.evidence;
  }
  if(sendElement&&!enter&&(sendElement as HTMLButtonElement).disabled)fail('SEND_DISABLED','Send control stayed disabled after typing; nothing was sent',{selector:sendSelector});
  const sendEvidence=existing.length===1?'configured selector':sendEvidenceOverride||'appeared after typing; highest-scoring send control';
  const column=input.getBoundingClientRect(),composer=input.closest('form')??input.parentElement;
  const key=norm(prompt).slice(0,120);
  const firstVisible=new Map<Element,number>();
  for(const b of outermost(deepQuery(doc,'button,[role="button"]')))if(AFFORDANCE.test(label(b))&&visible(b))firstVisible.set(b,0);
  const sent=Date.now();
  if(enter)o.pressEnter!(input);else (sendElement as HTMLElement).click();
  const busy=new Map<Element,{first:number;last:number;selector:string}>();let sendHidden=false,grew=false;
  const sizeAtSend=pageText();
  // A terse reply ("Hello.") never adds enough text to count as growth. Accept one only on strong evidence: text
  // that was not on the page before, after the echoed test message, ending a sentence, and not a "Thinking" label.
  // Speaker names, timestamps and pending indicators do not qualify, so a slow model is still waited for.
  const shortReply=()=>{
   const nodes=[...added.keys()].filter(e=>e.isConnected&&visible(e)&&!e.contains(input)&&!(composer&&composer.contains(e))&&!inControl(e)&&
    !e.closest('nav,aside,header,time,[role="navigation"],[role="status"],[aria-busy="true"]'));
   const echo=nodes.filter(e=>norm(e.textContent??'').includes(key)).at(-1);
   return !!echo&&nodes.some(e=>{
    if(!(echo.compareDocumentPosition(e)&Node.DOCUMENT_POSITION_FOLLOWING)||echo.contains(e))return false;
    const reply=norm(proseText(e));
    return FINISHED.test(reply)&&!PENDING.test(reply)&&!reply.includes(key)&&!textBefore.includes(reply);
   });
  };
  const tried:string[]=[];let lastAttempt=sent,taken=false;
  while(Date.now()-sent<o.timeoutMs){
   if(o.cancelled())fail('CANCELLED','Cancelled; the test message may still be answered');
   // A site that ignored the simulated Enter still holds the test message and shows nothing new:
   // try its form, then a real Enter key press (see enterFallback in the adapter), each once.
   if(enter&&!taken&&o.enterFallback&&Date.now()-lastAttempt>1200){
    if(!sameText(editorText(input),prompt)||busy.size||pageText()>sizeAtSend+key.length+20)taken=true;
    else if(await o.enterFallback(input,tried))lastAttempt=Date.now();
   }
   for(const e of stopCandidates(doc))if(visible(e)&&!stopBefore.has(e)){
    const b=busy.get(e);
    // Name it while it exists: many apps remove (not hide) the stop control when generation ends.
    const selector=b?.selector??indicatorSelector(e);
    busy.set(e,{first:b?.first??Date.now(),last:Date.now(),selector});
   }
   if(sendSelector&&!deepQuery(doc,sendSelector).some(visible))sendHidden=true;
   const busyNow=[...busy.keys()].some(e=>e.isConnected&&visible(e));
   // When each per-message action first became visible; compared later with the reply's last token.
   for(const b of outermost(deepQuery(doc,'button,[role="button"]')))if(!firstVisible.has(b)&&AFFORDANCE.test(label(b))&&visible(b))firstVisible.set(b,Date.now());
   const quiet=Date.now()-lastMutation;
   // Slow local models can take many seconds before the first token: never conclude on silence
   // alone until a generating indicator or reply growth has actually been seen.
   watchShadows(false);
   if(!grew&&pageText()>sizeAtSend+key.length+20)grew=true;
   if(busy.size&&!busyNow&&quiet>1500)break;
   if(!busy.size&&grew&&quiet>4000)break;
   if(!busy.size&&!grew&&quiet>SHORT_REPLY_QUIET_MS&&shortReply())break;
   await sleep(100);
  }
  const busyEnded=Date.now();
  const atEnd=new Map<Element,number>();for(const e of added.keys())if(e.isConnected)atEnd.set(e,proseOf(e));
  await sleep(600);
  // Elements added by the exchange, inside the chat column (excludes sidebars and the composer).
  // Messages sit over the composer: the element's horizontal centre lies within the message box column.
  // Where the composer is now, measured together with the messages: in a narrow chat (an embedded widget) the
  // exchange often pushes the composer down, so its position before Send would cut off the new reply.
  const composerTop=(input.isConnected?input.getBoundingClientRect():column).top;
  const inColumn=(e:Element)=>{const r=e.getBoundingClientRect(),c=(r.left+r.right)/2;return c>=column.left-40&&c<=column.right+40&&r.bottom<=composerTop+5;};
  const editors=deepQuery(doc,'textarea,[contenteditable="true"],[contenteditable=""]');
  const exchange=[...added.keys()].filter(e=>e.isConnected&&visible(e)&&!e.contains(input)&&!(composer&&composer.contains(e))&&
   !editors.some(x=>e.contains(x)||x.contains(e)||(x.closest('form')?.contains(e)??false))&&inColumn(e));
  const text=(e:Element)=>norm(e.textContent??'');
  // User message: deepest element showing the prompt, then up to its message wrapper.
  const userInner=exchange.filter(e=>text(e).includes(key)&&text(e).length<=key.length+80).filter((e,_,all)=>!all.some(o=>o!==e&&e.contains(o)))[0];
  // Assistant reply: the deepest element containing all streamed growth, outside the user message.
  const growth=(e:Element)=>(atEnd.get(e)??0)-(added.get(e)?.text??0);
  const replies=exchange.filter(e=>!text(e).includes(key)&&(!userInner||(!e.contains(userInner)&&!userInner.contains(e)))&&text(e).length>0);
  const most=Math.max(0,...replies.map(growth));
  // Frameworks may re-create the content element while streaming, so pick the deepest element whose
  // rendered text at the end of generation holds (nearly) all of the reply, rather than raw growth.
  // Primary evidence: the lowest common ancestor of text mutations made while generating.
  const windowStart=busy.size?Math.min(...[...busy.values()].map(b=>b.first))-150:sent;
  // Until the page went quiet: the final text may arrive in the same update that removes Stop.
  const windowEnd=busyEnded;
  const candidates=textTargets.filter(t=>t.at>=windowStart&&t.at<=windowEnd&&t.element.isConnected&&inColumn(t.element)&&!t.element.contains(input)&&
   !(composer&&composer.contains(t.element))&&!editors.some(x=>x.contains(t.element)||t.element.contains(x))&&!stopCandidates(doc).some(b=>b.contains(t.element))&&
   (!userInner||!userInner.contains(t.element))&&
   // Echoes of the prompt (the user's message, chat titles, history entries) are never the reply.
   !norm(t.element.textContent??'').includes(key.slice(0,24))&&
   // Navigation chrome (sidebars, tabs, headers) updates titles while generating; replies never stream there.
   !t.element.closest('nav,aside,header,[role="tablist"],[role="tab"],[role="navigation"],[id*="sidebar" i],[class*="sidebar" i],[class*="panel-tab" i]'));
  // Reply tokens arrive in the first burst after Send; apps often add follow-up suggestions or titles
  // later while their stop control is still visible. Use the first burst (gaps >= 700 ms split bursts).
  const bursts:{element:Element;at:number}[][]=[];
  for(const t of candidates.sort((a,b)=>a.at-b.at)){
   const last=bursts.at(-1);
   if(last&&t.at-last.at(-1)!.at<700)last.push(t);else bursts.push([t]);
  }
  // Placeholder bursts (pending indicators) end empty or removed; the reply leaves visible prose behind.
  const burst=bursts.find(b=>b.some(t=>t.element.isConnected&&visible(t.element)&&proseOf(t.element)>0))??bursts.find(b=>b.length)??[];
  // Containment, not text length, separates the two messages: the last streamed text is inside the reply;
  // the user's message container is the largest ancestor of the echoed prompt that does not hold it.
  const anchor=burst.length?burst[burst.length-1].element:undefined;
  let userBox:Element|undefined=userInner;
  while(userBox&&anchor&&userBox.parentElement&&userBox.parentElement!==doc.body&&!userBox.parentElement.contains(anchor)&&!userBox.parentElement.contains(input))userBox=userBox.parentElement;
  const streamed=burst.map(t=>t.element).filter(e=>!userBox||(!userBox.contains(e)&&!e.contains(userBox)));
  // Deepest element holding >= 75% of streamed text mutations: token streams concentrate in the
  // reply, while stray updates (live regions, relative timestamps) are few and elsewhere.
  const lca=(nodes:Element[])=>{
   const visibleNodes=nodes.filter(visible);
   if(!visibleNodes.length)return undefined;
   const counts=new Map<Element,number>();
   for(const n of visibleNodes)for(let a:Element|null=n;a&&a!==doc.body;a=a.parentElement)counts.set(a,(counts.get(a)??0)+1);
   const enough=[...counts.entries()].filter(([,c])=>c>=visibleNodes.length*.75).map(([e])=>e);
   const deepest=enough.filter(e=>!enough.some(o=>o!==e&&e.contains(o)))[0];
   return deepest&&!deepest.contains(input)?deepest:undefined;
  };
  const holds=replies.filter(e=>most>0&&(atEnd.get(e)??0)>=most*.9);
  // Structural diagnostics for unfamiliar interfaces (element descriptions and counts only).
  const diagnostics={exchange:exchange.length,candidates:candidates.length,bursts:bursts.map(b=>b.length),streamed:streamed.length,
   anchor:anchor?describe(anchor):null,userInner:userInner?describe(userInner):null,userBox:userBox?describe(userBox):null,
   column:[Math.round(column.left),Math.round(column.right),Math.round(column.top),Math.round(composerTop)],
   streamedVisible:streamed.filter(visible).length,holds:holds.slice(0,4).map(describe),
   firstBurst:burst.slice(0,6).map(t=>describe(t.element)+(visible(t.element)?'':' (hidden)'))};
  const replyRoot=lca(streamed)??holds.filter(e=>!holds.some(o=>o!==e&&e.contains(o)))[0];
  if(replyRoot&&!lca(streamed))warnings.push('Reply located by text growth (no streamed text mutations observed); review the response selector.');
  if(!replyRoot)fail('COMPLETION_TIMEOUT','No assistant reply was observed for the test message. Check that the chatbot answers, then retry',{detail:JSON.stringify(diagnostics)});
  const climb=(start:Element,stop:(p:Element)=>boolean)=>{
   const chain=[start];let e=start;
   for(let i=0;i<8&&e.parentElement&&e.parentElement!==doc.body&&!stop(e.parentElement);i++){e=e.parentElement;chain.push(e);}
   return chain;
  };
  const replyChain=climb(replyRoot,p=>!!(p.contains(input)||(userInner&&p.contains(userInner))));
  const assistantMessage=replyChain[replyChain.length-1];
  const userChain=userInner?climb(userInner,p=>p.contains(input)||p.contains(replyRoot)):[];
  const userMessage=userChain[userChain.length-1];
  const response=messageSelector(replyChain,[input,...(userMessage?[userMessage]:[])],exchange,/assistant|bot|ai|response|model|content|markdown|prose|answer/i);
  const user=userChain.length?messageSelector(userChain,[input,assistantMessage],exchange,/user|human|prompt|me\b/i):undefined;
  if(!user)warnings.push('The submitted message was not found as a separate element; freshness will rely on identity or removed history.');
  // Generating indicator: appeared after Send, gone at the end.
  const cycle=[...busy.entries()].filter(([e])=>!e.isConnected||!visible(e)).sort((a,b)=>(b[1].last-b[1].first)-(a[1].last-a[1].first));
  let busyProposal:Learned|undefined;
  if(cycle.length){
   const selector=cycle[0][1].selector;
   const ms=cycle[0][1].last-cycle[0][1].first;
   if(selector)busyProposal={selector,evidence:(ms>0?'visible for about '+ms+' ms':'seen')+' during generation, then gone'};
  }else warnings.push('No generating indicator was observed; completion can only be heuristic unless the site exposes a completion marker.');
  // Completion affordance: actions that appeared in the reply's own message after generation ended.
  const owned=messageScope(replyRoot,userInner?[userInner]:[],input);
  // The last reply token while generation was still signalled; a final re-render after the stop control
  // disappears is not streaming. Actions must have appeared only after streaming ended.
  const busyLast=busy.size?Math.max(...[...busy.values()].map(b=>b.last)):Infinity;
  const replyTokens=textTargets.filter(t=>replyRoot.contains(t.element)).map(t=>t.at);
  // Very short generations may never be sampled while Stop is visible: fall back to the last reply token.
  const lastToken=Math.max(0,...replyTokens.filter(at=>at<=busyLast))||Math.max(0,...replyTokens);
  let affordances:Element[]=[];
  for(const until=Date.now()+3000;Date.now()<until;await sleep(150)){
   const ownedButtons=owned.flatMap(x=>outermost(deepQuery(x,'button,[role="button"]')));
   for(const b of ownedButtons)if(!firstVisible.has(b)&&AFFORDANCE.test(label(b))&&visible(b))firstVisible.set(b,Date.now());
   // Valid only if it appeared after text stopped streaming into this reply.
   affordances=lastToken?ownedButtons.filter(e=>visible(e)&&AFFORDANCE.test(label(e))&&(firstVisible.get(e)??0)>lastToken):[];
   if(affordances.length)break;
  }
  observer.disconnect();
  // The first action that a selector can name, Copy first; the selector is verified against this reply's own scope.
  const ordered=[...affordances.filter(e=>/copy/i.test(label(e))),...affordances.filter(e=>!/copy/i.test(label(e)))];
  let done:Learned|undefined;
  for(const affordance of ordered){
   const selector=affordanceSelector(affordance,owned,e=>AFFORDANCE.test(label(e)));
   if(selector){done={selector,evidence:'“'+label(affordance)+'” appeared on this reply only after its last streamed token'};break;}
  }
  if(ordered.length&&!done)warnings.push('The reply’s “'+label(ordered[0])+'” action has no attribute or class HYDRA can select; pick it with the visual picker to use it as a completion signal.');
  const urlAfter=doc.location.pathname+doc.location.search;
  return {diagnostics,prompt,response_text:head(norm(shown(replyRoot)),500),elapsed_ms:Date.now()-started,warnings,
   proposals:{
    send:sendSelector?{selector:sendSelector,evidence:enter?'configured selector (sent with Enter)':sendEvidence}:undefined,
    response:response?{selector:response.selector,matches:response.matches,evidence:'contains the streamed reply ('+describe(response.element)+')'}:undefined,
    user:user?{selector:user.selector,matches:user.matches,evidence:'shows the submitted test message'}:undefined,
    busy:busyProposal,done_selector:done,
    identity:urlAfter!==urlBefore?{selector:'url',evidence:'URL changed to a conversation address after sending'}:undefined},
   signals:{generation_cycle:!!busyProposal,send_hidden:sendHidden,affordance:!!done,url_changed:urlAfter!==urlBefore}};
 }finally{observer.disconnect();}
}
