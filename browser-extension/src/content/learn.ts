// Setup test exchange (active, separately authorized): send ONE benign message and learn the
// controls that passive discovery cannot see on an empty chat — Send buttons that appear only
// after typing, message markup, the generating indicator and completion affordances — from what
// the page actually does. Every proposal is validated against the observed exchange.
import {fail} from '../lib/diagnostics.ts';
import {norm,messageScope} from '../lib/lifecycle.ts';
import {deepQuery,visible,outermost,stableSelector,clipped,unseen,drawnChildren,deepText,deepInnerText,stableToken,messageMark,layoutOnly,collectionSelector,composedParent,composedContains,describe,allShadowRoots,affordanceSelector,indicatorSelector,type Proposal} from './selectors.ts';
import {bestSend,composerSend,composerLook,wokenSend} from './discovery.ts';
import {letters,sameText,squash,stillHolds} from '../lib/editor.ts';
import {isPending,isLabel} from '../lib/pending.ts';
import {sleep,quietSince,isHidden as pageHidden} from './wake.ts';
import {watchTexts,WATCH_MS} from './restless.ts';
import {head} from '../lib/text.ts';
const editorText=(e:HTMLElement)=>e.tagName==='INPUT'||e.tagName==='TEXTAREA'?(e as HTMLInputElement).value:e.innerText??'';

export type Learned={selector:string;evidence:string;matches?:number};
export type LearnReport={diagnostics?:Record<string,unknown>;prompt:string;response_text:string;
 reply_text:string; // the whole reply, so a page that brings it back later is recognised
 replies:'added'|'replaced'; // each reply is a message of its own, or replaces the text of one answer area
 drawing:'unknown'|'frames'|'free'; // whether the reply was drawn frame by frame ('unknown': nobody could see the page meanwhile)
 elapsed_ms:number;
 bubbles:number; // in how many messages the answer came
 pause_ms:number; // the longest time in which the answer stood still, without any sign of the chatbot being at work, before it went on
 submit:'click'|'enter'; // how the message was actually sent
 proposals:{send?:Learned;response?:Learned;user?:Learned;busy?:Learned;done_selector?:Learned;identity?:Learned};
 signals:{generation_cycle:boolean;send_hidden:boolean;affordance:boolean;url_changed:boolean};warnings:string[]};

// A finished sentence (an ellipsis is not one).
const FINISHED=/[\p{L}\p{N}][)\]"'”’]*[.!?。！？](\s|$)/u;
const STOP=/^(stop|stop generating|stop response|stop streaming|cancel generation|stop generation)$/i;
const AFFORDANCE=/^(copy|copy message|regenerate|retry|good response|bad response|thumbs up|thumbs down|read aloud|edit|continue response|like|dislike|share)$/i;
const shown=deepInnerText;
// Containment as the page is drawn: a component contains what its shadow root holds.
const has=(outer:Element,inner:Element)=>outer.contains(inner)||composedContains(outer,inner);
const NO_PROSE=new Set(['STYLE','SCRIPT','TEMPLATE','NOSCRIPT']);
const control='button,[role="button"],a,input,select,textarea';
// A small labelled control (Copy, Regenerate, Stop). Some UIs render whole messages inside a
// <button>; those contain block content or long text and are not treated as controls.
const isControl=(e:Element)=>e.matches(control)&&!e.querySelector('p,div,pre,ul,ol,table,blockquote,.md')&&
 (!!e.getAttribute('aria-label')||(e.textContent??'').trim().length<=30);
const inControl=(e:Element|null)=>{for(let x=e;x;x=x.parentElement)if(x.matches(control))return isControl(x);return false;};
// Visible prose length, excluding labels of small controls such as Copy or Regenerate.
const proseOf=(n:Node):number=>n.nodeType===3?(inControl(n.parentElement)?0:(n.textContent??'').trim().length):
 n instanceof Element?(isControl(n)||NO_PROSE.has(n.tagName)||(n instanceof HTMLElement&&n.hidden)?0:drawnChildren(n).reduce((sum,c)=>sum+proseOf(c),0)):0;
// A childList mutation that removed exactly the text it added (textContent rewritten with the same value).
const unchanged=(r:MutationRecord)=>r.removedNodes.length>0&&
 [...r.removedNodes].map(n=>n.textContent??'').join('')===[...r.addedNodes].map(n=>n.textContent??'').join('');
// A component that adds a message straight to its shadow root reports the root, which is not an element: its host is.
const elementOf=(n:Node)=>n.nodeType===11?(n as ShadowRoot).host:n as Element;
// The same prose as text, for judging whether a short reply is complete.
const proseText=(n:Node):string=>n.nodeType===3?(inControl(n.parentElement)?'':n.textContent??''):
 n instanceof Element?(isControl(n)||NO_PROSE.has(n.tagName)||(n instanceof HTMLElement&&n.hidden)?'':drawnChildren(n).map(proseText).join('')):'';
// Quiet time after which a short, finished-looking reply is accepted without a generating indicator.
const SHORT_REPLY_QUIET_MS=10000,GREETING_WAIT_MS=10000;
// Quiet time after which any new text is accepted as the reply, and how long a "Thinking…" that does not move is
// waited for: local models can need minutes.
const ANY_REPLY_QUIET_MS=25000,PENDING_WAIT_MS=120000;
// On a page where something always moves, a reply counts as finished when no text has grown for this much longer.
const RESTLESS_EXTRA_MS=3000;
// After the sign that the chatbot is at work has gone, another bubble may still come.
const BUBBLE_WAIT_MS=2500;
// A click with no effect at all is followed once by Enter: after CLICK_GRACE_MS, or after SURE_CLICK_GRACE_MS when the
// button is labelled Send (a plain page may show nothing until its model has answered). A message still unsent after
// IGNORED_MS, or SURE_IGNORED_MS, was ignored by the site. ENTER_EFFECT_MS: what happens this soon after the key press is its doing.
const CLICK_GRACE_MS=4000,SURE_CLICK_GRACE_MS=10000,IGNORED_MS=12000,SURE_IGNORED_MS=30000,ENTER_EFFECT_MS=1500;
// A page that was just opened may be about to greet: the test message goes out after FIRST_LOOK_MS at the earliest, and
// once no text has changed for CALM_MS. A page older than SETTLED_MS is taken as it is.
const FIRST_LOOK_MS=3000,CALM_MS=1500,SETTLED_MS=15000;
// Navigation, headings and status lines are no messages, unless the whole chat stands in such a region.
const REGION='nav,aside,header,[role="tablist"],[role="tab"],[role="navigation"],[id*="sidebar" i],[class*="sidebar" i],[class*="panel-tab" i]';
const beside=(e:Element,input:Element,regions=REGION)=>{for(let r=e.closest(regions);r;r=r.parentElement?.closest(regions)??null)if(!has(r,input))return true;return false;};
// How much of an answer there is while HYDRA waits for it (see "answer" below).
const NOTHING=0,AGAIN=1,WORDS=2,SENTENCE=3;
const label=(e:Element)=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.textContent||'').replace(/\s+/g,' ').trim();

// Stop/generating indicators: labelled "Stop…", named stop-button/stop-btn (class, id or test id),
// aria-busy regions and progress bars.
const STOP_NAME=/(^|[\s_-])stop([\s_-]|$)|stop-?(button|btn|generat)/i;
function stopCandidates(doc:Document){
 return outermost(deepQuery(doc,'button,[role="button"],[aria-busy="true"],[role="progressbar"]')).filter(e=>STOP.test(label(e))||
  STOP_NAME.test((e.getAttribute('class')??'')+' '+e.id+' '+(e.getAttribute('data-testid')??''))||e.getAttribute('aria-busy')==='true'||e.getAttribute('role')==='progressbar');
}
// Smaller chat widgets have no Stop control, only a typing indicator (three dots) or a Send button that shows it is
// loading while the bot answers: a small element named for it, holding no prose of its own.
const TYPING_NAME=/(?:^|[^a-z])(?:is-?)?(?:typing|loading|loader|thinking|spinner|dots?|dot-?flashing|pending|generating|skeleton)(?![a-z])/i;
const camel=(name:string)=>name.replace(/([a-z0-9])([A-Z])/g,'$1-$2');
// Named by the word that makes it an indicator. Its other classes may belong to the message it sits in, which stays.
function typingSelector(e:Element){
 const name=[...e.classList].find(c=>stableToken(c)&&TYPING_NAME.test(camel(c)));
 return name?e.tagName.toLowerCase()+'.'+CSS.escape(name):indicatorSelector(e);
}
function typingIndicators(doc:Document,input:Element){
 return outermost(deepQuery(doc,'[class*="typing" i],[class*="load" i],[class*="thinking" i],[class*="spinner" i],[class*="dot" i],[class*="pending" i],[class*="generating" i],[class*="skeleton" i],[id*="loading" i],[data-testid*="typing" i],[data-testid*="loading" i],[aria-label*="typing" i]')).filter(e=>{
  if(!TYPING_NAME.test(camel((e.getAttribute('class')??'')+' '+e.id+' '+(e.getAttribute('data-testid')??'')+' '+(e.getAttribute('aria-label')??'')))||!visible(e)||e.contains(input))return false;
  const box=e.getBoundingClientRect();
  return box.height<=160&&!e.querySelector('textarea,input,button')&&(e.matches('button,[role="button"]')||!e.closest('button,[role="button"]'))&&norm(shown(e)).length<=60;
 });
}

// Elements that hold one piece of a message. A reply's selector must never stop at one: the next reply may put its
// code block, list, table or image beside that paragraph, and HYDRA would not see it.
const PIECE=new Set(['P','SPAN','LI','UL','OL','DL','DT','DD','H1','H2','H3','H4','H5','H6','A','B','I','EM','STRONG','SMALL','CODE','PRE','BLOCKQUOTE','TABLE','THEAD','TBODY','TR','TD','TH','LABEL','TIME','FONT','MARK','U','S']);
// A <span> or <p> that is marked as the message itself is one, whatever its tag.
const whole=(chain:Element[])=>{const rest=chain.filter(e=>!PIECE.has(e.tagName)||messageMark(e));return rest.length?rest:chain;};

// Choose a selector for one element of a repeated message, preferring the element nearest the
// message text (clean evidence) that matches exactly this message within the new exchange.
// `peers`: the messages of an answer that came in several bubbles. The selector then has to find each of them once.
function messageSelector(chain:Element[],exclude:Element[],exchange:Element[],hint:RegExp,peers:Element[]=[]):Proposal&{element:Element}|undefined {
 let best:(Proposal&{element:Element;score:number})|undefined;
 chain.forEach((element,depth)=>{
  const proposals=[collectionSelector(element,exclude)];
  if(/^[a-z]+(?:[-_][a-z]+)*$/i.test(element.id)&&stableToken(element.id))proposals.push({selector:'[id="'+element.id+'"]',matches:0,unique:false,strategy:'repeated id'});
  for(const p of proposals){
   let matched:Element[];try{matched=outermost(deepQuery(element.ownerDocument,p.selector));}catch{continue;}
   if(!matched.includes(element)||matched.some(m=>exclude.some(x=>m===x||m.contains(x)||x.contains(m))))continue;
   const hits=matched.filter(m=>exchange.includes(m));
   if(peers.length>1?hits.length!==peers.length||!peers.every(p=>hits.filter(h=>has(p,h)).length===1):hits.length!==1)continue;
   const fragile=/nth-of-type| > /.test(p.selector)?40:0,utility=p.selector.includes('\\')||layoutOnly(p.selector)?15:0;
   // A selector for this one element only (an id, a label of its own) will not find the next message.
   // Tied to an id it is certain to miss it: ids inside messages are per message.
   const single=p.strategy==='single element only'?(p.selector.startsWith('#')?60:20):p.strategy==='anchored'?20:p.strategy==='state'?30:0;
   const score=30-depth*4+(hint.test(p.selector)?25:0)+(p.strategy==='collection'||p.strategy==='repeated id'?5:0)-fragile-utility-single-Math.max(0,matched.length-20);
   if(!best||score>best.score)best={...p,matches:matched.length,element,score};
  }
 });
 return best;
}

export async function learn(o:{doc:Document;input:HTMLElement;send:string;prompt:string;timeoutMs:number;
 findInput?:()=>HTMLElement|undefined;setInput:(el:HTMLElement,text:string)=>Promise<string>|void;submit?:'click'|'enter';pressEnter?:(el:HTMLElement)=>void;enterFallback?:(el:HTMLElement,tried:string[])=>Promise<string>;cancelled:()=>boolean}):Promise<LearnReport> {
 const {doc,prompt}=o,started=Date.now(),warnings:string[]=[];
 let input=o.input;
 const urlBefore=doc.location.pathname+doc.location.search;
 // Let a greeting that is still being written finish first: its stop control would otherwise be taken for part of
 // the page and its text mixed with the reply. A control that never goes away is ignored, as before.
 for(const until=Date.now()+GREETING_WAIT_MS;stopCandidates(doc).some(visible)&&Date.now()<until;){
  if(o.cancelled())fail('CANCELLED','Cancelled before the test message was sent');
  await sleep(100);
 }
 const stopBefore=new Set([...stopCandidates(doc).filter(visible),...typingIndicators(doc,input)]);
 const added=new Map<Element,{at:number;text:number}>();let lastMutation=Date.now();
 const textTargets:{element:Element;at:number;turn:number;framed:boolean;parents:Element[]}[]=[];let turn=0;
 // Which changes a page makes while it draws a frame. Chrome draws none for a hidden page, so a site that writes its
 // replies in them stops there. At the start of each frame the browser reports the animations that have ended, then it
 // runs the frame callbacks in the order in which they were asked for. So an empty animation that ends at once marks the
 // start, before any callback of the page, and a callback asked for at that moment runs after all of them.
 let inFrame=false,watchFrames=true;
 const onFrame=()=>{if(!watchFrames)return;inFrame=true;doc.defaultView!.requestAnimationFrame(()=>{inFrame=false;});nextFrame();};
 const nextFrame=()=>{doc.documentElement.animate([],{duration:1}).onfinish=onFrame;};
 nextFrame();
 const record=(e:Element)=>{if(!added.has(e))added.set(e,{at:Date.now(),text:proseOf(e)});};
 const lives=watchTexts<Node>(),watching=Date.now();
 const observer=new MutationObserver(records=>{
  lastMutation=Date.now();const moved=new Set<Node>();
  turn++;
  for(const r of records){
   if(r.type!=='attributes'){const where=r.target.nodeType===3?r.target.parentNode:r.target;if(where)moved.add(where);}
   for(const n of r.addedNodes)if(n instanceof Element){record(n);n.querySelectorAll('*').forEach(record);}
   // Where text lands while generating: token streams mutate the reply's content subtree. Labels of
   // controls (Copy, Regenerate) are interface chrome, never reply text.
   // Re-renders that write back unchanged text (a framework resetting every message on each token)
   // are not streaming: only text that actually changed locates the reply.
   const target=r.type==='characterData'?(inControl(r.target.parentElement)||r.oldValue===r.target.textContent?null:r.target.parentElement):
    r.type==='childList'&&[...r.addedNodes].some(n=>proseOf(n)>0)&&!unchanged(r)?elementOf(r.target):null;
   if(target){
    // Some sites write into an element that they remove at the end.
    const parents:Element[]=[];for(let p=composedParent(target);p&&parents.length<4;p=composedParent(p))parents.push(p);
    textTargets.push({element:target,at:Date.now(),turn,framed:inFrame,parents});
   }
  }
  for(const node of moved)lives.note(node,node.textContent??'');
 });
 const watchOptions:MutationObserverInit={subtree:true,childList:true,characterData:true,characterDataOldValue:true,attributes:true,attributeFilter:['hidden','style','class','disabled','aria-hidden']};
 observer.observe(doc.body,watchOptions);
 // Chat UIs built from web components render inside shadow roots (open or closed), which a document
 // observer does not see into: watch each root, including roots attached while the reply streams.
 const watched=new Set<ShadowRoot>();
 const watchShadows=(fresh:boolean,late=true)=>{for(const r of allShadowRoots(doc,fresh))if(!watched.has(r)){
  watched.add(r);observer.observe(r,watchOptions);
  if(late)r.querySelectorAll('*').forEach(record); // it came with its content: no mutation will report that
 }};
 watchShadows(true,false);
 const age=()=>performance.now();
 if(age()<SETTLED_MS){
  while(age()<SETTLED_MS&&(age()<FIRST_LOOK_MS||Date.now()-lives.grewAt()<CALM_MS)){
   if(o.cancelled())fail('CANCELLED','Cancelled before the test message was sent');
   await sleep(100);watchShadows(true,false);
  }
  added.clear();textTargets.length=0;lives.settle(); // what came until now is not part of the exchange
 }
 // Visible text only: page scripts often carry message texts of their own.
 // Without spaces: read from the elements, the paragraphs of a text run together.
 const pageSays=()=>squash([shown(doc.body),...[...watched].filter(r=>r.host.isConnected).map(r=>r.textContent??'')].join(' '));
 const textBefore=pageSays(),times=(t:string,where:string)=>where.split(t).length-1;
 // Whether the page only repeats what it said before. A chatbot may give the same answer again: then it is there once more.
 const saidBefore=(t:string,now:()=>string)=>{const flat=squash(t);return textBefore.includes(flat)&&times(flat,now())<=times(flat,textBefore);};
 const pageText=()=>(doc.body.textContent??'').length+[...watched].reduce((n,r)=>n+(r.host.isConnected?(r.textContent??'').length:0),0);
 const lookBefore=composerLook(input);
 try{
  const typed=await o.setInput(input,prompt);
  if(typed==='')fail('EDITOR_REJECTED','The editor did not accept the test message; nothing was sent',{selector:undefined});
  await sleep(400);
  let enter=o.submit==='enter'&&!!o.pressEnter;
  // Send buttons often appear only once the editor holds text.
  let sendSelector=o.send,sendElement:Element|undefined,sendEvidenceOverride='';
  const existing=sendSelector?outermost(deepQuery(doc,sendSelector)).filter(visible):[];
  let sure=existing.length===1;
  if(existing.length===1)sendElement=existing[0];
  else if(enter)sendSelector='';
  else{
   const labelled=bestSend(doc,input),best=labelled??wokenSend(lookBefore,input)??composerSend(doc,input);
   if(best){
    sure=!!labelled;
    sendSelector=best.selector;sendElement=outermost(deepQuery(doc,sendSelector)).filter(visible)[0];
    if('evidence' in best)sendEvidenceOverride=best.evidence;
   }
   // No button stands out: nearly every chatbot also sends with the Enter key, which cannot hit a wrong control.
   else if(o.pressEnter){enter=true;sendSelector='';}
   else fail('SEND_NOT_FOUND','No send control could be identified after typing; pick it with the visual picker. Nothing was sent',{selector:sendSelector||undefined});
  }
  // A framework may enable the button a moment after the text arrives.
  for(const until=Date.now()+1500;sendElement&&!enter&&(sendElement as HTMLButtonElement).disabled&&Date.now()<until;)await sleep(50);
  if(sendElement&&!enter&&(sendElement as HTMLButtonElement).disabled)fail('SEND_DISABLED','Send control stayed disabled after typing; nothing was sent',{selector:sendSelector});
  const sendEvidence=existing.length===1?'configured selector':sendEvidenceOverride||'appeared after typing; highest-scoring send control';
  let column=input.getBoundingClientRect();
  // Many apps put up a new message box when the conversation starts: it moves from the middle of the empty page to the
  // bottom. The new one must be recognised, or its frame could be taken for a message.
  const renewInput=()=>{const now=input.isConnected?undefined:o.findInput?.();if(now){input=now;column=now.getBoundingClientRect();}};
  const key=norm(prompt).slice(0,120);
  const firstVisible=new Map<Element,number>();
  for(const b of outermost(deepQuery(doc,'button,[role="button"]')))if(AFFORDANCE.test(label(b))&&visible(b))firstVisible.set(b,0);
  // New text on the page, outside the message box and the labels of controls.
  const news=()=>[...new Set([...added.keys(),...textTargets.filter(t=>t.at>=sent).map(t=>t.element)])]
   .filter(e=>e.isConnected&&!has(e,input)&&!has(input,e)&&!inControl(e)&&visible(e)&&norm(proseText(e)).length>=12);
  // The bar that holds the message box and its buttons; nothing in it is a message. On a simple page the box has no bar
  // of its own: its form or its parent holds the messages as well.
  const barOf=():Element=>{
   const fresh=news(),tall=input.getBoundingClientRect().height+260;
   const isBar=(e:Element|null)=>!!e&&e!==doc.body&&e!==doc.documentElement&&e.getBoundingClientRect().height<=tall&&!fresh.some(n=>n===e||has(e,n));
   const near=input.closest('form')??input.parentElement;
   if(isBar(near))return near!;
   let bar:Element=input;
   for(let p=composedParent(input);isBar(p);p=composedParent(p!))bar=p!;
   return bar;
  };
  while(Date.now()-watching<WATCH_MS)await sleep(50);
  const sent=Date.now(),lookAtSend=composerLook(input);
  const wordsOnSend=sendElement?norm(sendElement.textContent??''):'',clicked=sendSelector;
  // Send that is switched off, gone or says something else now has done its job.
  const sendReacted=()=>!!sendElement&&!enter&&(!sendElement.isConnected||!visible(sendElement)||(sendElement as HTMLButtonElement).disabled||
   sendElement.getAttribute('aria-disabled')==='true'||norm(sendElement.textContent??'')!==wordsOnSend);
  // The site is working on the click if anything about the message box or its buttons changed since.
  const untouched=()=>!(input as HTMLInputElement).disabled&&!(input as HTMLInputElement).readOnly&&
   [...composerLook(input)].every(([e,look])=>lookAtSend.get(e)===look);
  lives.send();
  if(enter)o.pressEnter!(input);else (sendElement as HTMLElement).click();
  const busy=new Map<Element,{first:number;last:number;selector:string}>(),stops=new Set<Element>();let sendHidden=false,grew=false;
  const sizeAtSend=pageText();
  let wentHidden=pageHidden();
  const newTexts=()=>[...new Set([...added.keys(),...textTargets.filter(t=>t.at>=sent).map(t=>t.element)])].filter(e=>e.isConnected&&!lives.restless(e));
  // New texts that may be an answer or a part of one: outside the message bar and not beside the chat, and neither the
  // echoed test message nor a "Thinking…".
  function* candidateTexts(bar:Element){
   for(const e of newTexts()){
    if(!visible(e)||has(e,input)||has(bar,e)||inControl(e)||beside(e,input,REGION+',time,[role="status"],[aria-busy="true"]'))continue;
    const reply=norm(proseText(e)),plain=reply.replace(/\s*(?:…|\.\.\.)$/,'');
    if(!plain||reply.includes(key)||key.includes(plain)||isPending(shown(e)))continue;
    const sentence=FINISHED.test(reply)||reply.length>=20;
    if(sentence||/\p{L}{2}/u.test(reply))yield {e,reply,sentence};
   }
  }
  // What there is of a reply, outside the message bar and besides the echoed test message. SENTENCE: a finished sentence
  // or a longer text. WORDS: something shorter, which may as well be a name, a time or "Delivered", or a text above the
  // test message, where a late greeting stands. AGAIN: only what the page had said before, as a welcome text that gave
  // way to the same words in an answer. A "Thinking…" is none of them, so a slow model is waited for.
  const answer=()=>{
   const bar=barOf();let grade=NOTHING,said='',echo:Element|null|undefined;const now=()=>said||=pageSays();
   const above=(e:Element)=>{
    if(echo===undefined){const all=[...added.keys()].filter(a=>a.isConnected&&!has(a,input)&&!has(bar,a)&&norm(deepText(a)).includes(key)&&visible(a));echo=all.filter(a=>!all.some(b=>b!==a&&has(a,b)))[0]??null;}
    return !!echo&&!has(e,echo)&&e.getBoundingClientRect().bottom<=echo.getBoundingClientRect().top+4;
   };
   for(const {e,reply,sentence} of candidateTexts(bar)){
    grade=Math.max(grade,saidBefore(reply,now)?AGAIN:sentence&&!above(e)?SENTENCE:WORDS);
    if(grade===SENTENCE)break;
   }
   return grade;
  };
  // The page only says that a reply is on its way: "Thinking…", three dots, or so far just the speaker's name.
  const promised=()=>{
   const said=outermost(newTexts().filter(e=>!has(e,input)&&!has(input,e)&&!inControl(e)&&visible(e)&&!norm(deepText(e)).includes(key)&&!!norm(proseText(e)))).map(shown);
   return said.some(isPending)&&said.every(t=>isPending(t)||t.trim().length<3);
  };
  // Something outside the message box answered the click with a new text.
  const reacted=()=>lives.reacted().map(elementOf).some(e=>!has(e,input)&&!has(input,e)&&!inControl(e));
  // The times in which the page's text did not grow and nothing showed that the chatbot was at work, and what could be
  // read of an answer meanwhile.
  const silences:{end:number;ms:number;said:string[]}[]=[];let biggest=sizeAtSend,lastAlive=sent,said:string[]|undefined;
  const atEnd=new Map<Element,number>();let busyEnded=0;
  const look=()=>{busyEnded=Date.now();atEnd.clear();for(const e of added.keys())if(e.isConnected)atEnd.set(e,proseOf(e));};
  const tried:string[]=[];let lastAttempt=sent,taken=false,pressed=false,certain=false,grade=NOTHING,gradedAt=0;
  while(Date.now()-sent<o.timeoutMs){
   if(o.cancelled())fail('CANCELLED','Cancelled; the test message may still be answered');
   // A site that ignored the click or the simulated Enter still holds the test message and shows nothing new. After
   // a click, press Enter; after that try its form, then a real Enter key press (see enterFallback in the adapter),
   // each once. The message box must still hold the whole message each time, so it can never be sent twice.
   if(!certain){
    // Question and answer pages keep the question in the box: there the page itself shows that it took the message.
    certain=!input.isConnected||!stillHolds(editorText(input),prompt)||busy.size>0||sendReacted()||pageText()>sizeAtSend+key.length+20;
    const seen=taken;taken=certain||reacted();
    // Enter came after a click that seemed to do nothing. A page that answers much later was only slow to show it.
    if(taken&&!seen&&pressed&&clicked&&Date.now()-lastAttempt>ENTER_EFFECT_MS){enter=false;sendSelector=clicked;}
   }
   if(!taken&&quietSince(lastAttempt)>(enter?1200:sure?SURE_CLICK_GRACE_MS:CLICK_GRACE_MS)){
    if(!enter&&o.pressEnter&&sameText(editorText(input),prompt)&&untouched()){enter=true;sendSelector='';o.pressEnter(input);pressed=true;lastAttempt=Date.now();}
    else if(enter&&sameText(editorText(input),prompt)&&o.enterFallback&&await o.enterFallback(input,tried))lastAttempt=Date.now();
    else if(Date.now()-sent>(sure?SURE_IGNORED_MS:IGNORED_MS))fail('SUBMIT_NOT_ACCEPTED','The site did not take the test message: '+Math.round((Date.now()-sent)/1000)+' s after '+(enter?'pressing Enter':'clicking Send')+' it is still in the message box and nothing else changed',{selector:sendSelector||undefined});
   }
   if(taken)renewInput();
   const stopNow=stopCandidates(doc),signs=new Set([...stopNow,...typingIndicators(doc,input)].filter(e=>visible(e)&&!stopBefore.has(e)));
   for(const e of signs){
    const b=busy.get(e);
    if(stopNow.includes(e))stops.add(e);
    // Name it while it exists: many apps remove (not hide) the stop control when generation ends.
    const selector=b?.selector??(stopNow.includes(e)?indicatorSelector(e):typingSelector(e));
    busy.set(e,{first:b?.first??Date.now(),last:Date.now(),selector});
   }
   if(sendSelector&&!deepQuery(doc,sendSelector).some(visible))sendHidden=true;
   // Nothing on the page has changed for this long, or nothing has grown although something always moves.
   const quiet=(ms:number)=>Date.now()-lastMutation>ms||Date.now()-lives.grewAt()>ms+RESTLESS_EXTRA_MS;
   // A named "loading" element that outlives a finished reply is decoration, not generation.
   // Judged by what each element says now: many sites turn one button from Send into Stop and back again.
   const busyNow=[...signs].some(e=>!quiet(6000)||!grew||stopNow.includes(e));
   // When each per-message action first became visible; compared later with the reply's last token.
   for(const b of outermost(deepQuery(doc,'button,[role="button"]')))if(!firstVisible.has(b)&&AFFORDANCE.test(label(b))&&visible(b))firstVisible.set(b,Date.now());
   // Slow local models can take many seconds before the first token: never conclude on silence
   // alone until a generating indicator or reply growth has actually been seen.
   watchShadows(false);
   wentHidden||=pageHidden();
   const size=pageText();
   if(!grew&&size>sizeAtSend+key.length+20)grew=true;
   if(signs.size||size>biggest+1){
    const now=Date.now();
    if(said)silences.push({end:now,ms:now-lastAlive,said});
    lastAlive=now;biggest=Math.max(biggest,size);said=undefined;
   }else if(!said&&Date.now()-lastAlive>150)said=[...candidateTexts(barOf())].map(t=>letters(t.reply));
   // The chatbot seems to be done. Whether there is an answer decides: some sites show a sign only while they send the
   // message, and nothing until the answer comes; and new text may be no more than an entry in the list of conversations.
   if(busy.size?!busyNow&&quiet(BUBBLE_WAIT_MS):quiet(grew?4000:SHORT_REPLY_QUIET_MS)){
    if(Date.now()-gradedAt>400){grade=answer();gradedAt=Date.now();}
    const begun=busy.size>0||grew;
    const wait=grade===SENTENCE?0:grade===WORDS&&begun?SHORT_REPLY_QUIET_MS:grade!==NOTHING||begun?ANY_REPLY_QUIET_MS:Infinity;
    if((!wait||quiet(wait))&&(quiet(PENDING_WAIT_MS)||!promised())){
     look();await sleep(600);
     if(pageText()<=biggest+1)break; // otherwise another bubble has come just now
    }
   }
   await sleep(100);
  }
  if(Date.now()-sent>=o.timeoutMs)look();
  renewInput();
  // Where the message box is now, measured together with the messages: in a narrow chat (an embedded widget) the
  // exchange often pushes the box down, so its position before Send would cut off the new reply.
  const bar=barOf(),box=input.isConnected?input.getBoundingClientRect():column;
  // Messages share the column of the message box and of what it stands in; sidebars lie beside it.
  const stand=[bar,input.closest('form')??input.parentElement??input].map(e=>e.getBoundingClientRect());
  const left=Math.min(box.left,...stand.map(r=>r.left))-40,right=Math.max(box.right,...stand.map(r=>r.right))+40;
  const across=(r:DOMRect)=>Math.min(r.right,right)-Math.max(r.left,left)>=Math.min(r.width,right-left)*.5;
  const over=(r:DOMRect)=>r.bottom<=box.top+5,under=(r:DOMRect)=>r.top>=box.bottom-5;
  const editors=deepQuery(doc,'textarea,[contenteditable="true"],[contenteditable=""]');
  const texts=new Map<Element,string>(),text=(e:Element)=>{let t=texts.get(e);if(t===undefined){t=norm(deepText(e));texts.set(e,t);}return t;};
  // What a person sees of an element: no text of hidden or screen-reader-only parts, nor of small controls.
  const hidden=new Map<Element,boolean>();
  const isHidden=(e:Element)=>{let h=hidden.get(e);if(h===undefined){h=!visible(e)||unseen(e);hidden.set(e,h);}return h;};
  const shownProse=(n:Node):number=>n.nodeType===3?(inControl(n.parentElement)?0:(n.textContent??'').trim().length):
   n instanceof Element?(isControl(n)||NO_PROSE.has(n.tagName)||isHidden(n)?0:drawnChildren(n).reduce((sum,c)=>sum+shownProse(c),0)):0;
  // Most chats show their messages over the message box. A page with the box on top shows them under it: the side with
  // more new text is the conversation.
  // Whatever goes on by itself is no message, also when it is drawn anew each time.
  const around=lives.nodes().filter(n=>n.isConnected&&lives.restless(n)&&!has(elementOf(n),input)&&!norm(n.textContent??'').includes(key)).map(elementOf);
  const moves=(e:Element)=>around.some(n=>n===e||has(n,e));
  const fresh=news().filter(e=>!has(bar,e)&&!moves(e)&&across(e.getBoundingClientRect()));
  const amount=(side:(r:DOMRect)=>boolean)=>outermost(fresh.filter(e=>side(e.getBoundingClientRect()))).reduce((n,e)=>n+shownProse(e),0);
  const side=amount(under)>amount(over)?under:over;
  const inColumn=(e:Element)=>{const r=e.getBoundingClientRect();return across(r)&&side(r);};
  // Elements added by the exchange, inside the chat column.
  const exchange=[...added.keys()].filter(e=>e.isConnected&&visible(e)&&!clipped(e)&&!has(e,input)&&!has(bar,e)&&
   !editors.some(x=>has(e,x)||x.contains(e)||(!has(x.closest('form')??x,input)&&(x.closest('form')?.contains(e)??false)))&&inColumn(e));
  const showsPrompt=(n:Node):string=>n.nodeType===3?n.textContent??'':n instanceof Element&&!NO_PROSE.has(n.tagName)&&!isHidden(n)?drawnChildren(n).map(showsPrompt).join(' '):'';
  // User message: deepest element showing the prompt, then up to its message wrapper.
  const userInner=exchange.filter(e=>text(e).includes(key)&&text(e).length<=key.length+80&&norm(showsPrompt(e)).replace(/\s/g,'').includes(key.replace(/\s/g,'')))
   .filter((e,_,all)=>!all.some(o=>o!==e&&has(e,o)))[0];
  // A message that said the same before, drawn again by the page.
  const textNow=pageSays(),old=(e:Element)=>text(e).length>=12&&saidBefore(text(e),()=>textNow);
  const top=userInner?.getBoundingClientRect().top,above=(e:Element)=>top!==undefined&&e.getBoundingClientRect().bottom<=top+4;
  // The answer is new and stands below the test message; above it are a greeting that came late and earlier answers,
  // drawn again by the page. Failing that, it is what is new; failing that, a text of before that now stands below.
  const newest=<T,>(list:T[],of:(t:T)=>Element)=>{
   const lasting=list.filter(t=>!moves(of(t))),fresh=lasting.filter(t=>!old(of(t)));
   return [fresh.filter(t=>!above(of(t))),fresh,lasting.filter(t=>!above(of(t)))].find(l=>l.some(t=>proseOf(of(t))>0))??[];
  };
  // Assistant reply: the deepest element containing all streamed growth, outside the user message.
  const growth=(e:Element)=>(atEnd.get(e)??0)-(added.get(e)?.text??0);
  const replies=newest(exchange.filter(e=>!text(e).includes(key)&&(!userInner||(!has(e,userInner)&&!has(userInner,e)))&&text(e).length>0),e=>e);
  const most=Math.max(0,...replies.map(growth));
  // A chatbot puts its answer into an element of its own. Beside a new sentence, a text that was only exchanged in an
  // element of before is something else: a quote that rotated just now. Without one, that element is an answer area.
  const isNew=replies.some(e=>{const t=norm(proseText(e));return FINISHED.test(t)||t.length>=20;});
  const onlyExchanged=(e:Element)=>isNew&&!added.has(e)&&lives.exchanged(e)&&!replies.some(r=>has(e,r));
  // Frameworks may re-create the content element while streaming, so pick the deepest element whose
  // rendered text at the end of generation holds (nearly) all of the reply, rather than raw growth.
  // Primary evidence: the lowest common ancestor of text mutations made while generating.
  const windowStart=busy.size?Math.min(...[...busy.values()].map(b=>b.first))-150:sent;
  // Until the page went quiet: the final text may arrive in the same update that removes Stop.
  const windowEnd=busyEnded;
  const candidates=newest(textTargets.filter(t=>t.at>=windowStart&&t.at<=windowEnd&&t.element.isConnected&&inColumn(t.element)&&!has(t.element,input)&&
   !has(bar,t.element)&&!editors.some(x=>x.contains(t.element)||has(t.element,x))&&!stopCandidates(doc).some(b=>b.contains(t.element))&&
   (!userInner||!has(userInner,t.element))&&
   // Echoes of the prompt (the user's message, chat titles, history entries) are never the reply.
   !text(t.element).includes(key.slice(0,24))&&
   // Navigation chrome (sidebars, tabs, headers) updates titles while generating; replies never stream there.
   !beside(t.element,input)&&!onlyExchanged(t.element)),t=>t.element);
  // Reply tokens arrive in the first burst after Send; apps often add follow-up suggestions or titles
  // later while their stop control is still visible. Use the first burst (gaps >= 700 ms split bursts).
  const bursts:{element:Element;at:number}[][]=[];
  for(const t of candidates.sort((a,b)=>a.at-b.at)){
   const last=bursts.at(-1);
   if(last&&t.at-last.at(-1)!.at<700)last.push(t);else bursts.push([t]);
  }
  // Placeholder bursts (pending indicators) end empty or removed; the reply leaves visible prose behind.
  const burst=bursts.find(b=>b.some(t=>t.element.isConnected&&visible(t.element)&&proseOf(t.element)>0))??bursts.find(b=>b.length)??[];
  // The element that holds the streamed text: the deepest one with at least three quarters of it. Every element that
  // changed counts once, by the text it holds now, so a ticking clock or a status line that updates more often, or
  // last, never outweighs the reply. Text inside another element that changed counts there only: otherwise a bubble
  // that also shows the sender's name would weigh as much as the message in it.
  function mostText(elements:Element[]){
   const all=[...new Set(elements)].filter(e=>e.isConnected&&visible(e)&&!clipped(e)&&!(userInner&&(has(e,userInner)||has(userInner,e)))&&!has(e,input)).slice(0,400);
   const prose=new Map(all.map(e=>[e,shownProse(e)] as const)),held=new Map<Element,number>();
   for(const e of all){
    const inner=all.filter(o=>o!==e&&has(e,o)),top=inner.filter(o=>!inner.some(x=>x!==o&&has(x,o)));
    const own=prose.get(e)!-top.reduce((n,o)=>n+prose.get(o)!,0);
    if(own>0)held.set(e,own);
   }
   const sums=new Map<Element,number>();let total=0;
   // One block that holds most of the new text is the reply; what is left is a name, a time or a status.
   const sum=[...held.values()].reduce((a,b)=>a+b,0),main=[...held].find(([,n])=>n>=sum*.6);
   if(main)return main[0];
   for(const [e,n] of held){total+=n;for(let a:Element|null=e;a&&a!==doc.body;a=composedParent(a))sums.set(a,(sums.get(a)??0)+n);}
   const enough=[...sums].filter(([a,n])=>n>=total*.75&&!has(a,input)&&!(userInner&&composedContains(a,userInner))).map(([a])=>a);
   return enough.filter(e=>!enough.some(o=>o!==e&&composedContains(e,o)))[0];
  }
  // Containment, not text length, separates the two messages: the streamed text is inside the reply;
  // the user's message container is the largest ancestor of the echoed prompt that does not hold it.
  const anchor=mostText(burst.map(t=>t.element));
  let userBox:Element|undefined=userInner;
  for(let p=userBox&&composedParent(userBox);userBox&&anchor&&p&&p!==doc.body&&!has(p,anchor)&&!has(p,input);p=composedParent(p))userBox=p;
  const streamed=burst.map(t=>t.element).filter(e=>!userBox||(!has(userBox,e)&&!has(e,userBox)));
  const holds=replies.filter(e=>most>0&&(atEnd.get(e)??0)>=most*.9);
  // Structural diagnostics for unfamiliar interfaces (element descriptions and counts only).
  const diagnostics={exchange:exchange.length,candidates:candidates.length,bursts:bursts.map(b=>b.length),streamed:streamed.length,
   anchor:anchor?describe(anchor):null,userInner:userInner?describe(userInner):null,userBox:userBox?describe(userBox):null,
   column:[Math.round(left),Math.round(right),Math.round(box.top),side===under?1:0],bar:describe(bar),
   streamedVisible:streamed.filter(visible).length,holds:holds.slice(0,4).map(describe),
   firstBurst:burst.slice(0,6).map(t=>describe(t.element)+(visible(t.element)?'':' (hidden)'))};
  // Where text streamed is where the reply is, unless little text did: a reply that arrives in one piece changes no
  // text, and then only a time stamp or a status beside it may have. It is the new text outside the user's message.
  const answers=replies.filter(e=>!e.closest('time,[class*="timestamp" i],[class*="time-stamp" i],[role="status"]'));
  const spot=mostText(streamed),newText=outermost(answers).reduce((n,e)=>n+shownProse(e),0);
  let located=spot&&shownProse(spot)>=newText*.4?spot:mostText([...streamed,...answers])??spot;
  // A page that does not show the user's message puts the reply into a list that was there before. As long as older
  // messages stand in that list too, the reply is what came into it, not the list.
  if(located&&!userInner&&!added.has(located)){
   const list=located,put=mostText(answers.filter(e=>e!==list&&has(list,e)));
   if(put&&put!==list&&has(list,put)&&drawnChildren(list).some(c=>c instanceof Element&&!has(c,put)&&old(c)))located=put;
  }
  // Several bubbles of about the same length, none of which grew: they came whole, or the page draws all of them anew each
  // time. Then the longest one stands for them.
  const longest=outermost(answers).filter(e=>!isPending(shown(e))).sort((x,y)=>shownProse(y)-shownProse(x))[0];
  const replyRoot=located??holds.filter(e=>!holds.some(o=>o!==e&&e.contains(o)))[0]??longest;
  if(replyRoot&&!located&&replyRoot!==longest)warnings.push('Reply located by text growth (no streamed text mutations observed); review the response selector.');
  if(!replyRoot)fail('COMPLETION_TIMEOUT','No assistant reply was observed for the test message. Check that the chatbot answers, then retry',{detail:JSON.stringify(diagnostics)});
  const climb=(start:Element,stop:(p:Element)=>boolean)=>{
   const chain=[start];let e=start;
   for(let i=0,p=composedParent(e);i<12&&p&&p!==doc.body&&!stop(p);i++,p=composedParent(p)){e=p;chain.push(e);}
   return chain;
  };
  const replyChain=climb(replyRoot,p=>!!(has(p,input)||(userInner&&has(p,userInner))));
  const assistantMessage=replyChain[replyChain.length-1];
  const userChain=userInner?climb(userInner,p=>has(p,input)||has(p,replyRoot)):[];
  const userMessage=userChain[userChain.length-1];
  // The two messages of this exchange, without a greeting: one that the page draws again with every token, or that came
  // so late that it stands between the test message and the page as it was.
  const apart=(e:Element,x?:Element)=>!x||!has(e,x)&&!has(x,e);
  const mine=exchange.filter(e=>!(apart(e,replyRoot)&&apart(e,userInner)&&(old(e)||moves(e)||above(e)&&!above(replyRoot))));
  // Many support bots answer in several bubbles: messages of the same kind beside the reply, under the test message.
  const outer=replyChain[replyChain.length-1],marks=(e:Element)=>new Set([...[...e.classList].filter(stableToken),...[...e.attributes].filter(x=>/^data-|^role$/.test(x.name)&&!/\d{2,}/.test(x.value)).map(x=>x.name+'='+x.value)]);
  // Of the same kind: it shares a mark that the user's message does not have; where both sides look alike, all of them.
  const itsMarks=marks(outer),userMarks=userMessage?marks(userMessage):new Set<string>(),special=[...itsMarks].filter(m=>!userMarks.has(m));
  const sameKind=(e:Element)=>{const m=marks(e);return e.tagName===outer.tagName&&(special.length?special.some(x=>m.has(x)):m.size===itsMarks.size&&[...m].every(x=>itsMarks.has(x)));};
  // "Here is the list:" could be a speaker's name, but not with another bubble under it.
  const waits=(e:Element,rest:Element[])=>{const t=shown(e);return isPending(t)&&!(isLabel(t)&&rest.length>0);};
  const peers=userInner&&outer.parentElement?[...outer.parentElement.children].filter(e=>e===outer||mine.includes(e)&&!has(e,userInner)&&!above(e)&&sameKind(e)&&proseOf(e)>0)
   .filter((e,i,all)=>e===outer||!waits(e,all.slice(i+1))):[outer];
  const REPLY=/assistant|bot|\bai\b|response|model|content|markdown|prose|answer/i,others=[input,...(userMessage?[userMessage]:[])];
  let response=messageSelector(whole(replyChain),others,mine,REPLY,peers);
  // One of the bubbles may carry a mark of its own ("first", "with a picture"): then another one names them all.
  for(const p of peers)if(!response&&peers.length>1)response=messageSelector([p],others,mine,REPLY,peers);
  response??=messageSelector(whole(replyChain),others,mine,REPLY);
  let user=userChain.length?messageSelector(whole(userChain),[input,assistantMessage],mine,/user|human|prompt|me\b/i):undefined;
  // Some chats draw both sides alike: nothing but a position in the page tells the reply from the user's message, and
  // the next message has another position. One selector then names every message, for both roles, and scans recognise
  // the user's by the prompts they sent.
  const lasting=(p?:{strategy:string})=>!!p&&['collection','anchored','repeated id'].includes(p.strategy);
  if(userInner&&!lasting(response)){
   const pair=whole(replyChain).map(element=>({element,p:collectionSelector(element,[input])})).filter(({element,p})=>{
    if(p.strategy!=='collection')return false;
    const matched=outermost(deepQuery(doc,p.selector)).filter(m=>mine.includes(m));
    return matched.length===peers.length+1&&matched.includes(element)&&matched.some(m=>m!==element&&(has(m,userInner)||has(userInner,m)));
   });
   const best=pair.find(({element})=>messageMark(element))??pair.find(({p})=>/content|text/i.test(p.selector))??pair[0];
   if(best){response={...best.p,element:best.element};user=response;warnings.push('This chat draws both sides of the conversation the same way; HYDRA tells them apart by the prompts it sends.');}
  }
  let way:LearnReport['replies']='added';
  // Messages without any names are still the children of one box ("#chatbox > p").
  if(userInner&&!lasting(response)){
   let holder=composedParent(replyRoot);
   while(holder&&!has(holder,userInner))holder=composedParent(holder);
   const child=(e:Element)=>{let c=e;while(c.parentElement&&c.parentElement!==holder)c=c.parentElement;return c.parentElement===holder?c:undefined;};
   const own=child(userInner),its=child(replyRoot);
   if(holder&&own&&its&&own!==its&&!added.has(holder)){
    const name=holder===doc.body?{selector:'body',unique:true,strategy:'tag'}:stableSelector(holder);
    const rows=(e:Element)=>name.selector+' > '+e.tagName.toLowerCase();
    const found=(selector:string)=>{try{return outermost(deepQuery(doc,selector));}catch{return [];}};
    const all=found(rows(its));
    if(name.unique&&!/fragile/.test(name.strategy)&&all.includes(its)&&!all.some(m=>has(m,input))&&all.filter(m=>mine.includes(m)).length<=peers.length+1){
     const together=all.includes(own),told=lasting(user)&&together&&user!.element===own;
     response={selector:rows(its),matches:all.length,unique:all.length===1,strategy:'collection',element:its};
     if(!told)user={selector:rows(own),matches:found(rows(own)).length,unique:false,strategy:'collection',element:own};
     if(together&&!told)warnings.push('This chat draws both sides of the conversation the same way; HYDRA tells them apart by the prompts it sends.');
    }
   }
  }
  // A question and answer page: the reply was written into an element that was there before, and that shows nothing else.
  if(!lasting(response)){
   const area=replyChain.find(e=>!added.has(e)&&!(userInner&&has(e,userInner))),name=area&&stableSelector(area);
   if(area&&name?.unique&&!/fragile/.test(name.strategy)&&norm(shown(area)).length<=norm(shown(replyRoot)).length+40){
    response={...name,element:area};way='replaced';
    // It says nothing about whose text it is, so a user's message that only echoes there is not looked for.
    if(!lasting(user))user=undefined;
   }
  }
  if(!user)warnings.push('The submitted message was not found as a separate element; freshness will rely on identity or removed history.');
  // Generating indicator: appeared after Send, gone at the end.
  // The selector must match nothing visible now: one that still matches would say "generating" forever.
  const quietNow=(selector:string)=>{try{return !!selector&&!deepQuery(doc,selector).some(visible);}catch{return false;}};
  const cycle=[...busy.entries()].filter(([,b])=>quietNow(b.selector))
   .sort((a,b)=>Number(stops.has(b[0]))-Number(stops.has(a[0]))||(b[1].last-b[1].first)-(a[1].last-a[1].first));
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
  // Buttons that came with the reply can share what made Send unique before: name it again beside them.
  const sends=sendSelector?outermost(deepQuery(doc,sendSelector)).filter(visible):[];
  if(sends.length>1){
   const send=sends.find(e=>e===sendElement)??sends.filter(e=>has(bar,e))[0],p=send&&stableSelector(send);
   if(p?.unique)sendSelector=p.selector;
   else warnings.push('Other buttons on this page look like Send once a reply is there; point at Send with the visual picker if a scan reports it as ambiguous.');
  }
  // A scan in a hidden tab has to know whether a reply that stands still is finished.
  const theReply=response?.element??replyRoot;
  const ofReply=(t:typeof textTargets[number])=>{const e=[t.element,...t.parents].find(e=>e.isConnected);return !!e&&(has(theReply,e)||has(e,theReply));};
  const drawn=[...new Map(textTargets.filter(t=>t.at>=sent&&ofReply(t)).map(t=>[t.turn,t.framed])).values()],framed=drawn.filter(Boolean).length;
  const drawing=wentHidden||!drawn.length||drawn.length<2&&norm(shown(theReply)).length<20?'unknown':framed*2>drawn.length?'frames':'free';
  Object.assign(diagnostics,{drawn_in_frames:framed+' of '+drawn.length});
  // How long the answer stood still before it went on. A scan has to wait longer than that for the end of one.
  const parts=[...new Set([...peers,theReply])],inAnswer=(t:typeof textTargets[number])=>{const e=[t.element,...t.parents].find(e=>e.isConnected);return !!e&&parts.some(p=>has(p,e)||has(e,p));};
  // The bubbles from top to bottom. Where they share one element, that element shows them all.
  const bubbles=peers.length>1&&!peers.every(p=>has(theReply,p))?[...peers].sort((x,y)=>x.getBoundingClientRect().top-y.getBoundingClientRect().top):[theReply];
  const spoken=bubbles.map(shown).filter(t=>t.trim()).join('\n\n');
  // Only a silence in which a part of this answer could be read already, and after which it went on. The wait for the
  // first word is none, whatever else the page wrote meanwhile.
  const heard=letters(norm(spoken)),grownAt=textTargets.filter(t=>t.at>=sent&&inAnswer(t)).map(t=>t.at);
  const pause=Math.max(0,...silences.filter(s=>s.said.some(t=>t&&heard.includes(t))&&grownAt.some(at=>at>s.end-s.ms)).map(s=>s.ms));
  const urlAfter=doc.location.pathname+doc.location.search;
  return {diagnostics,prompt,response_text:head(norm(spoken),500),reply_text:head(spoken,20000),bubbles:bubbles.length,pause_ms:pause,elapsed_ms:Date.now()-started,warnings,submit:enter?'enter':'click',replies:way,drawing,
   proposals:{
    send:sendSelector?{selector:sendSelector,evidence:enter?'configured selector (sent with Enter)':sendEvidence}:undefined,
    response:response?{selector:response.selector,matches:response.matches,evidence:'contains the streamed reply ('+describe(response.element)+')'}:undefined,
    user:user?{selector:user.selector,matches:user.matches,evidence:'shows the submitted test message'}:undefined,
    busy:busyProposal,done_selector:done,
    identity:urlAfter!==urlBefore?{selector:'url',evidence:'URL changed to a conversation address after sending'}:undefined},
   signals:{generation_cycle:!!busyProposal,send_hidden:sendHidden,affordance:!!done,url_changed:urlAfter!==urlBefore}};
 }finally{observer.disconnect();watchFrames=false;}
}
