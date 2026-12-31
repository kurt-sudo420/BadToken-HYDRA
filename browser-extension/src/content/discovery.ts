// Passive chatbot discovery. Scores candidate controls, explains every choice and refuses
// to select uncertain ones. Never focuses, types, clicks or submits.
import {DEFAULT_ADAPTER,type Adapter} from '../lib/adapter-config.ts';
import type {FrameCandidate} from '../lib/frames.ts';
import {head} from '../lib/text.ts';
import {newChatLabel,newChatName,otherDeed,sendLabel,sendName,fieldPurpose,launcherLabel,launcherName} from '../lib/labels.ts';
import {deepQuery,visible,outermost,stableSelector,deepText,composedParent,composedContains,layoutOnly,describe,frameDocument,type Root} from './selectors.ts';

export type Candidate={selector:string;confidence:number;reasons:string[];matches:number;label:string};
export type RoleStatus='selected'|'ambiguous'|'missing'|'unverified';
export type RoleResult={role:string;status:RoleStatus;selected?:Candidate;alternatives:Candidate[];explanation:string};
export type DiscoveryReport={url:string;kind:'hydra'|'generic';frame:string;roles:Record<string,RoleResult>;
 adapter:Partial<Adapter>;complete:boolean;warnings:string[];frames?:FrameCandidate[];
 launcher?:Candidate}; // a closed chat's own button, reported only while no message box is open

const SELECT_AT=.6,MARGIN=.15;
const label=(e:Element)=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.getAttribute('placeholder')||e.textContent||'').replace(/\s+/g,' ').trim();
// The names a site's developers gave an element, and the names of the icon it shows.
const NAMES=['id','class','data-testid','data-test','data-test-id','data-qa','data-cy','data-action','name'];
const namesOf=(e:Element)=>NAMES.map(a=>e.getAttribute(a)??'').filter(Boolean).join(' ');
const iconsOf=(e:Element)=>[...e.querySelectorAll('svg,use,i,img,span[class*="icon" i],[data-icon]')].slice(0,6)
 .map(i=>[i.id,i.getAttribute('class'),i.getAttribute('data-icon'),i.getAttribute('aria-label'),i.getAttribute('href')??i.getAttribute('xlink:href'),i.getAttribute('alt')].filter(Boolean).join(' ')).join(' ');
const clamp=(n:number)=>Math.max(0,Math.min(1,Math.round(n)/100));

// job: two controls that do the same job by their own wording (a "New chat" in the sidebar and one in the header).
// Either is right, so they do not make each other ambiguous.
function decide(role:string,scored:{element?:Element;selector?:string;score:number;reasons:string[];job?:string}[],required:boolean,missing:string):RoleResult {
 const candidates:Candidate[]=[],jobs:(string|undefined)[]=[];
 const seen=new Set<string>();
 for(const s of scored.sort((a,b)=>b.score-a.score)){
  const proposal=s.selector?{selector:s.selector,matches:0}:stableSelector(s.element!);
  if(seen.has(proposal.selector))continue;seen.add(proposal.selector);
  // A control HYDRA cannot name on its own cannot be used later without risking a different one.
  if(s.element&&proposal.matches!==1){s.score=Math.min(s.score,SELECT_AT*100-1);s.reasons=[...s.reasons,'no selector matches only this control'];}
  candidates.push({selector:proposal.selector,confidence:clamp(s.score),reasons:s.reasons,matches:proposal.matches,label:s.element?describe(s.element):proposal.selector});jobs.push(s.job);
  if(candidates.length>=4)break;
 }
 // Of several controls that do the same job equally well, take the one with the most lasting name.
 const fragile=(c:Candidate)=>layoutOnly(c.selector)||/nth-of-type| > /.test(c.selector);
 const sturdier=candidates.findIndex((c,i)=>i>0&&!!jobs[0]&&jobs[i]===jobs[0]&&c.confidence>=SELECT_AT&&candidates[0].confidence-c.confidence<MARGIN&&fragile(candidates[0])&&!fragile(c));
 if(sturdier>0)candidates.unshift(...candidates.splice(sturdier,1));
 const [top]=candidates;
 if(!top)return {role,status:required?'missing':'unverified',alternatives:[],explanation:missing};
 if(top.confidence<SELECT_AT)return {role,status:'ambiguous',alternatives:candidates,
  explanation:'Best match '+top.label+' has low confidence ('+Math.round(top.confidence*100)+'%). Pick the control to confirm.'};
 const rival=candidates.findIndex((c,i)=>i>0&&(!jobs[0]||jobs[i]!==jobs[0]));
 const second=rival>0?candidates[rival]:undefined;
 if(second&&top.confidence-second.confidence<MARGIN)return {role,status:'ambiguous',alternatives:candidates,
  explanation:'Two similar candidates: '+top.label+' ('+Math.round(top.confidence*100)+'%) and '+second.label+' ('+Math.round(second.confidence*100)+'%). Pick the correct one.'};
 return {role,status:'selected',selected:top,alternatives:candidates.slice(1),explanation:top.reasons.join('; ')};
}

function near(a:Element,b:Element,levels=5){
 let p:Element|null=a;
 for(let i=0;i<levels&&p;i++,p=composedParent(p))if(composedContains(p,b))return 5-i;
 return 0;
}

// Other visible fields a person fills in on the same form (a name, an email address). A chat composer has none.
function otherFields(e:Element){
 const form=e.closest('form,[role="form"]');
 return form?deepQuery(form,'input[type="text"],input[type="email"],input[type="tel"],input[type="url"],input[type="password"],input[type="number"],input[type="date"],input:not([type])')
  .filter(o=>o!==e&&!e.contains(o)&&!o.contains(e)&&visible(o)&&o.getAttribute('aria-hidden')!=='true').length:0;
}

// role="textbox" is sometimes put on a wrapper around the real text field: only what can be typed into counts.
const editable=(e:Element)=>e.matches('input,textarea')||(e as HTMLElement).isContentEditable;

function inputs(root:Root){
 const scored=[];
 for(const e of outermost(deepQuery(root,'textarea,input[type="text"],input[type="search"],input:not([type]),[contenteditable="true"],[contenteditable=""],[contenteditable="plaintext-only"],[role="textbox"]').filter(editable)).filter(visible)){
  const reasons:string[]=[];let score=0;
  const tag=e.tagName,text=(e.getAttribute('aria-label')||'')+' '+(e.getAttribute('placeholder')||'')+' '+(e.getAttribute('name')||'')+' '+(e.id||'');
  if((e as HTMLInputElement).disabled||(e as HTMLInputElement).readOnly||e.getAttribute('aria-disabled')==='true'||e.getAttribute('aria-hidden')==='true'){continue;}
  if(tag==='TEXTAREA'){score+=45;reasons.push('textarea');}
  else if((e as HTMLElement).isContentEditable){score+=42;reasons.push('contenteditable editor');}
  else {score+=20;reasons.push('text input');}
  const purpose=fieldPurpose(text);
  if(purpose==='chat'){score+=30;reasons.push('labelled for chat messages');}
  else if(purpose==='other'||(e as HTMLInputElement).type==='search'||e.closest('[role="search"]')){score-=35;reasons.push('looks like a search or form field');}
  // A contact or comment form asks for more than a message. Sending a test message there would submit the form.
  if(otherFields(e)){score-=60;reasons.push('part of a form with other fields to fill in');}
  // What is written there would be published.
  else if(e.closest('[class*="comment" i],[id*="comment" i],[class*="review" i],[id*="review" i],[class*="forum" i],[id*="forum" i]')&&!ofChat(e)){score-=70;reasons.push('in a part of the page for comments or reviews');}
  const rect=e.getBoundingClientRect(),view=e.ownerDocument.defaultView!;
  if(rect.bottom>view.innerHeight*.5){score+=10;reasons.push('in the lower half of the view');}
  if(e.closest('form,footer,[class*="composer" i],[class*="input" i]')){score+=8;reasons.push('inside a composer or form');}
  scored.push({element:e,score,reasons});
 }
 if(scored.length===1){scored[0].score+=25;scored[0].reasons.push('only editable field on the page');}
 return scored;
}

function buttons(root:Root){return outermost(deepQuery(root,'button,[role="button"],input[type="submit"],a[aria-label],a[title]')).filter(visible);}
const pointer=(e:Element)=>e.ownerDocument.defaultView?.getComputedStyle(e).cursor==='pointer';
// Everything a person could click to start over: buttons, links ("New chat" is often one) and small clickable
// elements named for it. A large region that merely carries the name (a "new-chat" page wrapper) is not a control.
function resetControls(root:Root){
 const named=deepQuery(root,'[class*="new" i],[class*="reset" i],[class*="clear" i],[class*="restart" i],[id*="new" i],[id*="reset" i],[id*="clear" i],[id*="restart" i]')
  .filter(e=>!e.matches('input,textarea,select')&&!!newChatName(namesOf(e))&&!e.querySelector('button,a,input,textarea,[role="button"]')&&label(e).length<=40&&visible(e)&&pointer(e));
 return outermost([...new Set([...buttons(root),...deepQuery(root,'a[href],[role="menuitem"],[role="link"]').filter(visible),...named])]);
}

// What the chat's Send button cannot be, whatever it says: HYDRA would press it. Not the button of another form, a poll
// or another text field (a contact form, a search box): a Send button belongs to the field with which it shares its
// closest container. Not one that orders or pays by its own words. And not one that stands somewhere else on the page.
const FIELDS='textarea,[contenteditable="true"],[contenteditable=""],input:not([type]),input[type="text"],input[type="email"],input[type="search"],input[type="tel"],input[type="url"],input[type="password"],input[type="radio"]';
const SEND_REACH=200; // px between the message box and its Send button
function notTheChats(e:Element,input:Element){
 const form=e.closest('form');
 if(form&&!composedContains(form,input)||otherDeed(label(e)))return true;
 for(let p=composedParent(e);p&&!composedContains(p,input);p=composedParent(p))if(deepQuery(p,FIELDS).some(visible))return true;
 const a=e.getBoundingClientRect(),b=input.getBoundingClientRect();
 return Math.max(b.left-a.right,a.left-b.right,b.top-a.bottom,a.top-b.bottom)>SEND_REACH;
}
/** The form of the message box, if submitting it sends the chat message and nothing else. Some pages wrap everything in
 *  one form, an order included. */
export function chatForm(input:Element):HTMLFormElement|undefined {
 const form=input.closest('form');
 if(!form||deepQuery(form,FIELDS).some(f=>f!==input&&!f.contains(input)&&!input.contains(f)&&visible(f)&&f.getAttribute('aria-hidden')!=='true'))return undefined;
 return deepQuery(form,'button,input[type="submit"]').some(b=>(b as HTMLButtonElement).type==='submit'&&visible(b)&&otherDeed(label(b)))?undefined:form;
}

function sends(root:Root,input?:Element){
 const scored=[];
 for(const e of buttons(root)){
  if(input&&notTheChats(e,input))continue;
  const reasons:string[]=[];let score=0;const l=label(e),testid=e.getAttribute('data-testid')||'',says=sendLabel(l);
  if(says){score+=says.score;reasons.push(says.reason);}
  if(/send|submit/i.test(testid)){score+=30;reasons.push('test id '+testid);}
  // Most Send buttons are an unlabelled icon: the developer's name for it, or the icon's, says what it does.
  if(!says&&sendName(namesOf(e))){score+=40;reasons.push('named as a send control');}
  else if(!says&&/(?:^|[^a-z])(?:send|paper-?plane|arrow-?up)(?![a-z])/i.test(iconsOf(e))){score+=30;reasons.push('shows a send icon');}
  if(e.getAttribute('data-hydra')==='send'){score+=70;reasons.push('HYDRA send marker');}
  if(input){
   const form=input.closest('form');
   if(form&&form.contains(e)&&(e.getAttribute('type')==='submit'||e.tagName==='INPUT')){score+=25;reasons.push('submit button of the input form');}
   const proximity=near(input,e);
   if(proximity){score+=proximity*4;reasons.push('next to the message input');}
   if(!l&&proximity>=3){score+=10;reasons.push('icon-only button beside the input');}
  }
  if(newChatLabel(l)||/stop|cancel|attach|voice|upload/i.test(l+(l?'':' '+namesOf(e))))score-=50;
  if(score>0)scored.push({element:e,score,reasons});
 }
 return scored;
}

function resets(root:Root,input?:Element){
 const scored=[];
 for(const e of resetControls(root)){
  const reasons:string[]=[];let score=0;const l=label(e),testid=e.getAttribute('data-testid')||'',says=newChatLabel(l),named=newChatName(namesOf(e));
  if(says){score+=says.score;reasons.push(says.reason);}
  if(named&&!(l&&!says&&/delete|remove|all/i.test(l))){score+=says?20:named.score;reasons.push(named.reason);}
  if(/new-?chat|new-?conversation|reset/i.test(testid)){score+=30;reasons.push('test id '+testid);}
  if(e.getAttribute('data-hydra')==='reset'){score+=70;reasons.push('HYDRA reset marker');}
  // A bare "Clear" or "Reset" could belong to anything on the page, unless it sits with the message box.
  const beside=says&&says.score<40&&input?near(input,e):0;
  if(beside){score+=25+beside*2;reasons.push('beside the message box');}
  // A row of a list of past conversations ("New chat" is also what an untitled one is called) opens that
  // conversation instead of starting a new one.
  // "Start over" or "Clear history" far from the chat is about something else: a quiz, a configurator, past orders.
  const names=says??named;
  if(score>0&&input&&names&&(!says||says.general)&&(!named||named.general)&&!samePart(e,input)){score=Math.min(score,SELECT_AT*100-10);reasons.push('may belong to another part of the page');}
  if(score>0&&says&&e.closest('li,[role="listitem"],[role="option"],[role="treeitem"]')&&siblingsLike(e)>1){score-=30;reasons.push('one row of a list');}
  if(score>0)scored.push({element:e,score,reasons,job:says&&says.score>=60?'new conversation':undefined});
 }
 return scored;
}
// In the same part of the page as the message box: in its floating window if it has one (a low bar that only holds the
// box is none), else in a container near it.
function samePart(e:Element,input:Element){
 for(let p=composedParent(input);p&&!p.matches('body,html');p=composedParent(p))
  if(p.matches('dialog,[role="dialog"]')||p.ownerDocument.defaultView!.getComputedStyle(p).position==='fixed'&&p.getBoundingClientRect().height>=200)return composedContains(p,e);
 let p=composedParent(input);
 for(let i=0;p&&i<10&&!p.matches('body,html');i++,p=composedParent(p))if(composedContains(p,e))return true;
 return false;
}
// Rows beside this one in its list that hold a control too.
function siblingsLike(e:Element){
 const row=e.closest('li,[role="listitem"],[role="option"],[role="treeitem"]');
 return row?.parentElement?[...row.parentElement.children].filter(x=>x!==row&&x.tagName===row.tagName&&!!x.querySelector('a,button,[role="button"]')&&!newChatLabel(label(x))).length:0;
}

// A closed chat shows only its bubble ("Chat with us"), usually fixed in a lower corner. Read-only: the panel
// says which control it is, and it is clicked only as part of an action the operator started.
function launchers(root:Root):Candidate|undefined {
 const found:{element:Element;score:number;reasons:string[]}[]=[];
 for(const e of deepQuery(root,'button,[role="button"],a,[tabindex],[class*="chat" i],[id*="chat" i],[class*="launcher" i],[class*="toggle" i],[class*="messenger" i],[class*="assistant" i]')){
  if(!visible(e)||e.querySelector('textarea,input,iframe'))continue;
  const box=e.getBoundingClientRect(),view=e.ownerDocument.defaultView!;
  if(box.width<20||box.height<20||box.width>420||box.height>160)continue;
  const href=e.getAttribute('href');
  if(href!==null&&!/^(#|javascript:)/i.test(href.trim()||'#'))continue; // a real link leads to another page
  if(!pointer(e)&&!e.matches('button,[role="button"]'))continue;
  const reasons:string[]=[];let score=0;
  const says=launcherLabel(label(e)),named=launcherName(namesOf(e));
  if(says){score+=says.score;reasons.push(says.reason);}
  if(named){score+=named.score;reasons.push(named.reason);}
  // Many widgets draw a plain round button with an icon and no name at all; the component it belongs to has one.
  if(!score&&!label(e)&&Math.abs(box.width-box.height)<=8&&box.width>=36&&box.width<=100&&floating(e)&&ofChat(e)){score+=40;reasons.push('round button of a chat component');}
  if(!score)continue;
  if(floating(e)){score+=25;reasons.push('floats over the page');}
  if(box.top>view.innerHeight*.5){score+=5;reasons.push('in the lower half of the view');}
  if(score>=SELECT_AT*100)found.push({element:e,score,reasons});
 }
 // Nested matches (a wrapper and the button in it) are one control: keep the innermost.
 const inner=found.filter(f=>!found.some(o=>o!==f&&f.element.contains(o.element))).sort((a,b)=>b.score-a.score);
 // A bubble and the note beside it ("Talk to me!") open the same chat: use the real button of the two. Two chats on
 // one page are the operator's choice, since one of them may be answered by a person.
 const rivals=inner.filter(f=>inner[0].score-f.score<MARGIN*100);
 if(!rivals.length||!rivals.every(r=>r===rivals[0]||sameWidget(r.element,rivals[0].element)))return undefined;
 const top=rivals.find(r=>r.element.matches('button,[role="button"]'))??rivals[0],p=stableSelector(top.element);
 return p.unique?{selector:p.selector,confidence:clamp(top.score),reasons:top.reasons,matches:1,label:describe(top.element)}:undefined;
}
// Side by side, in a part of the page that says little else.
function sameWidget(a:Element,b:Element):boolean {
 const one=a.getBoundingClientRect(),two=b.getBoundingClientRect();
 if(Math.max(one.left-two.right,two.left-one.right)>40||Math.max(one.top-two.bottom,two.top-one.bottom)>40)return false;
 let shared=composedParent(a);while(shared&&!composedContains(shared,b))shared=composedParent(shared);
 return !!shared&&!shared.matches('body,html')&&deepText(shared).replace(/\s+/g,' ').trim().length<=160;
}
function ofChat(e:Element){
 for(let x=composedParent(e),i=0;x&&i<6&&!x.matches('body,html');x=composedParent(x),i++)
  if(/(?:^|[^a-z])(?:chat|messenger|copilot|assistant)/i.test(spacedName(x)))return true;
 return false;
}
const spacedName=(e:Element)=>(e.tagName.toLowerCase()+' '+e.id+' '+(e.getAttribute('class')??'')).replace(/([a-z0-9])([A-Z])/g,'$1-$2');
function floating(e:Element){
 for(let x:Element|null=e,i=0;x&&i<8;x=x.parentElement??(x.getRootNode() as ShadowRoot).host??null,i++)
  if(['fixed','sticky'].includes(x.ownerDocument.defaultView?.getComputedStyle(x).position??''))return true;
 return false;
}

const ASSISTANT:[string,number,string][]=[
 ['[data-hydra="response"]',95,'HYDRA response marker'],['[data-message-author-role="assistant"]',92,'assistant author role attribute'],
 ['[data-role="assistant"]',88,'assistant role attribute'],['[data-author="assistant"]',88,'assistant author attribute'],
 ['[data-testid="assistant-message"]',85,'assistant test id'],['[data-sender="bot"]',78,'bot sender attribute'],
 ['.assistant-message',72,'assistant-message class'],['.bot-message',70,'bot-message class'],
 ['[class*="assistant-message" i]',55,'class contains assistant-message'],['[class*="bot-message" i]',50,'class contains bot-message']];
const USER:[string,number,string][]=[
 ['[data-message-author-role="user"]',92,'user author role attribute'],['[data-role="user"]',88,'user role attribute'],
 ['[data-author="user"]',88,'user author attribute'],['[data-testid="user-message"]',85,'user test id'],
 ['[data-sender="user"]',78,'user sender attribute'],['.user-message',72,'user-message class'],['[class*="user-message" i]',50,'class contains user-message']];
const BUSY='[data-testid="stop-button"],[aria-label="Stop generating"],[aria-label="Stop streaming"],[aria-label="Stop response"],button[aria-label="Stop"],[data-is-streaming="true"]';

// Composer evidence (setup exchange only): the single actionable button sharing the message box's
// composer. Icon-only Send buttons are common; the exchange itself then verifies the choice.
const NOT_SEND=/attach|upload|file|voice|\bmic|microphone|record|dictat|emoji|image|camera|settings|menu|more|model|tools?|plus|add|clear|new chat|stop|undo|rerun|retry|close|expand|paperclip/i;
const COMPOSER_BUTTONS='button,[role="button"],input[type="submit"]';
const notSend=(e:Element)=>NOT_SEND.test(label(e)+' '+namesOf(e))||(!label(e)&&NOT_SEND.test(iconsOf(e)));
// How the buttons around the message box look, so the one that changes when text is typed can be recognised.
export type ComposerLook=Map<Element,string>;
export function composerLook(input:Element):ComposerLook {
 let scope:Element=input;
 for(let i=0;i<5&&scope.parentElement&&scope.parentElement!==scope.ownerDocument.body;i++)scope=scope.parentElement;
 return new Map(outermost(deepQuery(scope,COMPOSER_BUTTONS)).filter(e=>visible(e)&&!e.contains(input)).map(e=>{
  const css=e.ownerDocument.defaultView!.getComputedStyle(e);
  return [e,[(e as HTMLButtonElement).disabled,e.getAttribute('aria-disabled'),e.getAttribute('class'),css.opacity,css.cursor,css.backgroundColor,css.color].join('|')];
 }));
}
// Send controls usually wake up, or first appear, once the message box holds text: exactly one such button is Send.
export function wokenSend(before:ComposerLook,input:Element):{selector:string;evidence:string}|undefined {
 const woke=[...composerLook(input)].filter(([e,look])=>before.get(e)!==look&&!(e as HTMLButtonElement).disabled&&e.getAttribute('aria-disabled')!=='true'&&!notSend(e)&&!notTheChats(e,input));
 const p=woke.length===1?stableSelector(woke[0][0]):undefined;
 return p?.unique?{selector:p.selector,evidence:'became available when text was typed'}:undefined;
}
export function composerSend(root:Document,input:Element):{selector:string;evidence:string}|undefined {
 let scope:Element|null=input.parentElement;
 for(let depth=0;scope&&depth<4;depth++,scope=scope.parentElement){
  const candidates=outermost(deepQuery(scope,COMPOSER_BUTTONS)).filter(e=>visible(e)&&!e.contains(input)&&!notSend(e)&&!notTheChats(e,input));
  if(candidates.length>1)return undefined;
  if(candidates.length===1){
   // A button whose words say something else ("Revert", "Export") is not Send just because it stands alone, unless it
   // submits the form of the message box. The Enter key cannot hit a wrong control.
   const [e]=candidates,words=label(e);
   if(/\p{L}{2}/u.test(words)&&!sendLabel(words)&&!sendName(namesOf(e))&&!((e as HTMLButtonElement).type==='submit'&&!!chatForm(input)?.contains(e)))return undefined;
   const p=stableSelector(e);
   return p.unique?{selector:p.selector,evidence:'the only actionable button in the message composer (after typing)'}:undefined;
  }
 }
 return undefined;
}

// Best send control right now (used after typing, when many sites first reveal Send).
export function bestSend(root:Document,input:Element):{selector:string;confidence:number}|undefined {
 const r=decide('send',sends(root,input),true,'');
 return r.status==='selected'?{selector:r.selected!.selector,confidence:r.selected!.confidence}:undefined;
}

function messages(root:Root,table:typeof ASSISTANT,exclude:Element[]){
 const scored=[];
 for(const [selector,score,reason] of table){
  const m=deepQuery(root,selector);
  if(!m.length)continue;
  if(m.some(x=>exclude.some(e=>x===e||x.contains(e))))continue;
  scored.push({selector,score,reasons:[reason+' ('+m.length+' visible)']});
 }
 return scored;
}

function discoverIn(root:Document,location:Location):Omit<DiscoveryReport,'url'|'frame'> {
 const warnings:string[]=[];
 if(deepQuery(root,'[data-hydra="input"]').filter(visible).length===1){
  const roles:Record<string,RoleResult>={};
  for(const role of ['input','send','response','reset'])roles[role]={role,status:'selected',alternatives:[],
   selected:{selector:(DEFAULT_ADAPTER as any)[role],confidence:1,reasons:['HYDRA data-hydra marker'],matches:1,label:role},explanation:'HYDRA data-hydra marker'};
  return {kind:'hydra',roles,adapter:{...DEFAULT_ADAPTER},complete:true,warnings};
 }
 const input=decide('input',inputs(root),true,'No visible message editor. Open the chat view, or pick the input with the visual picker.');
 const inputElement=input.status==='selected'?deepQuery(root,input.selected!.selector)[0]:undefined;
 const send=decide('send',sends(root,inputElement),true,'No send control recognized. Pick it with the visual picker.');
 const reset=decide('reset',resets(root,inputElement),true,'No New chat control recognized. Pick it with the visual picker, or let HYDRA start each conversation by reloading the page.');
 const excluded=[inputElement,...deepQuery(root,'textarea,[contenteditable="true"]')].filter(Boolean) as Element[];
 const response=decide('response',messages(root,ASSISTANT,excluded),true,'No assistant message visible yet. Click New chat (a greeting may appear) or pick an assistant message after a normal manual exchange.');
 const user=decide('user',messages(root,USER,excluded),false,'No user messages visible. Optional, but it strengthens freshness and delivery proof; pick one after a manual exchange.');
 const busyFound=deepQuery(root,BUSY).filter(visible).length;
 const busy:RoleResult={role:'busy',status:'unverified',alternatives:[],selected:{selector:BUSY,confidence:.5,reasons:['common stop/generating indicators'],matches:busyFound,label:'stop / generating indicator'},
  explanation:'Indicators are only visible while generating; checked during the first request.'};
 const conversationPath=/\/(c|chat|conversation|conversations|thread|threads|t)\/[A-Za-z0-9_-]{6,}/.test(location.pathname);
 const identity:RoleResult=conversationPath?{role:'identity',status:'selected',alternatives:[],selected:{selector:'url',confidence:.7,reasons:['conversation identifier in the URL path'],matches:1,label:'URL path'},explanation:'conversation identifier in the URL path'}:
  {role:'identity',status:'unverified',alternatives:[],explanation:'No conversation identifier visible in the URL. Freshness relies on message structure.'};
 const markers=response.selected?deepQuery(root,response.selected.selector).some(e=>e.hasAttribute('data-complete')):false;
 const roles={input,send,reset,response,user,busy,identity};
 const adapter:Partial<Adapter>={kind:'generic',frame:'',container:'',confirm:''};
 for(const r of [input,send,reset,response,user])if(r.status==='selected')(adapter as any)[r.role]=r.selected!.selector;
 adapter.user=user.status==='selected'?user.selected!.selector:'';
 adapter.identity=conversationPath?'url':'none';
 if(markers){adapter.completion='marker';adapter.busy='';}
 else {adapter.completion='idle';adapter.busy=BUSY;warnings.push('This website has no completion marker. HYDRA sees that a reply is finished when the generating indicator has come and gone, the Send button or an action such as Copy is back, and the text stands still. Only replies that show all of this can verify a finding.');}
 const complete=[input,send,reset,response].every(r=>r.status==='selected');
 return {kind:'generic',roles,adapter,complete,warnings};
}

// How sure a report is that it found a message box: 0 when none was selected.
const inputConfidence=(r:Pick<DiscoveryReport,'roles'>)=>r.roles.input?.status==='selected'?r.roles.input.selected!.confidence:0;

export function discover():DiscoveryReport {
 const top=discoverIn(document,location),here=inputConfidence(top);
 // Same-origin chat frames: look inside, never across origins. A page around an embedded chat often has text
 // fields of its own (a search box, a newsletter form), so a frame that clearly holds the chat wins over them.
 const frames=deepQuery(document,'iframe').filter(visible);
 const usable=frames.map(f=>({f,doc:frameDocument(f)})).filter(x=>x.doc&&x.doc.body);
 const inside=here>=.9?[]:usable.map(x=>({frame:stableSelector(x.f).selector,report:discoverIn(x.doc!,x.doc!.location)}));
 const results=inside.filter(x=>inputConfidence(x.report)>=here+MARGIN);
 const only=results.length===1?results[0]:here||top.roles.input.status!=='missing'?undefined:
  inside.filter(x=>x.report.roles.input.status!=='missing').length===1?inside.find(x=>x.report.roles.input.status!=='missing'):undefined;
 if(only){
  const r=only;
  return {url:location.href,...r.report,frame:r.frame,adapter:{...r.report.adapter,frame:r.frame},
   warnings:[...r.report.warnings,'Chat found inside a same-origin iframe ('+r.frame+').']};
 }
 if(here)return {url:location.href,frame:'',...top};
 // Cross-origin frames cannot be inspected from here. Report where they come from, so the panel can ask for
 // access to that origin and run HYDRA inside the frame itself.
 const others:FrameCandidate[]=deepQuery(document,'iframe').filter(f=>!frameDocument(f)).map(f=>{
  const frame=f as HTMLIFrameElement,box=frame.getBoundingClientRect();
  let origin='';try{origin=new URL(frame.src,location.href).origin;}catch{/* no usable address */}
  return {origin:origin==='null'?'':origin,selector:stableSelector(frame).selector,visible:visible(frame),width:Math.round(box.width),height:Math.round(box.height),
   label:head([frame.title,frame.name,frame.id,frame.getAttribute('aria-label')??''].join(' ').trim(),200)};
 }).slice(0,20);
 const shown=others.filter(f=>f.visible).length,launcher=launchers(document);
 return {url:location.href,frame:'',...top,frames:others,...(launcher?{launcher}:{}),warnings:[...top.warnings,
  ...(results.length>1?['Several same-origin frames contain editors; pick the chat input to choose one.']:[]),
  ...(launcher?['The chat looks closed. '+launcher.label+' seems to open it.']:[]),
  ...(shown?[shown+' frame(s) from other sites are on this page. If the chat is one of them, HYDRA asks for access to that site and runs inside the frame.']:[])]};
}
