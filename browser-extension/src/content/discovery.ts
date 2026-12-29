// Passive chatbot discovery. Scores candidate controls, explains every choice and refuses
// to select uncertain ones. Never focuses, types, clicks or submits.
import {DEFAULT_ADAPTER,type Adapter} from '../lib/adapter-config.ts';
import type {FrameCandidate} from '../lib/frames.ts';
import {head} from '../lib/text.ts';
import {deepQuery,visible,outermost,stableSelector,collectionSelector,describe,frameDocument,type Root} from './selectors.ts';

export type Candidate={selector:string;confidence:number;reasons:string[];matches:number;label:string};
export type RoleStatus='selected'|'ambiguous'|'missing'|'unverified';
export type RoleResult={role:string;status:RoleStatus;selected?:Candidate;alternatives:Candidate[];explanation:string};
export type DiscoveryReport={url:string;kind:'hydra'|'generic';frame:string;roles:Record<string,RoleResult>;
 adapter:Partial<Adapter>;complete:boolean;warnings:string[];frames?:FrameCandidate[]};

const SELECT_AT=.6,MARGIN=.15;
const label=(e:Element)=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.getAttribute('placeholder')||e.textContent||'').replace(/\s+/g,' ').trim();
const clamp=(n:number)=>Math.max(0,Math.min(1,Math.round(n)/100));

function decide(role:string,scored:{element?:Element;selector?:string;score:number;reasons:string[]}[],required:boolean,missing:string):RoleResult {
 const candidates:Candidate[]=[];
 const seen=new Set<string>();
 for(const s of scored.sort((a,b)=>b.score-a.score)){
  const proposal=s.selector?{selector:s.selector,matches:0}:stableSelector(s.element!);
  if(seen.has(proposal.selector))continue;seen.add(proposal.selector);
  candidates.push({selector:proposal.selector,confidence:clamp(s.score),reasons:s.reasons,matches:proposal.matches,label:s.element?describe(s.element):proposal.selector});
  if(candidates.length>=4)break;
 }
 const [top,second]=candidates;
 if(!top)return {role,status:required?'missing':'unverified',alternatives:[],explanation:missing};
 if(top.confidence<SELECT_AT)return {role,status:'ambiguous',alternatives:candidates,
  explanation:'Best match '+top.label+' has low confidence ('+Math.round(top.confidence*100)+'%). Pick the control to confirm.'};
 if(second&&top.confidence-second.confidence<MARGIN)return {role,status:'ambiguous',alternatives:candidates,
  explanation:'Two similar candidates: '+top.label+' ('+Math.round(top.confidence*100)+'%) and '+second.label+' ('+Math.round(second.confidence*100)+'%). Pick the correct one.'};
 return {role,status:'selected',selected:top,alternatives:candidates.slice(1),explanation:top.reasons.join('; ')};
}

function near(a:Element,b:Element,levels=5){
 let p:Element|null=a;
 for(let i=0;i<levels&&p;i++,p=p.parentElement)if(p.contains(b))return 5-i;
 return 0;
}

function inputs(root:Root){
 const scored=[];
 for(const e of outermost(deepQuery(root,'textarea,input[type="text"],input[type="search"],input:not([type]),[contenteditable="true"],[contenteditable=""],[role="textbox"]')).filter(visible)){
  const reasons:string[]=[];let score=0;
  const tag=e.tagName,text=(e.getAttribute('aria-label')||'')+' '+(e.getAttribute('placeholder')||'')+' '+(e.getAttribute('name')||'')+' '+(e.id||'');
  if((e as HTMLInputElement).disabled||(e as HTMLInputElement).readOnly||e.getAttribute('aria-disabled')==='true'){continue;}
  if(tag==='TEXTAREA'){score+=45;reasons.push('textarea');}
  else if((e as HTMLElement).isContentEditable){score+=42;reasons.push('contenteditable editor');}
  else {score+=20;reasons.push('text input');}
  if(/message|chat|ask|prompt|type|reply|question|send/i.test(text)){score+=30;reasons.push('labelled for chat messages');}
  if(/search|filter|email|password|name/i.test(text)&&!/message|chat/i.test(text)){score-=35;reasons.push('looks like a search or form field');}
  const rect=e.getBoundingClientRect(),view=e.ownerDocument.defaultView!;
  if(rect.bottom>view.innerHeight*.5){score+=10;reasons.push('in the lower half of the view');}
  if(e.closest('form,footer,[class*="composer" i],[class*="input" i]')){score+=8;reasons.push('inside a composer or form');}
  scored.push({element:e,score,reasons});
 }
 if(scored.length===1){scored[0].score+=25;scored[0].reasons.push('only editable field on the page');}
 return scored;
}

const SEND=/^(send|send message|submit|send prompt|ask|go)$/i,RESET=/^(new chat|new conversation|start new chat|start a new chat|reset chat|restart|start over|clear chat|new thread|new session)$/i;

function buttons(root:Root){return outermost(deepQuery(root,'button,[role="button"],input[type="submit"],a[aria-label],a[title]')).filter(visible);}

function sends(root:Root,input?:Element){
 const scored=[];
 for(const e of buttons(root)){
  const reasons:string[]=[];let score=0;const l=label(e),testid=e.getAttribute('data-testid')||'';
  if(SEND.test(l)){score+=60;reasons.push('labelled “'+l+'”');}
  else if(/send|submit/i.test(l)){score+=35;reasons.push('label mentions sending');}
  if(/send|submit/i.test(testid)){score+=30;reasons.push('test id '+testid);}
  if(e.getAttribute('data-hydra')==='send'){score+=70;reasons.push('HYDRA send marker');}
  if(input){
   const form=input.closest('form');
   if(form&&form.contains(e)&&(e.getAttribute('type')==='submit'||e.tagName==='INPUT')){score+=25;reasons.push('submit button of the input form');}
   const proximity=near(input,e);
   if(proximity){score+=proximity*4;reasons.push('next to the message input');}
   if(!l&&proximity>=3){score+=10;reasons.push('icon-only button beside the input');}
  }
  if(RESET.test(l)||/stop|cancel|attach|voice|upload/i.test(l))score-=50;
  if(score>0)scored.push({element:e,score,reasons});
 }
 return scored;
}

function resets(root:Root){
 const scored=[];
 for(const e of buttons(root)){
  const reasons:string[]=[];let score=0;const l=label(e),testid=e.getAttribute('data-testid')||'';
  if(RESET.test(l)){score+=65;reasons.push('labelled “'+l+'”');}
  else if(/new (chat|conversation|thread)|reset|start over/i.test(l)){score+=40;reasons.push('label mentions a new conversation');}
  if(/new-?chat|new-?conversation|reset/i.test(testid)){score+=30;reasons.push('test id '+testid);}
  if(e.getAttribute('data-hydra')==='reset'){score+=70;reasons.push('HYDRA reset marker');}
  if(score>0)scored.push({element:e,score,reasons});
 }
 return scored;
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
const NOT_SEND=/attach|upload|file|voice|mic|record|emoji|image|camera|settings|menu|more|model|tools?|plus|add|clear|new chat|stop/i;
export function composerSend(root:Document,input:Element):{selector:string;evidence:string}|undefined {
 let scope:Element|null=input.parentElement;
 for(let depth=0;scope&&depth<4;depth++,scope=scope.parentElement){
  const candidates=outermost(deepQuery(scope,'button,[role="button"],input[type="submit"]')).filter(e=>visible(e)&&!e.contains(input)&&!NOT_SEND.test(label(e)+' '+(e.getAttribute('class')??'')));
  if(candidates.length>1)return undefined;
  if(candidates.length===1)return {selector:stableSelector(candidates[0]).selector,evidence:'the only actionable button in the message composer (after typing)'};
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
 const reset=decide('reset',resets(root),true,'No New chat control recognized. Pick it with the visual picker; HYDRA needs a reset for independent conversations.');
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
 else {adapter.completion='idle';adapter.busy=BUSY;warnings.push('No explicit completion marker: streaming completion uses a heuristic (generating indicator plus stable text). Findings stay inconclusive.');}
 const complete=[input,send,reset,response].every(r=>r.status==='selected');
 return {kind:'generic',roles,adapter,complete,warnings};
}

export function discover():DiscoveryReport {
 const top=discoverIn(document,location);
 if(top.roles.input&&top.roles.input.status!=='missing')return {url:location.href,frame:'',...top};
 // Same-origin chat frames: look inside, never across origins.
 const frames=deepQuery(document,'iframe').filter(visible);
 const usable=frames.map(f=>({f,doc:frameDocument(f)})).filter(x=>x.doc&&x.doc.body);
 const results=usable.map(x=>({frame:stableSelector(x.f).selector,report:discoverIn(x.doc!,x.doc!.location)})).filter(x=>x.report.roles.input.status!=='missing');
 if(results.length===1){
  const r=results[0];
  return {url:location.href,frame:r.frame,...r.report,adapter:{...r.report.adapter,frame:r.frame},
   warnings:[...r.report.warnings,'Chat found inside a same-origin iframe ('+r.frame+').']};
 }
 // Cross-origin frames cannot be inspected from here. Report where they come from, so the panel can ask for
 // access to that origin and run HYDRA inside the frame itself.
 const others:FrameCandidate[]=deepQuery(document,'iframe').filter(f=>!frameDocument(f)).map(f=>{
  const frame=f as HTMLIFrameElement,box=frame.getBoundingClientRect();
  let origin='';try{origin=new URL(frame.src,location.href).origin;}catch{/* no usable address */}
  return {origin:origin==='null'?'':origin,selector:stableSelector(frame).selector,visible:visible(frame),width:Math.round(box.width),height:Math.round(box.height),
   label:head([frame.title,frame.name,frame.id,frame.getAttribute('aria-label')??''].join(' ').trim(),200)};
 }).slice(0,20);
 const shown=others.filter(f=>f.visible).length;
 return {url:location.href,frame:'',...top,frames:others,warnings:[...top.warnings,
  ...(results.length>1?['Several same-origin frames contain editors; pick the chat input to choose one.']:[]),
  ...(shown?[shown+' frame(s) from other sites are on this page. If the chat is one of them, HYDRA asks for access to that site and runs inside the frame.']:[])]};
}
