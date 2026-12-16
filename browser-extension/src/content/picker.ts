// Visual element picker. A full-viewport shield inside a closed shadow root absorbs every
// pointer event, so selecting a Send or New chat button can never activate it.
import {stableSelector,collectionSelector,deepQuery,describe,frameDocument,outermost,shadowOf} from './selectors.ts';

export type PickRole='input'|'send'|'response'|'user'|'reset'|'confirm'|'busy'|'container'|'frame';
export type PickResult={role:PickRole;selector:string;matches:number;unique:boolean;strategy:string;frame:string;label:string};
export const ROLE_NAMES:Record<PickRole,string>={input:'Chat input',send:'Send button',response:'Assistant response',user:'User message',
 reset:'New conversation button',confirm:'Reset confirmation',busy:'Generation indicator',container:'Conversation container',frame:'Chat frame'};
const COLLECTION=new Set<PickRole>(['response','user']);

const STYLE=`:host{all:initial}
.shield{position:fixed;inset:0;z-index:2147483646;cursor:crosshair;background:transparent}
.box{position:fixed;z-index:2147483647;pointer-events:none;border:2px solid #5e6ad2;background:rgba(94,106,210,.12);border-radius:3px;display:none}
.tip{position:fixed;z-index:2147483647;pointer-events:none;max-width:420px;font:12px/1.45 system-ui,sans-serif;color:#e6edf3;background:#161b22;border:1px solid #30363d;border-radius:6px;padding:7px 9px;display:none;overflow-wrap:anywhere}
.tip b{color:#e6edf3;font-weight:600}.tip code{font:11px ui-monospace,monospace;color:#c9d1d9}.tip .warn{color:#d29922}
.bar{position:fixed;z-index:2147483647;left:50%;top:10px;transform:translateX(-50%);pointer-events:none;font:12px system-ui,sans-serif;color:#fff;background:#5e6ad2;border-radius:6px;padding:7px 12px;box-shadow:0 2px 10px rgba(0,0,0,.4)}
.mark{position:fixed;z-index:2147483647;pointer-events:none;border:2px dashed #3fb950;background:rgba(63,185,80,.10);border-radius:3px}
.mark span{position:absolute;top:-1px;left:-1px;transform:translateY(-100%);font:10px system-ui;background:#3fb950;color:#0d1117;padding:1px 5px;border-radius:2px}`;

function mount(){
 const host=document.createElement('hydra-live-overlay');
 const shadow=host.attachShadow({mode:'closed'});
 const style=document.createElement('style');style.textContent=STYLE;shadow.append(style);
 document.documentElement.append(host);
 return {host,shadow};
}

type Hit={element:Element;frame?:Element};

// Resolve the element under the pointer through open shadow roots and same-origin frames.
function elementAt(host:Element,x:number,y:number,doc:Document=document,frame?:Element):Hit|undefined {
 let element:Element|undefined=doc.elementsFromPoint(x,y).find(e=>e!==host&&!host.contains(e));
 if(!element)return;
 for(let shadow=shadowOf(element);shadow;shadow=shadowOf(element)){
  const inner:Element|undefined=shadow.elementsFromPoint(x,y).find(e=>e!==element);
  if(!inner||inner===element)break;
  element=inner;
 }
 const inner=frameDocument(element);
 if(inner){
  const rect=element.getBoundingClientRect(),css=getComputedStyle(element);
  const hit=elementAt(host,x-rect.left-parseFloat(css.borderLeftWidth||'0'),y-rect.top-parseFloat(css.borderTopWidth||'0'),inner,element);
  if(hit)return hit;
 }
 return {element,frame};
}

function normalize(element:Element,role:PickRole):Element {
 if(role==='input'){
  const editor='textarea,input,[contenteditable="true"],[contenteditable=""],[role="textbox"]';
  const own=element.closest(editor);if(own)return own;
  const inside=element.querySelectorAll(editor);if(inside.length===1)return inside[0];
 }
 if(role==='send'||role==='reset'||role==='confirm')return element.closest('button,[role="button"],a,input[type="submit"],input[type="button"]')??element;
 return element;
}

function frameRect(rect:DOMRect,frame?:Element){
 if(!frame)return rect;
 const outer=frame.getBoundingClientRect();
 return new DOMRect(rect.left+outer.left,rect.top+outer.top,rect.width,rect.height);
}

let active:{stop:()=>void}|undefined;

export function stopPicker(){active?.stop();active=undefined;}

export function startPicker(role:PickRole,exclude:()=>Element[],done:(result:PickResult|null)=>void){
 stopPicker();
 const {host,shadow}=mount();
 const shield=document.createElement('div');shield.className='shield';
 const box=document.createElement('div');box.className='box';
 const tip=document.createElement('div');tip.className='tip';
 const bar=document.createElement('div');bar.className='bar';
 bar.textContent='HYDRA Live · selecting '+ROLE_NAMES[role]+' · click to choose · ↑/↓ parent/child · Esc to cancel';
 shadow.append(shield,box,tip,bar);
 let hit:Hit|undefined,stack:Element[]=[],lastKey:Element|undefined,proposal:{selector:string;matches:number;unique:boolean;strategy:string}|undefined;
 const propose=(element:Element)=>COLLECTION.has(role)?collectionSelector(element,exclude()):stableSelector(element);
 const draw=(x?:number,y?:number)=>{
  if(!hit){box.style.display=tip.style.display='none';return;}
  const element=stack[stack.length-1]??hit.element;
  const r=frameRect(element.getBoundingClientRect(),hit.frame);
  Object.assign(box.style,{display:'block',left:r.left+'px',top:r.top+'px',width:r.width+'px',height:r.height+'px'});
  if(element!==lastKey){lastKey=element;try{proposal=propose(element);}catch{proposal=undefined;}}
  tip.replaceChildren();
  const head=document.createElement('b');head.textContent=ROLE_NAMES[role];
  const what=document.createElement('div');what.textContent=describe(element);
  const sel=document.createElement('code');sel.textContent=proposal?proposal.selector:'no stable selector';
  const meta=document.createElement('div');
  meta.textContent=proposal?(proposal.matches+' match'+(proposal.matches===1?'':'es')+' · '+proposal.strategy):'';
  if(proposal&&!COLLECTION.has(role)&&!proposal.unique)meta.className='warn';
  tip.append(head,what,sel,meta);
  tip.style.display='block';
  const px=x??r.left,py=y??r.bottom;
  tip.style.left=Math.min(px+12,innerWidth-430)+'px';
  tip.style.top=(py+16>innerHeight-90?Math.max(4,py-90):py+16)+'px';
 };
 const block=(e:Event)=>{e.preventDefault();e.stopPropagation();e.stopImmediatePropagation();};
 const move=(e:PointerEvent)=>{
  block(e);
  const next=elementAt(host,e.clientX,e.clientY);
  if(next){const element=normalize(next.element,role);if(element!==stack[0]){hit={...next,element};stack=[element];}}
  draw(e.clientX,e.clientY);
 };
 const choose=(e:Event)=>{
  block(e);
  const element=stack[stack.length-1];
  if(!element||!hit){return;}
  let result:PickResult;
  try{
   const p=propose(element);
   const frame=hit.frame&&role!=='frame'?stableSelector(hit.frame).selector:'';
   result={role,selector:role==='frame'&&hit.frame?stableSelector(hit.frame).selector:p.selector,matches:p.matches,unique:p.unique,strategy:p.strategy,frame,label:describe(element)};
  }catch{return;}
  stop();done(result);
 };
 const key=(e:KeyboardEvent)=>{
  if(e.key==='Escape'){block(e);stop();done(null);return;}
  if(e.key==='ArrowUp'&&stack.length){block(e);const top=stack[stack.length-1];if(top.parentElement&&top.parentElement!==document.body)stack.push(top.parentElement);draw();}
  else if(e.key==='ArrowDown'&&stack.length>1){block(e);stack.pop();draw();}
  else if(e.key==='Enter'||e.key===' '){choose(e);}
  else block(e);
 };
 // Scrolling chat panes must still work while the shield is up.
 const wheel=(e:WheelEvent)=>{
  block(e);
  let el:Element|null=elementAt(host,e.clientX,e.clientY)?.element??null;
  while(el&&!(el.scrollHeight>el.clientHeight&&/(auto|scroll)/.test(getComputedStyle(el).overflowY)))el=el.parentElement;
  (el??document.scrollingElement)?.scrollBy(e.deltaX,e.deltaY);
  draw();
 };
 const swallow=['pointerdown','pointerup','mousedown','mouseup','dblclick','contextmenu','auxclick','touchstart','touchend'];
 shield.addEventListener('pointermove',move);shield.addEventListener('click',choose);shield.addEventListener('wheel',wheel,{passive:false});
 for(const type of swallow)shield.addEventListener(type,block);
 window.addEventListener('keydown',key,true);
 const stop=()=>{
  shield.removeEventListener('pointermove',move);shield.removeEventListener('click',choose);
  window.removeEventListener('keydown',key,true);host.remove();
  if(active?.stop===stop)active=undefined;
 };
 active={stop};
}

// Outline every element a selector matches, numbered, for a few seconds.
export function preview(selector:string,frame:string,seconds=4):{matches:number} {
 let root:Document=document,offset:Element|undefined;
 if(frame){const f=deepQuery(document,frame)[0];const d=f&&frameDocument(f);if(!d)return {matches:0};root=d;offset=f;}
 const matches=outermost(deepQuery(root,selector));
 const {host,shadow}=mount();
 matches.slice(0,50).forEach((element,i)=>{
  const r=frameRect(element.getBoundingClientRect(),offset);
  const mark=document.createElement('div');mark.className='mark';
  Object.assign(mark.style,{left:r.left+'px',top:r.top+'px',width:r.width+'px',height:r.height+'px'});
  const n=document.createElement('span');n.textContent=String(i+1);mark.append(n);shadow.append(mark);
 });
 setTimeout(()=>host.remove(),seconds*1000);
 return {matches:matches.length};
}
