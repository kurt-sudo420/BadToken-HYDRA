// DOM selector utilities for the isolated-world adapter. Read-only: nothing here clicks or types.
import {fail} from '../lib/diagnostics.ts';
import {head} from '../lib/text.ts';
import {plainLabel} from '../lib/labels.ts';

export type Root=Document|ShadowRoot|Element;

// Walking every node for shadow roots is costly on large chat pages; cache briefly while polling.
const shadowCache=new WeakMap<Root,{at:number;roots:ShadowRoot[]}>();
function shadowRoots(root:Root,fresh=false):ShadowRoot[] {
 const cached=shadowCache.get(root);
 if(!fresh&&cached&&Date.now()-cached.at<250&&cached.roots.every(r=>r.host.isConnected))return cached.roots;
 const roots=findShadowRoots(root);
 shadowCache.set(root,{at:Date.now(),roots});
 return roots;
}
// The shadow root of a host, open or closed. Closed roots hide from page scripts, not from the extension:
// Chrome gives content scripts chrome.dom.openOrClosedShadowRoot for exactly this. Read-only lookup.
type DomApi={openOrClosedShadowRoot?:(element:HTMLElement)=>ShadowRoot|null};
export function shadowOf(element:Element):ShadowRoot|null {
 if(element.localName==='hydra-live-overlay')return null; // HYDRA's own picker overlay is never part of the page
 if(element.shadowRoot)return element.shadowRoot;
 const dom=(globalThis as {chrome?:{dom?:DomApi}}).chrome?.dom;
 if(!dom?.openOrClosedShadowRoot||!(element instanceof HTMLElement))return null;
 try{return dom.openOrClosedShadowRoot(element)??null;}catch{return null;}
}
function findShadowRoots(root:Root):ShadowRoot[] {
 const found:ShadowRoot[]=[];
 const walk=(node:Root)=>{
  for(const element of node.querySelectorAll('*')){const shadow=shadowOf(element);if(shadow){found.push(shadow);walk(shadow);}}
 };
 // An element that is itself a component draws its own shadow root too.
 const own=(root as Node).nodeType===1?shadowOf(root as Element):null;
 if(own){found.push(own);walk(own);}
 walk(root);
 return found;
}

// Selector matches in the root and every shadow root below it, open or closed.
export function allShadowRoots(root:Root,fresh=false):ShadowRoot[] {return shadowRoots(root,fresh);}

// Many sites give a control nothing to select it by except its words: no id, no label attribute, only generated or
// shared classes. A HYDRA selector may therefore end in :hydra-label("New chat"), which keeps the CSS matches whose
// visible label says exactly that. It is data like the rest: text that is compared, never run.
const LABELLED=/^([\s\S]*):hydra-label\("((?:[^"\\]|\\.)*)"\)$/;
export function splitLabel(selector:string):{css:string;label?:string} {
 const m=LABELLED.exec(selector);
 return m?{css:m[1]||'*',label:m[2].replace(/\\(.)/g,'$1')}:{css:selector};
}
export const controlLabel=(e:Element)=>plainLabel(e.getAttribute('aria-label')||e.getAttribute('title')||e.textContent||'');

export function deepQuery(root:Root,selector:string):Element[] {
 if(!selector||selector.length>1000)fail('ADAPTER_INVALID','Missing or excessive CSS selector');
 const {css,label}=splitLabel(selector);
 const run=(scope:Root)=>{
  try{const all=[...scope.querySelectorAll(css)];return label===undefined?all:all.filter(e=>controlLabel(e)===label);}
  catch{return fail('ADAPTER_INVALID','Invalid CSS selector',{selector});}
 };
 const collect=(fresh:boolean)=>{const found=run(root);for(const shadow of shadowRoots(root,fresh))found.push(...run(shadow));return found;};
 const found=collect(false);
 // Components may attach new shadow roots at any time: an empty result is re-checked uncached.
 return found.length||!shadowCache.has(root)?found:collect(true);
}

export function validSelector(selector:string){
 try{document.createDocumentFragment().querySelector(splitLabel(selector).css);return true;}catch{return false;}
}

export function visible(element:Element):boolean{
 const win=element.ownerDocument.defaultView;
 if(!win)return false;
 const css=win.getComputedStyle(element);
 // "display: contents" has no box of its own; it shows whatever its children show.
 if(css.display==='contents')return [...element.childNodes].some(n=>n.nodeType===1?visible(n as Element):n.nodeType===3&&!!n.textContent?.trim());
 return element.getClientRects().length>0&&css.display!=='none'&&css.visibility!=='hidden';
}

// Components draw their content in shadow roots, which textContent and innerText leave out. A chat that shows each
// message inside one (Panel, many enterprise platforms) would look empty, and a reply that puts its code block in one
// would lose it. These read an element the way it is drawn: a component's shadow root, with slotted content in place.
const NO_TEXT=new Set(['STYLE','SCRIPT','TEMPLATE','NOSCRIPT']);
export function drawnChildren(e:Element):Node[] {
 const shadow=shadowOf(e);
 if(shadow)return [...shadow.childNodes];
 if(e.localName==='slot'){const given=(e as HTMLSlotElement).assignedNodes?.()??[];if(given.length)return given;}
 return [...e.childNodes];
}
const hasComponents=(e:Element)=>shadowRoots(e).length>0;
export function deepText(e:Element):string {
 if(!hasComponents(e))return e.textContent??'';
 const walk=(n:Node):string=>n.nodeType===3?(n as Text).data:n.nodeType===1&&!NO_TEXT.has((n as Element).tagName)?drawnChildren(n as Element).map(walk).join(''):'';
 return walk(e);
}
export function deepInnerText(e:Element):string {
 const plain=(x:Element)=>(x as HTMLElement).innerText??x.textContent??'';
 if(!hasComponents(e))return plain(e);
 const out:string[]=[],win=e.ownerDocument.defaultView!;
 const walk=(n:Node)=>{
  if(n.nodeType===3){out.push((n as Text).data.replace(/\s+/g,' '));return;}
  if(n.nodeType!==1||NO_TEXT.has((n as Element).tagName))return;
  const x=n as Element,css=win.getComputedStyle(x);
  if(css.display==='none'||css.visibility==='hidden')return;
  const block=!/^(inline|contents|ruby)/.test(css.display);
  if(block)out.push('\n');
  if(hasComponents(x)||x.localName==='slot')drawnChildren(x).forEach(walk);else out.push(x.tagName==='BR'?'\n':plain(x));
  if(block)out.push('\n');
 };
 walk(e);
 return out.join('').replace(/[ \t]*\n[ \t]*/g,'\n').replace(/\n{3,}/g,'\n\n').trim();
}

// The page as it is drawn: from inside a component to the element that hosts it.
export function composedParent(e:Element):Element|null {
 if(e.parentElement)return e.parentElement;
 const root=e.getRootNode();
 return root.nodeType===11?(root as Partial<ShadowRoot>).host??null:null; // 11: a shadow root is a document fragment
}
export function composedContains(outer:Element,inner:Element) {
 for(let e:Element|null=inner;e;e=composedParent(e))if(e===outer)return true;
 return false;
}

// Text kept for screen readers only ("Bot said: ...") repeats a message where nobody sees it: in a clipped box, or
// drawn fully transparent.
export function unseen(e:Element){
 const css=e.ownerDocument.defaultView!.getComputedStyle(e),box=e.getBoundingClientRect();
 return (box.width<=2||box.height<=2)&&css.overflow!=='visible'||/^rect\((0|1)px[ ,]+(0|1)px[ ,]+(0|1)px[ ,]+(0|1)px\)$/.test(css.clip)||css.clipPath==='inset(50%)'||
  css.opacity==='0'||/^rgba\(.*, 0\)$/.test(css.color);
}
export function clipped(element:Element){
 for(let e:Element|null=element,i=0;e&&i<6&&e!==element.ownerDocument.body;e=composedParent(e),i++)if(unseen(e))return true;
 return false;
}

// Drop matches nested inside another match (a selector hitting both a message wrapper and its body).
export function outermost(elements:Element[]):Element[] {
 // Comparing every pair is too slow for a page that adds thousands of elements: walk up from each one instead.
 if(elements.length>60){
  const all=new Set(elements);
  return elements.filter(e=>{for(let p=composedParent(e);p;p=composedParent(p))if(all.has(p))return false;return true;});
 }
 // contains() stops at component borders; only a page with components needs the slower walk through them.
 const roots=new Set(elements.map(e=>e.getRootNode?.()));
 const inside=(o:Element,e:Element)=>o.contains(e)||roots.size>1&&o.getRootNode()!==e.getRootNode()&&composedContains(o,e);
 return elements.filter(e=>!elements.some(o=>o!==e&&inside(o,e)));
}

// Hash-like tokens (css-1x2y3z, sc-a1b2c3) contain a digit; plain names such as chat-input do not.
const GENERATED=[/\d{4,}/,/^[a-z]{1,4}-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{5,}$/,/^_[A-Za-z0-9_-]{4,}$/,/[A-Z0-9]{6,}/,/^(:r|r-|radix-|headlessui-|mui-|ember\d|react-(?=.*\d))/i,/^[a-f0-9]{8,}$/i,/__[A-Za-z0-9]{5,}$/,/^(?=(?:[a-z]*[A-Z0-9]){3})[A-Za-z0-9]{5,8}_/];
export function stableToken(value:string){
 return !!value&&value.length<=48&&!GENERATED.some(p=>p.test(value));
}
// "ng-19", "message_42", "c7": a counter the page hands out as it builds elements. It says nothing about the element,
// and the next page load or the next message may give the same number to another one.
export const numbered=(id:string)=>/^[A-Za-z_-]{0,24}\d+$/.test(id);
const esc=(v:string)=>CSS.escape(v);
// A CSS string: backslashes and quotes escaped, and control characters (a line break in a label) as hex escapes.
export const quote=(v:string)=>'"'+v.replace(/[\\"]/g,c=>'\\'+c).replace(/[\u0000-\u001f\u007f]/g,c=>'\\'+c.charCodeAt(0).toString(16)+' ')+'"';
const ATTRIBUTES=['data-testid','data-test','data-qa','data-cy','data-hydra','aria-label','name','placeholder','title','data-role','role'];

// Where a selector is counted: the element's whole document with every shadow root in it, the scope the adapter
// searches at scan time (deepQuery from the document). Counting inside the element's own shadow root only would
// call a selector unique that also matches in the page or in another component.
function scopeOf(element:Element):Document {
 return element.ownerDocument;
}

function simpleCandidates(element:Element):string[] {
 const tag=element.tagName.toLowerCase(),out:string[]=[];
 const id=element.id&&stableToken(element.id)?'#'+esc(element.id):'';
 // Pages do repeat an id, for example on a hidden twin of a control: the tag can still tell the two apart.
 if(id&&!numbered(element.id))out.push(id,tag+id);
 for(const attribute of ATTRIBUTES){
  const value=element.getAttribute(attribute);
  if(value&&value.length<=80&&!/[\n\r]/.test(value)&&!(attribute==='name'&&numbered(value))){out.push(tag+'['+attribute+'='+quote(value)+']');out.push('['+attribute+'='+quote(value)+']');}
 }
 const classes=[...element.classList].filter(stableToken).slice(0,4);
 for(const c of classes)out.push(tag+'.'+esc(c));
 if(classes.length>=2)out.push(tag+'.'+esc(classes[0])+'.'+esc(classes[1]));
 if(id&&numbered(element.id))out.push(id); // better than a position in the page, worse than everything else
 return out;
}

function structural(element:Element):string {
 const parts:string[]=[];let current:Element|null=element;
 while(current&&current.parentElement){
  const parent:Element=current.parentElement;
  const tag=current.tagName;
  const same=[...parent.children].filter(e=>e.tagName===tag);
  parts.unshift(current.tagName.toLowerCase()+(same.length>1?':nth-of-type('+(same.indexOf(current)+1)+')':''));
  current=parent;
 }
 if(current)parts.unshift(current.tagName.toLowerCase());
 return parts.join(' > ');
}

export type Proposal={selector:string;matches:number;unique:boolean;strategy:string};

// Layout classes (Tailwind and similar) say how an element is drawn, not what it is.
const LAYOUT=/^-?(?:flex|inline|block|grid|hidden|relative|absolute|fixed|sticky|static|contents|isolate|truncate|container|row|col|grow|shrink|w|h|m[trblxyse]?|p[trblxyse]?|gap|items|justify|self|place|order|text|bg|border|rounded|shadow|min|max|overflow|space|font|leading|tracking|whitespace|break|top|left|right|bottom|inset|z|opacity|transition|duration|ease|cursor|select|align|object|flex-row|flex-col)(?:-|$)/;
export const layoutOnly=(selector:string)=>{const classes=(selector.replace(/:not\([^)]*\)/g,'').match(/\.(?:\\.|[\w-])+/g)??[]).map(c=>c.slice(1));return classes.length>0&&!/[#\[]/.test(selector)&&classes.every(c=>LAYOUT.test(c));};

// A unique, human-readable selector for one control, verified against the live page.
export function stableSelector(element:Element,root:Root=scopeOf(element)):Proposal {
 const count=(s:string)=>{try{return deepQuery(root,s);}catch{return [];}};
 const own=simpleCandidates(element);
 for(const candidate of own.filter(c=>!layoutOnly(c))){
  const m=count(candidate);
  if(m.length===1&&m[0]===element)return {selector:candidate,matches:1,unique:true,strategy:'attribute'};
 }
 // The words on a control outlast its position: layouts shift as messages arrive, "New chat" does not.
 const text=element.matches('button,a,[role="button"],[role="menuitem"],[role="link"]')?controlLabel(element):'';
 if(text.length>1&&text.length<=40&&!/\d/.test(text)){
  const candidate=element.tagName.toLowerCase()+':hydra-label('+quote(text)+')',m=count(candidate);
  if(m.length===1&&m[0]===element)return {selector:candidate,matches:1,unique:true,strategy:'label'};
 }
 // Anchor to the closest uniquely identifiable ancestor.
 let ancestor=element.parentElement,depth=0;
 while(ancestor&&depth<6){
  for(const anchor of simpleCandidates(ancestor).filter(c=>!layoutOnly(c))){
   const am=count(anchor);
   if(am.length!==1)continue;
   for(const last of [...own.filter(c=>!layoutOnly(c)),element.tagName.toLowerCase()]){
    const candidate=anchor+' '+last,m=count(candidate);
    if(m.length===1&&m[0]===element)return {selector:candidate,matches:1,unique:true,strategy:'anchored'};
   }
  }
  ancestor=ancestor.parentElement;depth++;
 }
 // How it is drawn is still better than where it sits.
 for(const candidate of own.filter(layoutOnly)){
  const m=count(candidate);
  if(m.length===1&&m[0]===element)return {selector:candidate,matches:1,unique:true,strategy:'layout classes (fragile)'};
 }
 const fallback=structural(element),m=count(fallback);
 return {selector:fallback,matches:m.length,unique:m.length===1&&m[0]===element,strategy:'structural (fragile)'};
}

/** A selector for a per-message action (Copy, Regenerate) that the adapter can find on every later reply: built
 *  from the action's own attributes or classes (never its id, which is usually per message), or anchored to a
 *  stable ancestor inside the message, and quoted and escaped. It is proposed only when, searched the way the
 *  adapter searches a reply's own elements (`scope`, with shadow roots), it matches this very element and nothing
 *  that `accept` rejects. A label from text alone cannot be expressed in CSS, so a plain <button>Copy</button>
 *  with no attribute and no stable ancestor yields undefined. */
export function affordanceSelector(element:Element,scope:Element[],accept:(e:Element)=>boolean):string|undefined {
 const tag=element.tagName.toLowerCase();
 const own=(e:Element)=>simpleCandidates(e).filter(c=>!/^[a-z0-9-]*#/.test(c));
 const found=(selector:string)=>{
  const out=new Set<Element>();
  for(const x of scope){
   try{if(x.matches(selector))out.add(x);}catch{return undefined;}
   try{for(const m of deepQuery(x,selector))out.add(m);}catch{return undefined;}
  }
  return [...out];
 };
 const works=(selector:string)=>{const m=found(selector);return !!m&&m.includes(element)&&m.every(accept);};
 const direct=own(element).filter(c=>c.startsWith(tag));
 const anchored:string[]=[];
 for(let e=element.parentElement,depth=0;e&&depth<3&&scope.some(x=>x===e||x.contains(e));e=e.parentElement,depth++)
  for(const anchor of own(e))for(const last of [...direct,tag])anchored.push(anchor+' '+last);
 return [...direct,...anchored].find(works);
}

/** The selector of a generating indicator (Stop), named while it exists: its aria-label or test id, quoted and
 *  escaped, or else a verified selector for the element itself. */
export function indicatorSelector(element:Element):string {
 const tag=element.tagName.toLowerCase(),l=element.getAttribute('aria-label'),t=element.getAttribute('data-testid');
 return l?tag+'[aria-label='+quote(l)+']':t?'[data-testid='+quote(t)+']':stableSelector(element).selector;
}

const MESSAGE_ATTRIBUTES=['data-message-author-role','data-role','data-author','data-sender','data-author-role','data-testid','data-hydra','data-type','aria-roledescription'];

// Classes that come and go with what the user does or how far the page got ("focused", "read") do not mark a message.
const STATE=/(?:^|[-_])(?:focus(?:ed|-visible)?|active|hover(?:ed)?|selected|read|unread|seen|new|latest|last|first|loading|loaded|animat\w*|enter(?:ing|ed)?|leav\w*|open|visible|hidden|acknowledged|highlight\w*)$/i;

// A selector for a repeated element (assistant or user messages): it must match the picked
// element, may match its siblings, and must not match any excluded control.
const MESSAGE=/message|bubble|\bbot\b|assistant|reply|response|answer/i;
export const messageMark=(e:Element)=>MESSAGE_ATTRIBUTES.some(a=>e.hasAttribute(a))||MESSAGE.test(e.getAttribute('class')??'');
export function collectionSelector(element:Element,exclude:Element[]=[]):Proposal {
 const root=scopeOf(element),tag=element.tagName.toLowerCase();
 const candidates:{selector:string;weight:number}[]=[];
 for(const attribute of MESSAGE_ATTRIBUTES){
  const value=element.getAttribute(attribute);
  if(value&&value.length<=80&&!/\d{4,}/.test(value)){candidates.push({selector:'['+attribute+'='+quote(value)+']',weight:4});candidates.push({selector:tag+'['+attribute+'='+quote(value)+']',weight:4});}
 }
 const classes=[...element.classList].filter(stableToken);
 // A class that says "message" says more than one that says "markdown", which other text on the page can carry too.
 const mark=(c:string)=>STATE.test(c)?-2:MESSAGE.test(c)||/\b(?:user|human)\b/i.test(c)?1:0;
 for(const c of classes){candidates.push({selector:tag+'.'+esc(c),weight:2+mark(c)});candidates.push({selector:'.'+esc(c),weight:1+mark(c)});}
 for(let i=0;i<classes.length;i++)for(let j=i+1;j<classes.length;j++)candidates.push({selector:tag+'.'+esc(classes[i])+'.'+esc(classes[j]),weight:3+mark(classes[i])+mark(classes[j])});
 let best:{selector:string;score:number;matches:number}|undefined;
 // Often only one side is marked ("message" for the reply, "message message-own" for the user's): then the reply is
 // a message without that mark. Only marks of the excluded message itself, so nothing else is guessed.
 for(const c of [...candidates]){
  let m:Element[];try{m=outermost(deepQuery(root,c.selector));}catch{continue;}
  if(!m.includes(element))continue;
  const others=m.filter(x=>x!==element&&exclude.some(e=>x===e||x.contains(e)||e.contains(x)));
  for(const own of new Set(others.flatMap(x=>[...x.classList].filter(k=>stableToken(k)&&!element.classList.contains(k)))))
   if(others.every(x=>x.classList.contains(own)))candidates.push({selector:c.selector+':not(.'+esc(own)+')',weight:c.weight-1+mark(own)});
 }
 for(const c of candidates){
  let m:Element[];try{m=outermost(deepQuery(root,c.selector));}catch{continue;}
  if(!m.includes(element)||m.length>300)continue;
  if(m.some(x=>exclude.some(e=>x===e||x.contains(e)||e.contains(x))))continue;
  const score=c.weight*10+(m.length>1?5:0)-Math.max(0,m.length-50)/10;
  if(!best||score>best.score)best={selector:c.selector,score,matches:m.length};
 }
 if(best)return {selector:best.selector,matches:best.matches,unique:best.matches===1,strategy:best.score<5?'state':'collection'};
 const single=stableSelector(element,root);
 // Named through a parent's class or attribute ("the content inside a reply row") it finds later messages as well;
 // through an id, or by its place in the page, it finds this one only.
 return {...single,strategy:single.strategy==='anchored'&&!single.selector.startsWith('#')?'anchored':'single element only'};
}

export function describe(element:Element):string {
 const label=element.getAttribute('aria-label')||element.getAttribute('placeholder')||element.getAttribute('title')||(element.textContent||'').trim();
 const id=element.id&&stableToken(element.id)?'#'+element.id:'';
 const region=element.closest('nav,aside,header,footer,[id*="sidebar" i],[class*="sidebar" i]');
 const where=region?' in '+(region.id&&stableToken(region.id)?'#'+region.id:region.tagName.toLowerCase()==='div'?'sidebar':region.tagName.toLowerCase()):'';
 return element.tagName.toLowerCase()+id+(label?' “'+head(label.replace(/\s+/g,' '),40)+'”':'')+where;
}

export function frameDocument(frame:Element):Document|null {
 if(frame.tagName!=='IFRAME')return null;
 try{const f=frame as HTMLIFrameElement;void f.contentWindow?.location.href;return f.contentDocument;}catch{return null;}
}
