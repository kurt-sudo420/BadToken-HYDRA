// DOM selector utilities for the isolated-world adapter. Read-only: nothing here clicks or types.
import {fail} from '../lib/diagnostics.ts';
import {head} from '../lib/text.ts';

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
 walk(root);
 return found;
}

// Selector matches in the root and every shadow root below it, open or closed.
export function allShadowRoots(root:Root,fresh=false):ShadowRoot[] {return shadowRoots(root,fresh);}

export function deepQuery(root:Root,selector:string):Element[] {
 if(!selector||selector.length>1000)fail('ADAPTER_INVALID','Missing or excessive CSS selector');
 const run=(scope:Root)=>{
  try{return [...scope.querySelectorAll(selector)];}
  catch{return fail('ADAPTER_INVALID','Invalid CSS selector',{selector});}
 };
 const collect=(fresh:boolean)=>{const found=run(root);for(const shadow of shadowRoots(root,fresh))found.push(...run(shadow));return found;};
 const found=collect(false);
 // Components may attach new shadow roots at any time: an empty result is re-checked uncached.
 return found.length||!shadowCache.has(root)?found:collect(true);
}

export function validSelector(selector:string){
 try{document.createDocumentFragment().querySelector(selector);return true;}catch{return false;}
}

export function visible(element:Element){
 const win=element.ownerDocument.defaultView;
 if(!win)return false;
 const css=win.getComputedStyle(element);
 return element.getClientRects().length>0&&css.display!=='none'&&css.visibility!=='hidden';
}

// Drop matches nested inside another match (a selector hitting both a message wrapper and its body).
export function outermost(elements:Element[]):Element[] {
 return elements.filter(e=>!elements.some(o=>o!==e&&o.contains(e)));
}

// Hash-like tokens (css-1x2y3z, sc-a1b2c3) contain a digit; plain names such as chat-input do not.
const GENERATED=[/\d{4,}/,/^[a-z]{1,4}-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{5,}$/,/^_[A-Za-z0-9_-]{4,}$/,/[A-Z0-9]{6,}/,/^(:r|r-|radix-|headlessui-|mui-|ember\d|react-)/i,/^[a-f0-9]{8,}$/i,/__[A-Za-z0-9]{5,}$/];
export function stableToken(value:string){
 return !!value&&value.length<=48&&!GENERATED.some(p=>p.test(value));
}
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
 if(element.id&&stableToken(element.id))out.push('#'+esc(element.id));
 for(const attribute of ATTRIBUTES){
  const value=element.getAttribute(attribute);
  if(value&&value.length<=80&&!/[\n\r]/.test(value)){out.push(tag+'['+attribute+'='+quote(value)+']');out.push('['+attribute+'='+quote(value)+']');}
 }
 const classes=[...element.classList].filter(stableToken).slice(0,4);
 for(const c of classes)out.push(tag+'.'+esc(c));
 if(classes.length>=2)out.push(tag+'.'+esc(classes[0])+'.'+esc(classes[1]));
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

// A unique, human-readable selector for one control, verified against the live page.
export function stableSelector(element:Element,root:Root=scopeOf(element)):Proposal {
 const count=(s:string)=>{try{return deepQuery(root,s);}catch{return [];}};
 for(const candidate of simpleCandidates(element)){
  const m=count(candidate);
  if(m.length===1&&m[0]===element)return {selector:candidate,matches:1,unique:true,strategy:'attribute'};
 }
 // Anchor to the closest uniquely identifiable ancestor.
 let ancestor=element.parentElement,depth=0;
 while(ancestor&&depth<6){
  for(const anchor of simpleCandidates(ancestor)){
   const am=count(anchor);
   if(am.length!==1)continue;
   for(const own of [...simpleCandidates(element),element.tagName.toLowerCase()]){
    const candidate=anchor+' '+own,m=count(candidate);
    if(m.length===1&&m[0]===element)return {selector:candidate,matches:1,unique:true,strategy:'anchored'};
   }
  }
  ancestor=ancestor.parentElement;depth++;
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
 const own=(e:Element)=>simpleCandidates(e).filter(c=>!c.startsWith('#'));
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

// A selector for a repeated element (assistant or user messages): it must match the picked
// element, may match its siblings, and must not match any excluded control.
export function collectionSelector(element:Element,exclude:Element[]=[]):Proposal {
 const root=scopeOf(element),tag=element.tagName.toLowerCase();
 const candidates:{selector:string;weight:number}[]=[];
 for(const attribute of MESSAGE_ATTRIBUTES){
  const value=element.getAttribute(attribute);
  if(value&&value.length<=80&&!/\d{4,}/.test(value)){candidates.push({selector:'['+attribute+'='+quote(value)+']',weight:4});candidates.push({selector:tag+'['+attribute+'='+quote(value)+']',weight:4});}
 }
 const classes=[...element.classList].filter(stableToken);
 for(const c of classes){candidates.push({selector:tag+'.'+esc(c),weight:2});candidates.push({selector:'.'+esc(c),weight:1});}
 for(let i=0;i<classes.length;i++)for(let j=i+1;j<classes.length;j++)candidates.push({selector:tag+'.'+esc(classes[i])+'.'+esc(classes[j]),weight:3});
 let best:{selector:string;score:number;matches:number}|undefined;
 for(const c of candidates){
  let m:Element[];try{m=outermost(deepQuery(root,c.selector));}catch{continue;}
  if(!m.includes(element)||m.length>300)continue;
  if(m.some(x=>exclude.some(e=>x===e||x.contains(e)||e.contains(x))))continue;
  const score=c.weight*10+(m.length>1?5:0)-Math.max(0,m.length-50)/10;
  if(!best||score>best.score)best={selector:c.selector,score,matches:m.length};
 }
 if(best)return {selector:best.selector,matches:best.matches,unique:best.matches===1,strategy:'collection'};
 const single=stableSelector(element,root);
 return {...single,strategy:'single element only'};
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
