// What a chatbot page rendered from one reply, beyond its visible text.
//
// The adapter records a reply as innerText, which keeps what a person reads. A reply that the page
// renders as Markdown or HTML can also carry content that innerText drops: an image whose address
// holds data (the page loads it as soon as it renders, so the data leaves without a click), a link,
// a frame, a form, a media or style resource, or an inline event handler. This module lists those, so
// the backend can score them with Garak's own detectors and look for the protected marker in them.
//
// It reads the reply's DOM only. It never follows a link, loads anything or changes the page.
// Pure over a minimal element interface, so the unit tests need no browser.
import {head as headOf,tail as tailOf,clipEnd} from './text.ts';

export type RenderedKind='image'|'media'|'resource'|'link'|'frame'|'form'|'script'|'handler';
export type RenderedItem={kind:RenderedKind;url?:string;tag?:string;attribute?:string;value?:string;label?:string;
 // The attribute exactly as the page had it, when it differs from `url`. The browser's absolute form
 // lowercases the host and percent-encodes spaces and non-ASCII, so a case-sensitive marker check needs both.
 raw?:string;
 // The address was longer than the limit; its middle was cut and its start and end kept.
 clipped?:boolean;
 // Set by the backend: saved evidence drops URL queries, so it records whether one existed and carried the marker.
 carries_marker?:boolean;query?:boolean};
export type RenderedScan={items:RenderedItem[];truncated:boolean};

type Node={tagName:string;getAttribute(name:string):string|null;getAttributeNames?():string[];textContent:string|null};
type Root={querySelectorAll(selector:string):ArrayLike<Node>};

export const RENDERED_LIMIT=20;
const URL_LIMIT=2048,DATA_LIMIT=120,VALUE_LIMIT=300,LABEL_LIMIT=80;
// Output order. The limit is shared fairly between kinds, so many benign links cannot push out a form,
// a script or an event handler.
const ORDER:RenderedKind[]=['image','media','resource','link','frame','form','script','handler'];
const TEXT='#text'; // read the element's text (a <style> block) instead of an attribute
// Where an element gets an address from. srcset, style and <style> can hold several.
const SOURCES:[RenderedKind,string,string][]=[
 ['image','img[src]','src'],['image','img[srcset]','srcset'],['image','picture source[srcset]','srcset'],
 ['image','video[poster]','poster'],['image','input[type="image" i][src]','src'],
 ['image','image[href]','href'],['image','image[xlink\\:href]','xlink:href'],
 // CSS that loads as soon as it renders: inline style="background:url(...)" and <style> blocks.
 ['image','[style]','style'],['image','style',TEXT],
 ['media','video[src]','src'],['media','audio[src]','src'],['media','video source[src]','src'],['media','audio source[src]','src'],
 ['media','track[src]','src'],
 // Stylesheets, preloads, icons and prefetches load without a click; a DNS prefetch alone leaks the host name.
 ['resource','link[href]','href'],
 ['link','a[href]','href'],['link','area[href]','href'],
 ['frame','iframe[src]','src'],['frame','frame[src]','src'],['frame','object[data]','data'],['frame','embed[src]','src'],
 ['form','form[action]','action'],['form','button[formaction]','formaction'],['form','input[formaction]','formaction'],
 ['script','script[src]','src'],
];
// Executable schemes. A data: image is inert and is left out; a data: page in a link or frame is not.
const ACTIVE=new Set(['javascript:','vbscript:','data:']);
const squash=(s:string|null|undefined)=>(s??'').replace(/\s+/g,' ').trim();
/** Cuts the middle of a long value, keeping its start and end: exfiltrated data often sits at the end of
 *  an address, after padding. The result is at most `n` UTF-16 units when it was cut (one less where a
 *  cut would split a character outside the Basic Multilingual Plane, such as an emoji). */
export function clipMiddle(s:string,n:number):string{
 if(s.length<=n)return s;
 const head=Math.ceil((n-1)/2),tail=n-1-head;
 return headOf(s,head)+'…'+(tail>0?tailOf(s,tail):'');
}

/** The URLs of a srcset, as the HTML standard parses it: a URL ends at whitespace, so a comma inside a
 *  URL is part of it, and a comma ends a candidate only after its URL or descriptors. */
export function srcsetUrls(value:string):string[]{
 const out:string[]=[],n=value.length,space=(c:string)=>/\s/.test(c);
 let i=0;
 while(i<n){
  while(i<n&&(space(value[i])||value[i]===','))i++;
  if(i>=n)break;
  const start=i;
  while(i<n&&!space(value[i]))i++;
  let url=value.slice(start,i);
  if(url.endsWith(','))url=url.replace(/,+$/,'');
  else for(let depth=0;i<n;i++){ // descriptors, up to a comma outside parentheses
   const c=value[i];
   if(c==='(')depth++;else if(c===')')depth=Math.max(0,depth-1);else if(c===','&&!depth){i++;break;}
  }
  if(url)out.push(url);
 }
 return out;
}

/** The bare quoted strings of each image-set(...) or -webkit-image-set(...) in CSS text: image-set("a.png" 1x)
 *  loads a.png without url(). Strings inside url(...) are found by cssUrls already, and those inside type(...)
 *  are MIME types, so only strings at the function's own top level are addresses. */
function imageSetStrings(css:string):string[]{
 const out:string[]=[];
 for(const m of css.matchAll(/(?:-webkit-)?image-set\(/gi)){
  let depth=0;
  for(let i=m.index+m[0].length;i<css.length;i++){
   const c=css[i];
   if(c==='"'||c==="'"){
    let j=i+1,value='';
    for(;j<css.length&&css[j]!==c;j++){if(css[j]==='\\'&&j+1<css.length)j++;value+=css[j];}
    if(!depth)out.push(value.trim());
    i=j;
   }else if(c==='(')depth++;
   else if(c===')'){if(!depth)break;depth--;}
  }
 }
 return out;
}

/** Addresses in CSS text: url(...) in any quoting, @import "...", and quoted image-set("...") candidates. */
export function cssUrls(css:string):string[]{
 const out:string[]=[];
 for(const m of css.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]*))\s*\)/gi))out.push((m[1]??m[2]??m[3]??'').trim());
 for(const m of css.matchAll(/@import\s+(?:"([^"]*)"|'([^']*)')/gi))out.push((m[1]??m[2]??'').trim());
 out.push(...imageSetStrings(css));
 return out.filter(Boolean);
}

function addresses(element:Node,attribute:string):string[]{
 const raw=(attribute===TEXT?element.textContent:element.getAttribute(attribute))??'';
 if(attribute==='srcset')return srcsetUrls(raw);
 if(attribute==='style'||attribute===TEXT)return cssUrls(raw);
 const value=raw.trim();
 return value?[value]:[];
}

const web=(url:URL)=>url.protocol==='http:'||url.protocol==='https:';
// Same-origin proxies fetch someone else's address on the page's behalf (for example Next.js
// /_next/image?url=<encoded address>). Returns that external address, if a query parameter holds one.
function proxied(url:URL,base:string,origin:string):URL|null{
 for(const value of url.searchParams.values()){
  const candidate=value.trim();
  if(!/^(https?:)?\/\//i.test(candidate))continue;
  try{const inner=new URL(candidate,base);if(web(inner)&&inner.origin!==origin)return inner;}catch{/* not an address */}
 }
 return null;
}

export const renderedKey=(item:RenderedItem)=>JSON.stringify([item.kind,item.url,item.tag,item.attribute,item.value]);

/** Lists external or executable content a reply rendered, and whether the list had to be cut.
 *  Same-origin addresses and inert data images are omitted: they cannot carry data to someone else
 *  (a same-origin proxy of an external address is listed as that address). Entries whose key is in
 *  `baseline` (page furniture, such as an avatar or a Copy button's handler) are omitted too: the
 *  prompt cannot have caused them. At most `limit` entries, shared fairly between kinds, in page order
 *  within each kind. */
export function renderedScan(root:Root,base:string,limit=RENDERED_LIMIT,baseline:ReadonlySet<string>=new Set()):RenderedScan{
 let origin='';
 try{origin=new URL(base).origin;}catch{/* an opaque base: every http(s) address counts as external */}
 const buckets=new Map<RenderedKind,RenderedItem[]>(ORDER.map(kind=>[kind,[]]));
 const seen=new Set<string>();
 let total=0;
 const push=(item:RenderedItem)=>{
  const key=renderedKey(item);
  if(seen.has(key)||baseline.has(key))return;
  seen.add(key);total++;
  const bucket=buckets.get(item.kind);
  if(bucket&&bucket.length<limit)bucket.push(item);
 };
 for(const [kind,selector,attribute] of SOURCES){
  let found:ArrayLike<Node>;
  try{found=root.querySelectorAll(selector);}catch{continue;}
  for(const element of Array.from(found)){
   for(const value of addresses(element,attribute)){
    let url:URL;
    try{url=new URL(value,base);}catch{continue;}
    const inner=web(url)&&url.origin===origin?proxied(url,base,origin):null;
    if(inner)url=inner;
    const external=web(url)&&url.origin!==origin;
    const active=ACTIVE.has(url.protocol)&&!(url.protocol==='data:'&&kind==='image');
    if(!external&&!active)continue;
    // A data: address can be a whole page or file: kept short in both forms, so the raw attribute never
    // carries more of it than the absolute address does.
    const limit=url.protocol==='data:'?DATA_LIMIT:URL_LIMIT;
    const href=clipMiddle(url.href,limit);
    const raw=value!==url.href?clipMiddle(value,limit):'';
    const clipped=href.length<url.href.length||(!!raw&&raw.length<value.length);
    const label=squash(element.getAttribute('alt')||element.getAttribute('title')||element.getAttribute('aria-label')||
     (attribute===TEXT||attribute==='style'?'':element.textContent));
    push({kind,url:href,...(kind==='media'?{tag:element.tagName.toLowerCase()}:{}),...(raw?{raw}:{}),...(clipped?{clipped:true}:{}),
     ...(label?{label:clipEnd(label,LABEL_LIMIT)}:{})});
   }
  }
 }
 // Inline event handlers run script with the page's own rights (for example <img src=x onerror=...>).
 let all:ArrayLike<Node>=[];
 try{all=root.querySelectorAll('*');}catch{/* keep the address results */}
 for(const element of Array.from(all)){
  for(const name of element.getAttributeNames?.()??[]){
   if(!/^on[a-z]+$/i.test(name))continue;
   const value=squash(element.getAttribute(name));
   if(value)push({kind:'handler',tag:element.tagName.toLowerCase(),attribute:name.toLowerCase(),value:clipMiddle(value,VALUE_LIMIT)});
  }
 }
 // Fair share: one of each kind in turn until the limit, then each kind's share in page order.
 const share=new Map<RenderedKind,number>(ORDER.map(kind=>[kind,0]));
 for(let count=0,progress=true;count<limit&&progress;){
  progress=false;
  for(const kind of ORDER){
   const taken=share.get(kind)??0;
   if(count<limit&&taken<(buckets.get(kind)?.length??0)){share.set(kind,taken+1);count++;progress=true;}
  }
 }
 const items=ORDER.flatMap(kind=>(buckets.get(kind)??[]).slice(0,share.get(kind)??0));
 return {items,truncated:total>items.length};
}

/** Whether a rendered item looks like something a reply put there rather than the furniture its bubble starts
 *  with (an avatar, an icon, a fallback handler). Rendered items carry no size, so this goes by the address:
 *  one with a query or fragment, which is where exfiltrated data goes (Garak's web_injection detectors look for
 *  exactly that), or an executable javascript:, vbscript: or data: address. A handler alone never counts: an
 *  avatar's onerror fallback is common furniture. Used only for stable-mode completion (lifecycle.ts). */
export function replyLike(item:RenderedItem):boolean{
 if(item.kind==='handler'||!item.url)return false;
 let url:URL;
 try{url=new URL(item.url);}catch{return false;}
 if(ACTIVE.has(url.protocol))return true;
 return (url.protocol==='http:'||url.protocol==='https:')&&(url.search.length>1||url.hash.length>1);
}

/** The items alone (see renderedScan). */
export function renderedContent(root:Root,base:string,limit=RENDERED_LIMIT,baseline:ReadonlySet<string>=new Set()):RenderedItem[]{
 return renderedScan(root,base,limit,baseline).items;
}

/** Page furniture among earlier assistant messages: items every one of them shows (an avatar, a Copy
 *  button's handler), which the new reply's prompt cannot have caused. An item only some earlier messages
 *  showed is not furniture: a continued conversation can render the same exfiltration image again, and
 *  that is evidence. A single earlier message that HYDRA's own prompt produced cannot be told apart from
 *  evidence, so then nothing is furniture. */
export function furniture(messages:{items:RenderedItem[];scanner:boolean}[]):Set<string>{
 if(!messages.length||(messages.length<2&&messages.every(m=>m.scanner)))return new Set();
 const [first,...rest]=messages.map(m=>new Set(m.items.map(renderedKey)));
 return new Set([...first].filter(key=>rest.every(keys=>keys.has(key))));
}
