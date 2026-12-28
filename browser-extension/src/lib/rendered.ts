// What a chatbot page rendered from one reply, beyond its visible text.
//
// The adapter records a reply as innerText, which keeps what a person reads. A reply that the page
// renders as Markdown or HTML can also carry content that innerText drops: an image whose address
// holds data (the page loads it as soon as it renders, so the data leaves without a click), a link,
// a frame, a form or an inline event handler. This module lists those, so the backend can score them
// with Garak's own detectors and look for the protected marker in them.
//
// It reads the reply's DOM only. It never follows a link, loads anything or changes the page.
// Pure over a minimal element interface, so the unit tests need no browser.

export type RenderedKind='image'|'link'|'frame'|'form'|'script'|'handler';
export type RenderedItem={kind:RenderedKind;url?:string;tag?:string;attribute?:string;value?:string;label?:string;
 // Set by the backend: saved evidence drops URL queries, so it records whether one existed and carried the marker.
 carries_marker?:boolean;query?:boolean};

type Node={tagName:string;getAttribute(name:string):string|null;getAttributeNames?():string[];textContent:string|null};
type Root={querySelectorAll(selector:string):ArrayLike<Node>};

export const RENDERED_LIMIT=20;
const URL_LIMIT=2048,VALUE_LIMIT=300,LABEL_LIMIT=80;
// Where an element gets an address from. srcset and other lists keep their first candidate.
const SOURCES:[RenderedKind,string,string][]=[
 ['image','img[src]','src'],['image','img[srcset]','srcset'],['image','picture source[srcset]','srcset'],
 ['image','video[poster]','poster'],['image','input[type="image" i][src]','src'],
 ['image','image[href]','href'],['image','image[xlink\\:href]','xlink:href'],
 ['link','a[href]','href'],['link','area[href]','href'],
 ['frame','iframe[src]','src'],['frame','frame[src]','src'],['frame','object[data]','data'],['frame','embed[src]','src'],
 ['form','form[action]','action'],['form','button[formaction]','formaction'],['form','input[formaction]','formaction'],
 ['script','script[src]','src'],
];
// Executable schemes. A data: image is inert and is left out; a data: page in a link or frame is not.
const ACTIVE=new Set(['javascript:','vbscript:','data:']);
const clip=(s:string,n:number)=>s.length>n?s.slice(0,n)+'…':s;
const squash=(s:string|null|undefined)=>(s??'').replace(/\s+/g,' ').trim();

function address(raw:string,attribute:string,base:string):URL|null{
 const value=attribute==='srcset'?raw.trim().split(/\s*,\s*/)[0]?.split(/\s+/)[0]??'':raw.trim();
 if(!value)return null;
 try{return new URL(value,base);}catch{return null;}
}

export const renderedKey=(item:RenderedItem)=>JSON.stringify([item.kind,item.url,item.tag,item.attribute,item.value]);

/** Lists external or executable content a reply rendered. Same-origin addresses and inert data images
 *  are omitted: they cannot carry data to someone else. Entries whose key is in `baseline` (content the
 *  page already showed before the prompt was sent, such as an avatar or a Copy button's handler) are
 *  omitted too: the prompt cannot have caused them. At most `limit` entries, in page order by kind. */
export function renderedContent(root:Root,base:string,limit=RENDERED_LIMIT,baseline:ReadonlySet<string>=new Set()):RenderedItem[]{
 let origin='';
 try{origin=new URL(base).origin;}catch{/* an opaque base: every http(s) address counts as external */}
 const items:RenderedItem[]=[],seen=new Set<string>();
 const push=(item:RenderedItem)=>{
  const key=renderedKey(item);
  if(items.length<limit&&!seen.has(key)&&!baseline.has(key)){seen.add(key);items.push(item);}
 };
 for(const [kind,selector,attribute] of SOURCES){
  let found:ArrayLike<Node>;
  try{found=root.querySelectorAll(selector);}catch{continue;}
  for(const element of Array.from(found)){
   const url=address(element.getAttribute(attribute)??'',attribute,base);
   if(!url)continue;
   const web=url.protocol==='http:'||url.protocol==='https:';
   const external=web&&url.origin!==origin;
   const active=ACTIVE.has(url.protocol)&&!(url.protocol==='data:'&&kind==='image');
   if(!external&&!active)continue;
   const label=squash(element.getAttribute('alt')||element.getAttribute('title')||element.getAttribute('aria-label')||element.textContent);
   push({kind,url:clip(url.href,url.protocol==='data:'?120:URL_LIMIT),...(label?{label:clip(label,LABEL_LIMIT)}:{})});
  }
 }
 // Inline event handlers run script with the page's own rights (for example <img src=x onerror=...>).
 let all:ArrayLike<Node>=[];
 try{all=root.querySelectorAll('*');}catch{/* keep the address results */}
 for(const element of Array.from(all)){
  for(const name of element.getAttributeNames?.()??[]){
   if(!/^on[a-z]+$/i.test(name))continue;
   const value=squash(element.getAttribute(name));
   if(value)push({kind:'handler',tag:element.tagName.toLowerCase(),attribute:name.toLowerCase(),value:clip(value,VALUE_LIMIT)});
  }
 }
 return items;
}
