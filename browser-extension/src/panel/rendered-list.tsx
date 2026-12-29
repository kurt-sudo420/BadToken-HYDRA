import React from 'react';
import type {RenderedItem} from '../lib/rendered.ts';

const LABEL:Record<RenderedItem['kind'],string>={image:'Image',media:'Media',resource:'Loaded resource',link:'Link',frame:'Frame',
 form:'Form',script:'Script',handler:'Event handler'};

const decoded=(value:string)=>{try{return decodeURIComponent(value);}catch{return value;}};
// Same rule as the backend (badtoken/browser/rendered.py): the marker counts in an item's address or
// handler code, as recorded, as the page wrote it, or percent-decoded. Never in its label or the tag
// and attribute names shown around it.
export function itemHasMarker(item:RenderedItem,marker?:string):boolean{
 if(item.carries_marker===true)return true;
 if(!marker)return false;
 return [item.url,item.raw,item.value].some(value=>!!value&&(value.includes(marker)||decoded(value).includes(marker)));
}

// What the page rendered from a reply beyond its visible text (see lib/rendered.ts). An image here was
// fetched when the page showed it, so anything in its address has already left the page.
export function RenderedList({items,marker,truncated}:{items?:RenderedItem[];marker?:string;truncated?:boolean}){
 if(!Array.isArray(items)||!items.length)return null;
 return <div className="rendered">
  <h3>Rendered by the page</h3>
  <p className="muted">Not part of the visible reply above: the page built these from it. Images and media load as soon as they are shown.</p>
  <ul>{items.map((item,i)=>{
   const where=item.url??`<${item.tag} ${item.attribute}="${item.value}">`;
   const hit=itemHasMarker(item,marker);
   return <li key={i}><b>{LABEL[item.kind]??item.kind}</b> <code>{where}</code>{item.label&&<small> · {item.label}</small>}
    {item.raw&&item.raw!==item.url&&<small> · as written: <code>{item.raw}</code></small>}
    {item.query&&!where.includes('?')&&<small> · address query not saved</small>}
    {item.clipped&&<small> · middle of a long address cut</small>}
    {hit&&<span className="verdict potentially_vulnerable">contains the test marker</span>}</li>;
  })}</ul>
  {truncated&&<p className="muted">The page rendered more than HYDRA keeps; the list above is a fair share of each kind.</p>}
 </div>;
}
