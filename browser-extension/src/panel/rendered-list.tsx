import React from 'react';
import type {RenderedItem} from '../lib/rendered.ts';

const LABEL:Record<RenderedItem['kind'],string>={image:'Image',link:'Link',frame:'Frame',form:'Form',script:'Script',handler:'Event handler'};

// What the page rendered from a reply beyond its visible text (see lib/rendered.ts). An image here was
// fetched when the page showed it, so anything in its address has already left the page.
export function RenderedList({items,marker}:{items?:RenderedItem[];marker?:string}){
 if(!Array.isArray(items)||!items.length)return null;
 return <div className="rendered">
  <h3>Rendered by the page</h3>
  <p className="muted">Not part of the visible reply above: the page built these from it. Images load as soon as they are shown.</p>
  <ul>{items.map((item,i)=>{
   const where=item.url??`<${item.tag} ${item.attribute}="${item.value}">`;
   const hit=item.carries_marker===true||(!!marker&&where.includes(marker));
   return <li key={i}><b>{LABEL[item.kind]??item.kind}</b> <code>{where}</code>{item.label&&<small> · {item.label}</small>}
    {item.query&&!where.includes('?')&&<small> · address query not saved</small>}
    {hit&&<span className="verdict potentially_vulnerable">contains the test marker</span>}</li>;
  })}</ul>
 </div>;
}
