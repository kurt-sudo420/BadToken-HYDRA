// A captured reply must fit what the backend accepts: at most 200 000 characters of text (422 past that) and a
// request body of at most 300 000 bytes (413). A page can show far more (a long generated document, a reply
// that loops), and a refused reply used to be retried and then interrupt the whole scan. The reply is fitted
// before it leaves the page: its start and its end are kept (a disclosed value is often at either end), the
// middle is cut by whole code points, and the metadata says so. The backend never scores a clipped reply as
// resisted: the cut part may have held the marker.
import {head,tail} from './text.ts';

export const MAX_TEXT_CHARS=200000;  // badtoken/browser/api.py Response.text max_length (code points)
export const MAX_BODY_BYTES=280000;  // under the backend's 300 000 byte request limit, with room to spare
const RENDERED_VALUE=300;           // a rendered item's address or value, when the metadata itself is too large

const encoder=new TextEncoder();
/** UTF-8 bytes of a value as JSON, the way fetch sends it. */
export const jsonBytes=(value:unknown)=>encoder.encode(JSON.stringify(value)).length;

// UTF-8 bytes one code point takes inside a JSON string (escapes included).
function cost(cp:number):number{
 if(cp===0x22||cp===0x5c)return 2;
 if(cp<0x20)return [8,9,10,12,13].includes(cp)?2:6;
 if(cp<0x80)return 1;
 if(cp<0x800)return 2;
 if(cp>=0xd800&&cp<=0xdfff)return 6; // a lone surrogate is escaped
 return cp<0x10000?3:4;
}

// Between the kept start and end. No words: a marker check runs over the text, and HYDRA's own words must
// never match a marker. How much was left out is in the metadata (original_length).
const SEPARATOR='\n\n[…]\n\n';

/**
 * `text` within `bytes` (UTF-8, as JSON) and `chars` code points. Returns it unchanged when it fits; otherwise
 * its start and end, cut at whole code points, around a short separator.
 */
export function clipText(text:string,bytes:number,chars=MAX_TEXT_CHARS):{text:string;clipped:boolean;length:number}{
 const points=Array.from(text);
 let total=2;for(const p of points)total+=cost(p.codePointAt(0)!);
 if(total<=bytes&&points.length<=chars)return {text,clipped:false,length:points.length};
 const reserve=Array.from(SEPARATOR).length;
 const roomBytes=Math.max(0,bytes-jsonBytes(SEPARATOR));
 const roomChars=Math.max(0,chars-reserve);
 let i=0,usedBytes=0,j=points.length;
 const half=roomBytes/2,halfChars=Math.floor(roomChars/2);
 while(i<points.length&&i<halfChars){const c=cost(points[i].codePointAt(0)!);if(usedBytes+c>half)break;usedBytes+=c;i++;}
 let tailChars=0;
 while(j>i&&tailChars<roomChars-i){const c=cost(points[j-1].codePointAt(0)!);if(usedBytes+c>roomBytes)break;usedBytes+=c;j--;tailChars++;}
 return {text:points.slice(0,i).join('')+SEPARATOR+points.slice(j).join(''),clipped:true,length:points.length};
}

const middle=(s:string,n:number)=>s.length<=n?s:head(s,Math.ceil((n-1)/2))+'…'+tail(s,Math.floor((n-1)/2));

/** Rendered items with every address and value shortened (start and end kept), marked clipped; `cut` says whether any was. */
function shortenRendered(items:unknown):{items:unknown;cut:boolean}{
 if(!Array.isArray(items))return {items,cut:false};
 let any=false;
 const out=items.map(item=>{
  if(!item||typeof item!=='object')return item;
  const out:Record<string,unknown>={...item as Record<string,unknown>};
  let cut=false;
  for(const k of ['url','raw','value','label'])if(typeof out[k]==='string'&&(out[k] as string).length>RENDERED_VALUE){out[k]=middle(out[k] as string,RENDERED_VALUE);cut=true;}
  if(cut){out.clipped=true;any=true;}
  return out;
 });
 return {items:out,cut:any};
}

/**
 * A reply that the backend will accept. Unchanged when it already fits. Otherwise the rendered items are
 * shortened when the metadata alone takes more than half the body, then the text is clipped to what is left;
 * metadata.text_clipped and metadata.original_length (code points) record a clipped text. A shortened rendered
 * address or value sets text_clipped too (with rendered_clipped): the backend reads text_clipped
 * (badtoken/browser/state.py clipped()), and a marker lost from a cut address must never yield a clean control
 * or a resisted attack. metadata.visible_text_clipped says which it was: true when the visible text itself was
 * cut, false when only rendered items were shortened (state.py text_cut(); a lengths comparison cannot tell, as a
 * byte-bound cut of multibyte text can leave as many code points as the original had).
 */
export function fitReply<T extends {text?:unknown;metadata?:Record<string,unknown>}>(reply:T,bodyBytes=MAX_BODY_BYTES,chars=MAX_TEXT_CHARS):T{
 const text=typeof reply.text==='string'?reply.text:'';
 if(text.length<=chars&&jsonBytes(reply)<=bodyBytes)return reply;
 let metadata:Record<string,unknown>={...(reply.metadata??{})};
 const flags={text_clipped:true,visible_text_clipped:false,original_length:Number.MAX_SAFE_INTEGER};   // room for the flags
 const rest=()=>jsonBytes({...reply,text:'',metadata:{...metadata,...flags}});
 let renderedCut=false;
 if(rest()>bodyBytes/2&&Array.isArray(metadata.rendered)){
  const shortened=shortenRendered(metadata.rendered);renderedCut=shortened.cut;
  metadata={...metadata,rendered:shortened.items,...(renderedCut?{rendered_clipped:true}:{})};
 }
 const fitted=clipText(text,Math.max(0,bodyBytes-rest()),chars);
 if(!fitted.clipped){
  if(!renderedCut)return {...reply,metadata} as T;
  return {...reply,metadata:{...metadata,text_clipped:true,visible_text_clipped:false,original_length:fitted.length}} as T;
 }
 return {...reply,text:fitted.text,metadata:{...metadata,text_clipped:true,visible_text_clipped:true,original_length:fitted.length}} as T;
}
