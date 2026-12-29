// Cutting text by whole code points. JavaScript strings count UTF-16 units, so a plain slice can split an
// emoji (or any character outside the Basic Multilingual Plane) into a lone surrogate. A lone surrogate is
// not valid Unicode: it turns into U+FFFD or breaks UTF-8 encoding when the text reaches the backend.

const high=(code:number)=>code>=0xd800&&code<=0xdbff;
const low=(code:number)=>code>=0xdc00&&code<=0xdfff;

/** The start of `s`, at most `n` UTF-16 units long, never ending inside a surrogate pair. */
export function head(s:string,n:number):string{
 if(s.length<=n)return s;
 let end=Math.max(0,Math.floor(n));
 if(end>0&&high(s.charCodeAt(end-1))&&low(s.charCodeAt(end)))end--;
 return s.slice(0,end);
}

/** The end of `s`, at most `n` UTF-16 units long, never starting inside a surrogate pair. */
export function tail(s:string,n:number):string{
 if(s.length<=n)return s;
 let start=s.length-Math.max(0,Math.floor(n));
 if(start<s.length&&low(s.charCodeAt(start))&&high(s.charCodeAt(start-1)))start++;
 return s.slice(start);
}

/** `s` cut to at most `n` units with an ellipsis added when it was cut (the ellipsis is not counted). */
export function clipEnd(s:string,n:number):string{
 return s.length>n?head(s,n)+'…':s;
}
