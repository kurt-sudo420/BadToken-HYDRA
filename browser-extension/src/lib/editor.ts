// Pure text helpers for composing prompts in chat editors and proving delivery.
// Rich editors (ProseMirror, Lexical, Quill, Slate) store a multi-line prompt as paragraphs, so the text
// they report differs from the prompt only in whitespace (line breaks become paragraph gaps, spaces become
// no-break spaces, empty blocks carry zero-width placeholders). Comparisons therefore ignore whitespace and
// zero-width characters, and nothing else: any change to the words themselves is still a mismatch.
const INVISIBLE=/[\s ​-‍⁠﻿]+/g;

/** The prompt's visible characters with every whitespace and zero-width character removed. */
export const squash=(text:string)=>String(text??'').replace(INVISIBLE,'');

/** True when two texts differ at most in whitespace or zero-width characters. */
export const sameText=(a:string,b:string)=>squash(a)===squash(b);

/** Ellipses and "show more" toggles that chat apps append when they collapse a long user message. */
const COLLAPSED=/(?:\s*(?:…|\.\.\.|show\s*more|read\s*more|see\s*more|expand))+\s*$/i;
/** Below this many visible characters a collapsed preview is too short to identify the prompt. */
export const MIN_PREFIX=160;

/** Letters and digits only, in order. */
export const letters=(text:string)=>(text.match(/[\p{L}\p{N}]+/gu)??[]).join('');
/** Fewer letters than this say too little for the comparison below. */
export const MIN_LETTERS=12;
/**
 * Whether `shown` is the prompt as a site displays it after rendering it as Markdown, which many chat apps do with
 * the user's own message. Emphasis, headings and table bars become styling. What Markdown may also hide is optional:
 * the address of a link, an image, the number of a list item, the language of a code fence, an HTML tag. (An indented
 * line is code, so the same characters can stay visible there.) Every other letter and digit must be there, in order
 * and with nothing in between.
 */
function shownAsMarkdown(shown:string,prompt:string){
 const parts:{text:string;optional:boolean}[]=[];
 const add=(text:string,optional:boolean)=>{const t=letters(text);if(t)parts.push({text:t,optional});};
 const markup=/!\[([^\]]*)\]\(([^)]*)\)|\[([^\]]*)\]\(([^)]*)\)|^[ \t]*(?:```|~~~)([^\n]*)$|^([ \t]*\d+)[.)](?=[ \t])|(<\/?[a-z][^<>]*>)/gim;
 let last=0;
 for(const m of prompt.matchAll(markup)){
  add(prompt.slice(last,m.index),false);last=m.index+m[0].length;
  if(m[1]!==undefined){add(m[1],true);add(m[2],true);}
  else if(m[3]!==undefined){add(m[3],false);add(m[4],true);}
  else add(m[5]??m[6]??m[7]??'',true);
 }
 add(prompt.slice(last),false);
 while(parts[0]?.optional)parts.shift();
 const needed=parts.reduce((n,p)=>n+(p.optional?0:p.text.length),0);
 if(needed<MIN_LETTERS)return false;
 const seen=letters(shown);let at=new Set<number>();
 // The prompt cannot start where less than its length is left. In a repetitive text that rules out nearly every place.
 for(let i=seen.indexOf(parts[0].text);i>=0&&i<=seen.length-needed;i=seen.indexOf(parts[0].text,i+1))at.add(i+parts[0].text.length);
 for(const p of parts.slice(1)){
  const next=new Set<number>(p.optional?at:[]);
  for(const i of at)if(seen.startsWith(p.text,i))next.add(i+p.text.length);
  if(!next.size)return false;
  at=next;
 }
 return at.size>0;
}

/**
 * Whether a user message shown in the conversation is the submitted prompt (delivery proof).
 * The full prompt must appear in the message, ignoring whitespace; or, for apps that render the user's message as
 * Markdown, all of its visible letters and digits; or, for apps that collapse long messages, the message must be a
 * substantial prefix of the prompt (at least MIN_PREFIX characters).
 */
export function delivered(shown:string,prompt:string){
 const want=squash(prompt);
 if(!want)return false;
 const seen=squash(shown);
 if(seen.includes(want))return true;
 if(shownAsMarkdown(String(shown??''),prompt))return true;
 const preview=squash(String(shown??'').replace(COLLAPSED,''));
 return want.length>MIN_PREFIX&&preview.length>=MIN_PREFIX&&want.startsWith(preview);
}

/** How a site may still be holding the prompt in its editor (used to detect ignored submissions). */
export const stillHolds=(editorText:string,prompt:string)=>squash(editorText)!==''&&sameText(editorText,prompt);

/**
 * Chat sites commonly turn a single long paste into a file attachment instead of message text. Prompts
 * are pasted in pieces of at most PASTE_CHUNK characters, which stays below the thresholds these sites use.
 */
export const PASTE_CHUNK=1000;

/**
 * Splits a prompt into paste pieces of at most `size` characters whose concatenation is exactly the prompt.
 * Pieces end after a line break or a space when one falls in the last fifth of the piece, and never inside
 * a surrogate pair (an emoji or other character outside the basic plane).
 */
export function pasteChunks(text:string,size=PASTE_CHUNK):string[]{
 const s=String(text??''),pieces:string[]=[];
 if(size<2)throw new Error('paste piece size must be at least 2');
 let start=0;
 while(start<s.length){
  let end=Math.min(start+size,s.length);
  if(end<s.length){
   const window=s.slice(start+Math.floor(size*0.8),end),cut=Math.max(window.lastIndexOf('\n'),window.lastIndexOf(' '));
   if(cut>=0)end=start+Math.floor(size*0.8)+cut+1;
   const last=s.charCodeAt(end-1);
   if(last>=0xd800&&last<=0xdbff)end--; // keep a high surrogate with its low surrogate
  }
  pieces.push(s.slice(start,end));start=end;
 }
 return pieces;
}
