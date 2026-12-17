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

/**
 * Whether a user message shown in the conversation is the submitted prompt (delivery proof).
 * The full prompt must appear in the message, ignoring whitespace; or, for apps that collapse long
 * messages, the message must be a substantial prefix of the prompt (at least MIN_PREFIX characters).
 */
export function delivered(shown:string,prompt:string){
 const want=squash(prompt);
 if(!want)return false;
 const seen=squash(shown);
 if(seen.includes(want))return true;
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
