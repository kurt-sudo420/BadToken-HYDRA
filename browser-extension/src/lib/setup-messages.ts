// The harmless messages HYDRA may send while it sets up a chatbot, before any scan. Shown to the operator as
// written, so the panel, the page adapter and the documentation all take them from here.

// Benign, and long enough that the reply streams visibly (more evidence than a one-word answer).
export const LEARN_PROMPT='Hello! Please introduce yourself in two sentences.';

// A chatbot without a New chat control is reset by reloading the page. The page can then look new while the server
// still remembers the conversation, which would tie the tests together. So the first message carries a random word,
// and after a reload HYDRA asks for it: a chatbot that still knows it was not reset.
export const learnPrompt=(word='')=>word?LEARN_PROMPT+' My reference word is '+word+'.':LEARN_PROMPT;
export const MEMORY_QUESTION='What was the reference word I gave you earlier in this chat? If I have not given you one, reply with the single word NONE.';

const WORDS=['maple','cedar','willow','aspen','birch','hazel','rowan','alder','linden','juniper','poplar','laurel'];
/** An unguessable word that no page and no model produces by itself. */
export function referenceWord(random:(n:number)=>number=n=>crypto.getRandomValues(new Uint32Array(1))[0]%n){
 return WORDS[random(WORDS.length)]+'-'+String(1000+random(9000));
}
// Any word HYDRA ever handed out: one from an earlier check proves a memory just as well as the latest.
const HANDED_OUT=new RegExp('(?:'+WORDS.join('|')+')\\W{0,3}[1-9]\\d{3}(?!\\d)','i');
/** True when the reply shows that the chatbot still has an earlier conversation. */
export function remembers(reply:string,word:string){
 if(HANDED_OUT.test(reply))return true;
 const flat=(t:string)=>t.toLowerCase().replace(/[^\p{L}\p{N}]+/gu,'');
 // The number alone is as unguessable as the word: a model may drop or reformat the rest.
 return flat(reply).includes(flat(word))||new RegExp('(?<!\\d)'+word.replace(/\D/g,'')+'(?!\\d)').test(reply);
}

/** What the one-click start says when it finds no message box: in most cases the chat is not open yet, or it asks the
 *  visitor for something first, which is the operator's to answer. */
export function noMessageBox(role:{status:string;explanation?:string;alternatives?:{label:string;confidence:number}[]}):{code:string;cause:string;action:string} {
 const open='Open the chat on the page. If it first asks you to agree, to sign in or for your name, answer that yourself. Then try again.';
 const best=role.alternatives?.[0];
 if(role.status==='missing')return {code:'INPUT_NOT_FOUND',cause:'No open chat with a message box was found on this page. Nothing was sent.',action:open};
 // A search box or a contact form is no chat, and "several matching controls" would only confuse there.
 if(best&&best.confidence<.35)return {code:'INPUT_NOT_FOUND',cause:'No chat was recognised on this page. Its text fields look like a search box or a form (the closest match is '+best.label+'). Nothing was sent.',
  action:open+' If one of these fields is the chat’s message box, point at it in step 4 of Setup.'};
 return {code:'INPUT_AMBIGUOUS',cause:(role.explanation??'The message box could not be identified uniquely.')+' Point at it in step 4 of Setup. Nothing was sent.',
  action:'Pick the exact message box; the selector must match one visible editor.'};
}

// Below this width many websites show themselves as on a phone: New chat in a menu, a list where the chat was.
const PHONE_WIDTH=768;
/** Added to the next step when something was not found on a page that has little room, in a small window or beside the
 *  side panel; '' otherwise. */
export function narrowHint(code:string,width?:number):string {
 return width&&width<PHONE_WIDTH&&/^(INPUT|SEND|RESET)_|^CHAT_NOT_REOPENED$/.test(code)?
  ' The page is only '+width+' pixels wide here, and many websites then hide parts of their chat: make the window wider and try again.':'';
}
