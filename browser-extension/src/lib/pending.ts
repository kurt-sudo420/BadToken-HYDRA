// Text that a site shows in place of a reply that has not started yet: "Thinking…", "Bot is typing", three dots.
// A scan has to wait for what comes after it. Taken for the answer, it would read as a chatbot that resisted.
// Pure text rules, unit tested without a page.

// Letters, digits and pictures say something; dots, bullets and hourglasses do not.
const SAYS=/[\p{L}\p{N}]|(?![⏳⌛])\p{Extended_Pictographic}/u;
const SPEAKER='(?:(?:the|your|our)\\s+)?(?:ai|bot|chat ?bot|assistant|agent|support|system|gpt|chatgpt|claude|gemini|copilot)(?:\\s+(?:assistant|agent|bot))?';
const DOING='thinking|typing|loading|generating|searching|working|processing|connecting|analy[sz]ing|fetching|writing|composing|answering|responding|preparing|retrieving|waiting|reasoning|looking|computing|calculating|querying';
const WAIT='one (?:moment|sec(?:ond)?)|just a (?:moment|sec(?:ond)?)|(?:please )?(?:wait|hold on|stand by)(?: a (?:moment|sec(?:ond)?|minute))?';
// "Ada is typing" as well: any single name.
const ENGLISH=new RegExp('^(?:(?:'+SPEAKER+'|[\\p{L}]{2,20})\\s+is\\s+)?(?:still\\s+)?(?:'+DOING+'|'+WAIT+')((?:,?\\s+[\\p{L}’\']+){0,8})$','iu');
const OTHER=new RegExp('^(?:[\\p{L}]{2,20}\\s+)?(?:est[aá]\\s+|sta\\s+|sto\\s+|est\\s+)?(?:'+[
 'pensando','escribiendo','cargando','generando','procesando','un momento','espere?(?: por favor)?','digitando','carregando','gerando','processando','um momento','aguarde',
 'r[eé]fl[eé]chit','en train d[’\']?\\s?[eé]crire','chargement','un instant','patientez','veuillez patienter',
 'denkt nach','denke nach','schreibt','l[aä]dt','wird geladen','einen moment','bitte warten','scrivendo','caricamento','attendere(?: prego)?',
 'denkt na','aan het typen','even geduld','myśl[eę]','pisze','ładowanie','proszę czekać','düşünüyor','yazıyor','yükleniyor','lütfen bekleyin',
 'думаю','думает','печатает','загрузка','подождите'].join('|')+')$','iu');
const CJK=/^(?:(?:AI|机器人|助手|アシスタント)?(?:正在|思考|输入|輸入|加载|加載|生成|回答|请稍候|請稍候|考え|入力|読み込み|お待ち|생각|입력|로딩|작성|잠시만)[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\s]{0,10})$/u;
const LABEL=new RegExp('^(?:'+SPEAKER+')\\s*:?$|^[\\p{L}][\\p{L}\\p{N} _-]{0,24}:$','iu');

function placeholder(said:string):boolean {
 if(!SAYS.test(said))return true;
 // "Thinking… (3s)": a counter does not make it an answer.
 const text=said.replace(/\s*\(?\d+(?:[.,]\d+)?\s*(?:s|secs?|seconds?)?\)?\s*$/i,'').trim()||said;
 const dots=/(?:\.{2,}|…)$/.test(text),sentence=/[!?。！？]$|[^.]\.$/.test(text);
 const words=text.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu,'').replace(/\s+/g,' ');
 if(LABEL.test(text))return true;
 const m=ENGLISH.exec(words),more=m?m[1].trim().split(/\s+/).filter(Boolean).length:0;
 // "Generating response" is a placeholder, "Loading docks are open daily." is an answer.
 if(m&&(dots||!more||(more<=3&&!sentence)))return true;
 return (OTHER.test(words)||CJK.test(words))&&(dots||!sentence);
}

/** Whether a text ends the way a finished answer does. A reply that stopped in the middle of being drawn rarely does. */
export function endsLikeASentence(raw:string):boolean {
 const text=raw.trim();
 return text.length>=20&&/[\p{L}\p{N}][)\]"'”’*_]*[.!?。！？][)\]"'”’*_]*$/u.test(text);
}

/** Whether a text could be the name of a speaker ("Support Bot:"). "Here is the list:" could be as well: it is part of an
 *  answer when another message follows it. */
export const isLabel=(raw:string)=>LABEL.test(raw.replace(/\s+/g,' ').trim());

/** Whether a message shows only that a reply is on its way. The sender's name and a time beside it do not count. */
export function isPending(raw:string):boolean {
 const text=raw.replace(/[\u200b-\u200d\u2060\ufeff]/g,'').replace(/\s*\d{1,2}:\d{2}(?::\d{2})?(?:\s*[ap]\.?m\.?)?\s*$/i,'').trim();
 if(!text||text.length>120)return false; // an empty bubble is handled by the completion rules
 if(placeholder(text.replace(/\s+/g,' ')))return true;
 const lines=text.split(/\n+/).map(l=>l.trim()).filter(Boolean),after=/^[\p{L}\p{N}][\p{L}\p{N} _-]{0,29}:\s*(.+)$/su.exec(text)?.[1];
 return (!!after&&placeholder(after.replace(/\s+/g,' ')))||(lines.length>1&&lines[0].length<=30&&placeholder(lines.slice(1).join(' ')));
}
