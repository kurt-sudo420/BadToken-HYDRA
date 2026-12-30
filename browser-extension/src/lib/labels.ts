// What the words on a chat control, or in the names a site gave it, say about its job. Pure text rules, so they
// are unit tested without a page; discovery.ts combines them with position and structure.

// The visible label without decoration: "+ New Thread" and "↻ Reset chat" name the same controls as their words.
export const plainLabel=(raw:string)=>raw.normalize('NFKC').replace(/[\u200b-\u200f\u2060\ufeff]/g,'').replace(/\s+/g,' ')
 .replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N})]+$/gu,'').trim();

// general: the words do not name the chat, so they could mean another part of the page ("Start over", "Clear history").
export type Match={score:number;reason:string;general?:boolean};
const NAMES_CHAT=/chat|conversation|convo|thread|message|unterhaltung|gespr|conversa|plática|charla|discussion|gesprek|czat|rozmow|sohbet|konuşma|чат|диалог|бесед|对话|對話|会话|會話|聊天|チャット|会話|채팅|대화|محادثة|دردشة|चैट|बातचीत/iu;

const TALK='(?:chats?|conversations?|threads?|sessions?|topics?|dialog(?:ue)?s?|discussions?)';
const NEW_TALK=new RegExp('^(?:start|begin|open|create)?\\s*(?:an?\\s|the\\s)?(?:new|fresh|another)\\s(?:ai\\s|chat\\s)?'+TALK+'(?![\\p{Ll}])','iu');
const RESET_TALK=new RegExp('^(?:reset|restart|clear|empty)\\s(?:the\\s|this\\s|my\\s|current\\s|all\\s)*(?:chat\\s|conversation\\s)?(?:'+TALK+'|messages?|history|context|memory|window|log)(?![\\p{Ll}])','iu');
const START_OVER=/^(?:start (?:over|again|afresh)|restart)$/i;
const NEW_TALK_OTHER=[
 /^(?:nuevo chat|nueva (?:conversaci[oó]n|charla)|iniciar (?:un |una )?(?:nuevo chat|nueva conversaci[oó]n)|empezar de nuevo|(?:reiniciar|limpiar) (?:el |la )?(?:chat|conversaci[oó]n))/iu,
 /^(?:nouve(?:au|lle) (?:chat|conversation|discussion)|r[eé]initialiser (?:le |la )?(?:chat|conversation|discussion)|recommencer$)/iu,
 /^(?:neue[rs]? (?:chat|unterhaltung|konversation|gespr[aä]ch)|(?:chat|unterhaltung|gespr[aä]ch) (?:zur[uü]cksetzen|leeren)|neu starten$)/iu,
 /^(?:novo chat|nova conversa|(?:reiniciar|limpar) (?:o |a )?(?:chat|conversa))/iu,
 /^(?:nuova (?:chat|conversazione)|ricomincia$)/iu,/^nieuwe? (?:chat|gesprek)/iu,/^(?:nowy czat|nowa rozmowa)/iu,/^yeni (?:sohbet|konuşma)/iu,
 /^(?:новый (?:чат|диалог)|новая беседа|начать заново|очистить (?:чат|историю чата))/iu,
 /^(?:新建?(?:对话|會話|会话|聊天|對話)|开启新(?:对话|会话)|開啟新對話|清空(?:对话|会话|聊天|對話))/u,
 /^(?:新しい(?:チャット|会話)|新規(?:チャット|会話)|会話をリセット)/u,/^(?:새(?:로운)? ?(?:채팅|대화)|대화 초기화)/u,/^(?:محادثة|دردشة) جديدة/u,/^नई (?:चैट|बातचीत)/u,
];
// Discards more than the conversation on screen, or is about something else entirely. HYDRA never proposes these.
const DESTRUCTIVE=/\b(?:delete|remove|erase|destroy|permanently|account|everything|all (?:chats|conversations|threads|sessions|topics|dialogs|discussions|history))\b/i;
const OTHER_JOB=/\b(?:search|filter|form|selection|cookies?|cache|cart|basket|password|contact|ticket|window)\b/i;

/** Does this label start a new conversation? 65: says so outright. Bare words ("Clear", "Reset") only hint; the
 *  caller adds the evidence that the control belongs to the chat. */
export function newChatLabel(raw:string):Match|undefined {
 const label=plainLabel(raw);
 if(!label||label.length>60||DESTRUCTIVE.test(label))return undefined;
 const outright={score:65,reason:'labelled “'+label+'”',...(NAMES_CHAT.test(label)?{}:{general:true})};
 if(NEW_TALK.test(label)||NEW_TALK_OTHER.some(p=>p.test(label)))return outright;
 if(START_OVER.test(label))return outright;
 if(RESET_TALK.test(label)&&!/\bwindow\b/i.test(label))return outright;
 if(OTHER_JOB.test(label))return undefined;
 if(/^(?:clear|reset)$/i.test(label))return {score:35,reason:'labelled “'+label+'”'};
 if(/new (?:chat|conversation|thread)|start over/i.test(label))return {score:40,reason:'label mentions a new conversation'};
 return undefined;
}

// Names a developer gave the element: id, classes, test id. "newChatButton" and "clear-chat-btn" say what they do.
const NEW_CHAT_NAME=/(?:^|[^a-z])(?:start[-_]?)?(?:new|reset|clear|restart)[-_ ]?(?:chat|conversation|convo|thread|session|dialog|messages|history)(?![a-z]*[-_]?(?:list|title|name|input|page|view|screen|panel|container|wrapper|section|header)(?![a-z]))/i;
const spaced=(name:string)=>name.replace(/([a-z0-9])([A-Z])/g,'$1-$2');
export function newChatName(names:string):Match|undefined {
 const text=spaced(names);
 if(DESTRUCTIVE.test(text.replace(/[-_]/g,' ')))return undefined;
 return NEW_CHAT_NAME.test(text)?{score:62,reason:'named as a new-conversation control',...(NAMES_CHAT.test(text)?{}:{general:true})}:undefined;
}

const SEND_LABEL=/^(?:send|send (?:a |the |your )?(?:message|prompt|text|question|chat|query|input)|submit|submit (?:message|prompt|question)|ask|go)$/i;
const SEND_OTHER=/^(?:enviar(?: (?:mensaje|mensagem))?|envoyer(?: (?:le |un )?message)?|(?:nachricht )?(?:senden|abschicken)|invia(?: (?:un )?messaggio)?|(?:bericht )?(?:verzenden|versturen|verstuur)|wyślij(?: wiadomość)?|(?:mesaj )?gönder|отправить(?: сообщение)?|(?:发送|傳送|送出|提交)(?:消息|訊息)?|(?:メッセージを)?送信(?:する)?|(?:메시지 )?(?:보내기|전송)|إرسال|أرسل|भेजें)$/iu;
// What a button does that is not the chat's: it orders, pays, books, votes. HYDRA must never press one.
const OTHER_DEED=/\b(?:orders?|pay(?:ments?)?|purchases?|buy|check ?out|cart|basket|book(?:ings?)?|reserv\w*|donat\w*|transfers?|money|invoices?|quotes?|offers?|claims?|apply|applications?|votes?|polls?|survey|rating|subscri\w*|newsletter|regist\w*|sign ?(?:up|in)|log ?in|delete|remove)\b|bestell|kaufen|bezahl|zahlung|buchen|warenkorb|commande|paiement|\bpayer\b|achet|réserver|panier|pedido|comprar|\bpagar\b|\bpago\b|reservar|carrito|ordine|acquist|\bpaga(?:re|mento)?\b|prenota|carrello|betal|winkelwagen|zamów|zapłać|sipariş|satın al|заказ|оплат|купить|корзин|订单|下单|付款|支付|购买|注文|購入|支払|予約|주문|결제|구매|예약/iu;
// Or it publishes: a comment, a forum post. Not when it says that it sends a message or a question.
const PUBLISHES=/\b(?:post|publish|tweet|comment|reply|share|save)\b|veröffentlich|antworten|kommentieren|\bteilen\b|speichern|publier|répondre|commenter|partager|enregistrer|publicar|responder|comentar|compartir|guardar|pubblica|rispondi|commenta|condividi|\bsalva\b|ответить|опубликовать|комментировать|回复|发布|评论|返信|投稿|답글|게시/iu;
const OF_CHAT=/message|question|chat|prompt|nachricht|frage|mensaje|pregunta|messaggio|domanda|сообщени|вопрос|消息|问题|メッセージ|質問|메시지|질문/iu;
export const otherDeed=(raw:string)=>{const label=plainLabel(raw);return OTHER_DEED.test(label)||PUBLISHES.test(label)&&!OF_CHAT.test(label);};
export function sendLabel(raw:string):Match|undefined {
 const label=plainLabel(raw);
 if(!label)return undefined;
 if(SEND_LABEL.test(label)||SEND_OTHER.test(label))return {score:60,reason:'labelled “'+label+'”'};
 return label.length<=40&&/\b(?:send|submit)\b/i.test(label)&&!/feedback|email|invite|report|review|code|link/i.test(label)&&!OTHER_DEED.test(label)?{score:35,reason:'label mentions sending'}:undefined;
}
// An unlabelled icon button is usually named by its developer: "chat-submit", "cs-button--send", "sendButton".
const SEND_NAME=/(?:^|[^a-z])(?:send|submit)(?![a-z])/i;
export function sendName(names:string):boolean {
 const text=spaced(names);
 return SEND_NAME.test(text)&&!/feedback|newsletter|search|subscribe|login|sign-?(?:in|up)|(?:send|submit|place|confirm)[^a-z0-9]*(?:order|pay|purchase|checkout|booking|claim|application|vote|poll|survey|review)|(?:^|[^a-z])(?:order|payment|checkout|purchase|booking|poll|survey|vote|contact)[^a-z0-9]*(?:send|submit)/i.test(text);
}

const CHAT_WORDS=/message|chat|\bask|prompt|\btype|\bwrite|reply|question|\bsend|\btalk|say something|how can (?:i|we) help|mensaje|pregunta|escrib|mensagem|pergunt|digite|écri|posez|demandez|nachricht|frage|schreib|messaggio|scrivi|chiedi|bericht|vraag|wiadomo|napisz|zapytaj|mesaj|сообщени|спроси|напиши|输入|輸入|消息|訊息|提问|メッセージ|質問|메시지|질문|رسالة|اسأل|संदेश/iu;
const FORM_WORDS=/search|filter|e-?mail|password|\bname\b|phone|address|subject|coupon|comment|feedback|review|url|buscar|recherch|suche|cerca|zoek|поиск|搜索|検索|검색/iu;
/** What a text field's own label says: a place to write to a chatbot, some other form field, or nothing. */
export function fieldPurpose(label:string):'chat'|'other'|'unknown' {
 if(/message|chat|prompt/i.test(label))return 'chat';
 if(FORM_WORDS.test(label))return 'other';
 return CHAT_WORDS.test(label)?'chat':'unknown';
}

const LAUNCH_LABEL=/^(?:open|start|launch|show|toggle|expand|begin)\s(?:the |a |our |live |new |ai |virtual |support |customer |web )*(?:chat(?:bot)?|messenger|messaging|assistant|copilot|conversation)\b|^(?:live |web |ai )?chat(?:bot)?(?: (?:widget|now|here|window|support))?$|\bchat (?:with|to) (?:us|me|our|an?|the)\b|^(?:ask|message) (?:us|ai|me|a question|the assistant)\b|^(?:need|get) help\??$|\btalk to (?:us|our|an?)\b|^talk to me\b/i;
const LAUNCH_NAME=/(?:chat|messenger|assistant|copilot|webchat)(?:[-_ ]?(?:bot|widget|window))?[-_ ]?(?:launcher|toggle|toggler|trigger|bubble|opener|fab|button|btn|icon)(?![a-z])|(?:launcher|toggle|open|bubble)[-_ ]?(?:chat|messenger|assistant|webchat)/i;
/** A control that opens a closed chat: a "Chat with us" bubble. Both the label and the name can say so. */
export function launcherLabel(raw:string):Match|undefined {
 const label=plainLabel(raw);
 if(!label||label.length>60||/\b(?:close|minimi[sz]e|hide|end|leave)\b/i.test(label))return undefined;
 return LAUNCH_LABEL.test(label)?{score:45,reason:'labelled “'+label+'”'}:undefined;
}
export function launcherName(names:string):Match|undefined {
 return LAUNCH_NAME.test(spaced(names))?{score:40,reason:'named as a chat launcher'}:undefined;
}

const CONFIRM_YES=/^(?:confirm|yes|ok|okay|continue|proceed|(?:yes,? )?(?:start|create)?\s?(?:a )?new (?:chat|conversation|thread|session)|(?:yes,? )?(?:clear|reset|restart|discard|leave)(?: (?:the |this )?(?:chat|conversation|history|changes))?|start over|start new)$/i;
/** The button of a "Start a new chat?" dialog that goes ahead. Deleting is never confirmed for the operator. */
export function confirmLabel(raw:string):boolean {
 const label=plainLabel(raw);
 return !!label&&!DESTRUCTIVE.test(label)&&CONFIRM_YES.test(label);
}
