import test from 'node:test';
import assert from 'node:assert/strict';
import {plainLabel,newChatLabel,newChatName,otherDeed,sendLabel,sendName,fieldPurpose,launcherLabel,launcherName,confirmLabel} from '../src/lib/labels.ts';

const starts=l=>(newChatLabel(l)?.score??0)>=60;

test('decoration around a label does not hide its words',()=>{
 assert.equal(plainLabel('+ New Thread'),'New Thread');assert.equal(plainLabel('  ↻  Reset   chat '),'Reset chat');
 assert.equal(plainLabel('✏️ New chat'),'New chat');assert.equal(plainLabel('New chat (Ctrl+O)'),'New chat (Ctrl+O)');assert.equal(plainLabel('»'),'');
});

test('labels that start a new conversation are recognised across products and languages',()=>{
 // Real labels: ChatGPT-style apps, Open WebUI, Chainlit, assistant-ui, Streamlit, Flowise, Ant Design X, LibreChat.
 for(const l of ['New chat','New Chat','+ New Thread','New conversation','Start new chat','Start a new conversation','New topic','New session','Clear chat','Clear chat history',
  'Clear conversation','Clear messages','Reset Chat','Reset conversation','Restart conversation','Start over','Restart','New chat⌘K','New chat (Ctrl+Shift+O)','Clear history',
  'Nuevo chat','Nueva conversación','Nouvelle discussion','Neuer Chat','Neue Unterhaltung','Novo chat','Nova conversa','Nuova chat','Nieuwe chat','Новый чат','新对话','新建聊天','新しいチャット','새 채팅','محادثة جديدة','नई चैट'])
  assert.ok(starts(l),l);
});

test('controls that delete data, or belong to something else, are never taken for New chat',()=>{
 for(const l of ['Delete chat','Delete conversation','Delete all chats','Clear all conversations','Clear all chats','Remove thread','Erase history','Clear search','Clear filters','Reset filters','Clear form',
  'Reset password','Clear cookies','Clear cart','New message template','New project','New folder','New','Newsletter','What is new in chat?','Chat','Send','Restart computer','',"New chat ".repeat(20)])
  assert.ok(!starts(l),l);
 // Bare words are only a hint: the page has to show that they belong to the chat.
 assert.equal(newChatLabel('Clear').score,35);assert.equal(newChatLabel('Reset').score,35);
});

test('names developers give a New chat control are recognised, list rows and deletions are not',()=>{
 for(const n of ['new-chat-button','sidebar-new-chat-button','newChatBtn','btn-new-conversation','resetChat','clear-chat-btn','chat__new-thread','aui-thread-list-new-thread'])assert.ok(newChatName(n),n);
 for(const n of ['new-chat-list','new-chat-title','news-chat','renew-chatter-delete','delete-new-chat','clear-all-chats','newsletter','chat-list','clearfix','preset-chat'])assert.ok(!newChatName(n),n);
});

test('Send is recognised by label, by language and by the developer’s name for an icon button',()=>{
 for(const l of ['Send','Send message','Submit','Send prompt','Ask','Enviar','Envoyer','Senden','Nachricht senden','Invia','Отправить','发送','送信','보내기'])assert.equal(sendLabel(l)?.score,60,l);
 for(const l of ['Send feedback','Send invite','Resend code','Submit review','Attach','Stop',''])assert.ok((sendLabel(l)?.score??0)<60,l);
 for(const n of ['chat-submit','chat-input-send-button','cs-button--send','sendButton','rcb-send-button','react-chatbot-kit-chat-btn-send'])assert.ok(sendName(n),n);
 for(const n of ['sender','resend','newsletter-submit','search-submit','subscribe-send','submitted','submit-order','order-submit-btn','payment_send','poll-submit','contact-submit'])assert.ok(!sendName(n),n);
 // What orders, pays, books or votes is never the chat's Send, in no way of finding it.
 for(const l of ['Submit order','Submit payment','Place order','Buy now','Pay now','Send money','Checkout','Add to cart','Book now','Send application','Submit vote','Sign up','Jetzt kaufen','Zahlungspflichtig bestellen','Passer la commande','Comprar ahora','Acquista','Оформить заказ','立即购买','注文する']){assert.ok(otherDeed(l),l);assert.equal(sendLabel(l),undefined,l);}
 for(const l of ['Post','Reply','Publish','Post comment','Tweet','Share','Save','Antworten','Répondre','Publicar','返信'])assert.ok(otherDeed(l),l);
 for(const l of ['Send','Send message','Ask','Submit question','Post message','Reply to message','Senden','Envoyer','发送','Reorder list','Border','Playback','Bookmark','Postpone'])assert.ok(!otherDeed(l),l);
 for(const n of ['border-send','order-2 send-button','chat-submit'])assert.ok(sendName(n),n); // class names of the layout
});

test('a field’s label says whether it is a place to write to a chatbot',()=>{
 for(const l of ['Type a message','Message input','Ask anything','Type your question..','Ask or input / use skills','Escribe tu mensaje','Nachricht','输入消息','Search or ask a message','prompt-textarea'])assert.equal(fieldPurpose(l),'chat',l);
 for(const l of ['Search products','Email address','Your name','Phone number','Leave a comment','Tell us your feedback','Password'])assert.equal(fieldPurpose(l),'other',l);
 for(const l of ['What is up?','input',''])assert.equal(fieldPurpose(l),'unknown',l);
});

test('a chat bubble is recognised, and never the button that closes the chat',()=>{
 for(const l of ['Open chat','Chat with us','Live chat','Chat now','Open the chat widget','Ask AI','Need help?','Talk to us','Open Intercom Messenger'.replace('Intercom ','')])assert.ok(launcherLabel(l),l);
 for(const l of ['Close chat','Minimize chat','Contact us','Help center article about chat history and settings on the site page','Shop','Chats','Send message'])assert.ok(!launcherLabel(l),l);
 for(const n of ['chat-window-toggle','chat-launcher','rcb-toggle-button chat-button','chatBubble','open-chat','webchat-btn'])assert.ok(launcherName(n),n);
 for(const n of ['theme-toggle','chat-messages','sidebar-toggle','chat-window','btn-primary'])assert.ok(!launcherName(n),n);
});

test('only a plain go-ahead confirms a new conversation, never a deletion',()=>{
 for(const l of ['Confirm','Yes','OK','Continue','Start new chat','Yes, clear chat','Clear conversation','Discard','New chat','Reset'])assert.ok(confirmLabel(l),l);
 for(const l of ['Cancel','No','Delete','Delete chat','Yes, delete everything','Learn more','Close',''])assert.ok(!confirmLabel(l),l);
});

test('labels that name the chat are told from those that could mean another part of the page',()=>{
 for(const l of ['New chat','New conversation','New thread','Clear chat history','Clear messages','Neuer Chat','Nouvelle conversation','新对话','새 채팅'])assert.equal(newChatLabel(l)?.general,undefined,l);
 for(const l of ['Start over','Restart','Clear history','New session','New topic'])assert.equal(newChatLabel(l)?.general,true,l);
 assert.equal(newChatName('clear-chat-btn')?.general,undefined);assert.equal(newChatName('clear-history')?.general,true);
});
