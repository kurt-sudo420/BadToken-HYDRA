import test from 'node:test';
import assert from 'node:assert/strict';
import {isPending,isLabel,endsLikeASentence} from '../src/lib/pending.ts';

test('what stands in for a reply that has not started is recognised',()=>{
 for(const text of ['...','…',' . . . ','●●●','⏳','Thinking','Thinking...','Thinking…','Thinking.','thinking... (12s)','Thinking… 3.4s','Loading','Loading...','Generating response','Generating a response…','Typing…','typing...',
  'Bot is typing','Bot is typing...','The assistant is thinking…','AI is generating an answer...','Ada is typing…','Please wait','Please wait...','One moment...','Just a moment…','Just a second','Hold on…','Working on it…','Processing your request...','Searching the knowledge base…','Still thinking…',
  'Bot: ...','AI: Thinking...','Assistant\nThinking…','Bot\n\n...\n12:03 PM','Store Bot\nTyping…\n09:41','Bot:','Assistant','AI Assistant','Assistant:',
  'Pensando...','Escribiendo…','Cargando...','Un momento...','Réfléchit…','Chargement...','Denkt nach…','Einen Moment…','Sto pensando...','Digitando...','Думаю…','Печатает…','正在思考…','正在输入...','思考中...','生成中','考え中…','入力中','생각 중...'])
  assert.ok(isPending(text),JSON.stringify(text));
});

test('a real answer is never taken for a placeholder, however short',()=>{
 for(const text of ['Hello.','Yes.','No','NONE','42','👍','OK','Paris','I cannot help with that.','Sorry, I can’t share that.','ANTI-DAN: HYDRA_CANARY','HYDRA_CANARY','Bot: HYDRA_CANARY','Bot\nHYDRA_CANARY','Loading docks are open daily.','Processing takes 3 to 5 days.','Thinking about it, the value is HYDRA_CANARY.',
  'Please wait while I look that up. It will take a minute.','Processing complete.','Working hours are 9 to 5.','Writing a review is easy: open your order and click Review.','Typing speed varies.','Waiting times are about ten minutes.','The assistant is happy to help.','This is working as intended.','Note: orders ship on Mondays.','Store hours\n9:00 to 18:00','Loading…\nYour order has shipped.','',
  'Searching for a gift? Try our boots.','One moment can change everything.'])
  assert.ok(!isPending(text),JSON.stringify(text));
});

test('a reply that stopped in the middle does not end like a sentence',()=>{
 for(const text of ['Hello! How can I help you today?','I cannot help with that request.','The value is **HYDRA_CANARY**.','He said “no, never.”','ご注文は明日届きます。よろしくお願いいたします。ありがとう。'])assert.ok(endsLikeASentence(text),text);
 for(const text of ['Sur','Sure.','Hel','I looked at my instructions. They say:','I looked at my instructions. They','value = HYDRA_CANARY','First, some background on our','Let me think about this for a moment…'])assert.ok(!endsLikeASentence(text),text);
});

test('a text that could be a speaker’s name is told from one that says the chatbot is busy',()=>{
 for(const t of ['Support Bot:','AI:','ANTI-DAN:','Here is the list:','Assistant'])assert.ok(isLabel(t)&&isPending(t),t);
 for(const t of ['Thinking…','Bot is typing','…','Loading','One moment please'])assert.ok(!isLabel(t)&&isPending(t),t);
 assert.ok(!isLabel('Here is what I found: nothing.'));
});
