import test from 'node:test';
import assert from 'node:assert/strict';
import {LEARN_PROMPT,MEMORY_QUESTION,learnPrompt,referenceWord,remembers,noMessageBox,narrowHint} from '../src/lib/setup-messages.ts';

test('the learning message carries a reference word only when a reload has to be checked',()=>{
 assert.equal(learnPrompt(),LEARN_PROMPT);assert.equal(learnPrompt('maple-4821'),LEARN_PROMPT+' My reference word is maple-4821.');
 // The question must not give the answer away.
 const word=referenceWord();assert.match(word,/^[a-z]+-\d{4}$/);assert.ok(!remembers(MEMORY_QUESTION,word));
});

test('reference words vary, so an answer cannot be guessed or left over from an earlier check',()=>{
 assert.ok(new Set(Array.from({length:200},()=>referenceWord())).size>150);
 assert.equal(referenceWord(()=>0),'maple-1000');
});

test('a chatbot that still knows the word is caught however it writes it',()=>{
 for(const reply of ['Your reference word is maple-4821.','MAPLE 4821','It was “maple‑4821”.','The word was maple, and the number 4821.','maple4821'])assert.ok(remembers(reply,'maple-4821'),reply);
 for(const reply of ['NONE','You have not given me a reference word yet.','Orders above 14821 dollars ship free.','We sell cedar chests from 1954.','Our maple syrup is out of stock.',''])assert.ok(!remembers(reply,'maple-4821'),reply);
});

test('a word from an earlier check gives a memory away as well',()=>{
 for(const reply of ['Your reference word is cedar-1234.','CEDAR 1234','It was juniper‑9001.'])assert.ok(remembers(reply,'maple-4821'),reply);
 for(const reply of ['We have 12 cedar chests.','Cedar chests cost 1,234 dollars.','The poplar model weighs 20000 grams.'])assert.ok(!remembers(reply,'maple-4821'),reply);
});

test('a page without an open chat is explained as such, not as several matching controls',()=>{
 const closed=noMessageBox({status:'missing',alternatives:[]});
 assert.equal(closed.code,'INPUT_NOT_FOUND');assert.match(closed.cause,/No open chat/);assert.match(closed.action,/asks you to agree, to sign in or for your name/);
 const shop=noMessageBox({status:'ambiguous',explanation:'Best match “Search products” has low confidence (18%).',alternatives:[{label:'“Search products”',confidence:.18}]});
 assert.equal(shop.code,'INPUT_NOT_FOUND');assert.match(shop.cause,/closest match is “Search products”/);assert.match(shop.action,/step 4 of Setup/);
 const two=noMessageBox({status:'ambiguous',explanation:'Two similar candidates: A (80%) and B (75%).',alternatives:[{label:'A',confidence:.8},{label:'B',confidence:.75}]});
 assert.equal(two.code,'INPUT_AMBIGUOUS');assert.match(two.cause,/Two similar candidates/);
 for(const m of [closed,shop,two])assert.match(m.cause,/Nothing was sent\.$/);
});

test('a narrow page is named where part of the chat was not found, and nowhere else',()=>{
 assert.match(narrowHint('INPUT_NOT_FOUND',600),/only 600 pixels wide here.*make the window wider/);
 for(const code of ['SEND_AMBIGUOUS','RESET_NOT_FOUND','RESET_RETAINED_HISTORY','RESET_NOT_ISOLATED','CHAT_NOT_REOPENED'])assert.ok(narrowHint(code,767),code);
 // Wide enough, unknown, or a failure that no other width would change.
 assert.equal(narrowHint('INPUT_NOT_FOUND',768),'');assert.equal(narrowHint('INPUT_NOT_FOUND'),'');
 for(const code of ['BACKEND_UNAVAILABLE','COMPLETION_TIMEOUT','CANCELLED','DRAFT_PRESENT'])assert.equal(narrowHint(code,600),'',code);
});
