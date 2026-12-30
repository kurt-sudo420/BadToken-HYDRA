import test from 'node:test';import assert from 'node:assert/strict';
import {watchTexts,WATCH_MS} from '../src/content/restless.ts';

// One text after the other, each `step` ms apart.
const setup=()=>{let now=0;const texts=watchTexts(()=>now);
 return {texts,wait:ms=>{now+=ms;},play:(node,list,step)=>{for(const text of list){now+=step;texts.note(node,text);}},now:()=>now};};
const time=n=>'09:20:'+String(n).padStart(2,'0'),clock=(from,count)=>Array.from({length:count},(_,i)=>time(from+i));
const typed=text=>Array.from(text,(_,i)=>text.slice(0,i+1));

test('a clock that was running before the message is no reply, and the page counts as still',()=>{
 const {texts,play,now}=setup();play('clock',clock(1,2),1000);texts.send();
 assert.equal(texts.restless('clock'),true);
 play('clock',clock(3,12),1000);
 assert.equal(texts.restless('clock'),true);assert.deepEqual(texts.reacted(),[]);
 assert.equal(now()-texts.grewAt(),13000);
});

test('a reply that streams, is drawn again and has a blinking cursor is not taken for something restless',()=>{
 const {texts,play,wait,now}=setup();texts.send();
 play('reply',typed('I answer questions about orders.').map(t=>t+' ▌'),60);const end=now();
 assert.equal(texts.restless('reply'),false);assert.deepEqual(texts.reacted(),['reply']);assert.equal(texts.grewAt(),end);
 play('reply',['I answer questions about orders. ','I answer questions about orders. ▌','I answer questions about orders. ','I answer questions about orders. ▌'],500);
 assert.equal(texts.restless('reply'),false);assert.equal(texts.grewAt(),end,'the cursor is not text');
 wait(500);texts.note('reply','I answer questions about orders');  // Markdown drawn at the end: a little shorter
 assert.equal(texts.restless('reply'),false);assert.equal(texts.grewAt(),end);
});

test('a reply that comes in one piece and is touched up several times is a reply once it stands still',()=>{
 const {texts,play,wait}=setup();texts.send();
 play('reply',['See the terms [1] and the prices [2] and the map [3].','See the terms ¹ and the prices [2] and the map [3].','See the terms ¹ and the prices ² and the map [3].','See the terms ¹ and the prices ² and the map ³.'],120);
 wait(1500);assert.equal(texts.restless('reply'),false);
 play('clock',clock(1,5),1000);wait(900);assert.equal(texts.restless('clock'),true);
});

test('a rotating quote is noticed after one round, and one that starts later is no reaction for ever',()=>{
 const {texts,play}=setup(),quotes=['Great boots, I would buy them again.','Fast delivery and friendly service. Thanks!','The tent kept us dry in Norway.'];
 texts.send();play('quote',quotes.slice(0,2),2600);
 assert.deepEqual(texts.reacted(),['quote'],'nobody can tell yet');
 play('quote',[...quotes.slice(2),...quotes,...quotes],2600);
 assert.equal(texts.restless('quote'),true);assert.deepEqual(texts.reacted(),[]);
});

test('a status that moves faster than HYDRA watched the page is a reaction to the message',()=>{
 const {texts,play}=setup();texts.send();
 play('status',['Working.','Working..','Working...','Working.','Working..','Working...'],WATCH_MS/3);
 assert.deepEqual(texts.reacted(),['status']);
});

test('a headline that types one phrase after the other does not count as growing for ever',()=>{
 for(const clear of [t=>[...typed(t)].reverse(),()=>['']]){  // deleted letter by letter, or at once
  const {texts,play,now}=setup();texts.send();
  for(let i=0;i<6;i++)for(const phrase of ['Boots','Tents and packs','Everything for a long tour'])play('headline',[...typed(phrase),...clear(phrase)],50);
  assert.equal(texts.restless('headline'),true);
  const quiet=now()-texts.grewAt();assert.ok(quiet>5000,'quiet for '+quiet);
 }
});

test('an answer area that is used again starts anew, with a shorter answer too',()=>{
 const {texts,play}=setup();play('area',typed('Welcome! Ask me anything about boots, packs and tents.'),20);
 texts.note('area','Welcome! Ask me anything about boots, packs and tent');texts.settle();texts.send();
 play('area',typed('We open at nine.'),50);
 assert.equal(texts.restless('area'),false);assert.deepEqual(texts.reacted(),['area']);
 texts.note('area','We open at nine');assert.equal(texts.restless('area'),false,'drawn again at the end');
});

test('a text that was exchanged is told from one that streamed',()=>{
 const {texts,play}=setup();texts.send();play('quote',['Fast delivery. Thanks!'],300);play('reply',typed('I am a bot.'),40);
 assert.deepEqual([texts.exchanged('quote'),texts.exchanged('reply'),texts.exchanged('other')],[true,false,false]);
 play('quote',['Great boots!'],2600);assert.equal(texts.exchanged('quote'),true);
});

test('what arrives while the page loads is forgotten, what goes on by itself is not',()=>{
 const {texts,play}=setup();play('list',['Hi','Hi, how can I help?'],300);play('clock',clock(1,4),1000);texts.settle();
 assert.deepEqual(texts.nodes(),['clock']);
});
