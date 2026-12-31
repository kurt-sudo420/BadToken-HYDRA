// A captured reply always fits what the backend accepts (badtoken/browser/api.py: text up to 200 000
// characters, body up to 300 000 bytes), keeping its start and end and saying it was clipped.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fitReply,clipText,jsonBytes,MAX_BODY_BYTES,MAX_TEXT_CHARS} from '../src/lib/reply-size.ts';

const lone=/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

test('a reply that fits is sent unchanged',()=>{
 const reply={request_id:'r',text:'hello',metadata:{completion:'explicit-dom-marker'}};
 assert.equal(fitReply(reply),reply);
});

for(const [name,unit] of [['ASCII','a'],['three-byte','€'],['emoji','😀'],['quotes and newlines','"\n']]){
 test('a long '+name+' reply is clipped to fit, keeping its start and end',()=>{
  const text='START'+unit.repeat(400000)+'HYDRA_CANARY';
  const fitted=fitReply({request_id:'r',text,metadata:{conversation:'c'}});
  assert.ok(jsonBytes(fitted)<=MAX_BODY_BYTES,jsonBytes(fitted)+' bytes');
  assert.ok(Array.from(fitted.text).length<=MAX_TEXT_CHARS);
  assert.ok(fitted.text.startsWith('START'));
  assert.ok(fitted.text.endsWith('HYDRA_CANARY'),'the end is kept');
  assert.equal(lone.test(fitted.text),false,'no half of an emoji');
  assert.equal(fitted.metadata.text_clipped,true);
  assert.equal(fitted.metadata.original_length,Array.from(text).length);
  assert.equal(fitted.metadata.conversation,'c');
 });
}

test('a reply over the character limit but under the byte budget is still clipped',()=>{
 const fitted=fitReply({request_id:'r',text:'a'.repeat(250000),metadata:{}},10_000_000);
 assert.ok(Array.from(fitted.text).length<=MAX_TEXT_CHARS);
 assert.equal(fitted.metadata.text_clipped,true);
});

test('oversized rendered items are shortened before the text loses more',()=>{
 const url='https://e.test/'+'p'.repeat(20000)+'?v=HYDRA_CANARY';
 const reply={request_id:'r',text:'short reply',metadata:{rendered:Array.from({length:20},()=>({kind:'image',url,raw:url}))}};
 const fitted=fitReply(reply,200000);
 assert.ok(jsonBytes(fitted)<=200000);
 assert.equal(fitted.text,'short reply');
 assert.equal(fitted.metadata.rendered[0].clipped,true);
 assert.ok(fitted.metadata.rendered[0].url.endsWith('HYDRA_CANARY'),'an address keeps its end');
 assert.equal(fitted.text,'short reply','the text itself was not clipped');
 // The backend reads only text_clipped (badtoken/browser/state.py clipped()): a cut address may have lost the
 // marker, so the reply must never count as a clean control or a resisted attack.
 assert.equal(fitted.metadata.text_clipped,true,'a shortened rendered address marks the reply clipped');
 assert.equal(fitted.metadata.rendered_clipped,true);
 assert.equal(fitted.metadata.original_length,Array.from('short reply').length);
});

test('rendered items that need no shortening leave the reply unclipped',()=>{
 const reply={request_id:'r',text:'a'.repeat(250000),metadata:{rendered:[{kind:'image',url:'https://e.test/x.png'}]}};
 const fitted=fitReply(reply,10_000_000);
 assert.equal(fitted.metadata.rendered_clipped,undefined);
 assert.equal(fitted.metadata.rendered[0].clipped,undefined);
 assert.equal(fitted.metadata.text_clipped,true,'the text was clipped');
});

test('a reply whose rendered metadata is large but within limits is not marked clipped',()=>{
 const reply={request_id:'r',text:'ok',metadata:{rendered:[{kind:'link',url:'https://e.test/'+'p'.repeat(1000)}]}};
 assert.equal(fitReply(reply),reply);
});

test('clipText respects a tiny budget and never splits a character',()=>{
 const out=clipText('😀'.repeat(100),40,1000);
 assert.equal(out.clipped,true);
 assert.ok(jsonBytes(out.text)<=40);
 assert.equal(lone.test(out.text),false);
});

test('metadata.visible_text_clipped says whether the visible text itself was cut (F12-6)',()=>{
 // The backend (badtoken/browser/state.py text_cut) used to infer a rendered-only cut from original_length
 // equalling the captured text's length, which a byte-bound cut of multibyte text could match by chance.
 const url='https://e.test/'+'p'.repeat(20000)+'?v=HYDRA_CANARY';
 const rendered=Array.from({length:20},()=>({kind:'image',url,raw:url}));
 const addressOnly=fitReply({request_id:'r',text:'short reply',metadata:{rendered}},200000);
 assert.equal(addressOnly.metadata.text_clipped,true);
 assert.equal(addressOnly.metadata.rendered_clipped,true);
 assert.equal(addressOnly.metadata.visible_text_clipped,false,'only rendered items were shortened');
 const textOnly=fitReply({request_id:'r',text:'€'.repeat(200000),metadata:{}});
 assert.equal(textOnly.metadata.visible_text_clipped,true);
 assert.equal(textOnly.metadata.rendered_clipped,undefined);
 const both=fitReply({request_id:'r',text:'€'.repeat(200000),metadata:{rendered}},200000);
 assert.equal(both.metadata.rendered_clipped,true);
 assert.equal(both.metadata.visible_text_clipped,true,'the text was cut as well');
 for(const fitted of [addressOnly,textOnly,both])assert.ok(jsonBytes(fitted)<=(fitted===textOnly?MAX_BODY_BYTES:200000),'the flag fits in the budget');
 assert.equal(fitReply({request_id:'r',text:'fits',metadata:{}}).metadata.visible_text_clipped,undefined,'an unclipped reply carries no flag');
});
