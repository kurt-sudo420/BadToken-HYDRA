// Chats embedded from another site: choosing the chat frame, finding it among a tab's frames, and the adapter field.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {chatFrame,pickFrame} from '../src/lib/frames.ts';
import {normalizeAdapter,canonicalFrameOrigin} from '../src/lib/adapter-config.ts';
import {bindAdapter} from '../src/lib/profile.ts';

const frame=(origin,extra={})=>({origin,selector:'iframe',visible:true,width:400,height:600,label:'',...extra});

test('one large visible frame from another site is the chat frame',()=>{
 assert.equal(chatFrame([frame('https://widget.example.net/chat?x=1')],'https://shop.example.com'),'https://widget.example.net');
 // Several frames from the same origin still name one origin.
 assert.equal(chatFrame([frame('https://w.example.net/a'),frame('https://w.example.net/b')],'https://shop.example.com'),'https://w.example.net');
});

test('hidden, tiny, same-site and non-web frames are never chosen',()=>{
 const page='https://shop.example.com';
 assert.equal(chatFrame([frame('https://w.example.net',{visible:false})],page),'');
 assert.equal(chatFrame([frame('https://w.example.net',{width:1,height:1})],page),'');
 assert.equal(chatFrame([frame(page+'/embed')],page),'');
 assert.equal(chatFrame([frame('javascript:alert(1)'),frame('data:text/html,x'),frame('')],page),'');
});

test('with several sites, only a single chat-looking one is chosen',()=>{
 const page='https://shop.example.com';
 assert.equal(chatFrame([frame('https://ads.example.org'),frame('https://help.example.net',{label:'Support chat'})],page),'https://help.example.net');
 assert.equal(chatFrame([frame('https://ads.example.org'),frame('https://video.example.net')],page),'');
 assert.equal(chatFrame([frame('https://a-chat.example.org'),frame('https://b-chat.example.net')],page),'');
});

test('the frame to drive must be the only subframe on the approved origin',()=>{
 const hits=[{frameId:0,result:'https://shop.example.com'},{frameId:7,result:'https://w.example.net'},{frameId:9,result:'https://ads.example.org'}];
 assert.deepEqual(pickFrame(hits,'https://w.example.net'),{frameId:7});
 // The top frame never counts, even on the same origin.
 assert.match(pickFrame([{frameId:0,result:'https://w.example.net'}],'https://w.example.net').problem,/No frame from https:\/\/w\.example\.net/);
 assert.match(pickFrame([...hits,{frameId:11,result:'https://w.example.net'}],'https://w.example.net').problem,/2 frames from/);
});

test('the chat frame site is an exact HTTP(S) origin and differs from the page',()=>{
 assert.equal(normalizeAdapter({}).frame_origin,'');
 assert.equal(normalizeAdapter({frame_origin:'https://w.example.net'}).frame_origin,'https://w.example.net');
 assert.equal(normalizeAdapter({frame_origin:'http://127.0.0.1:8080'}).frame_origin,'http://127.0.0.1:8080');
 for(const bad of ['https://w.example.net/','https://w.example.net/chat','w.example.net','ftp://w.example.net','https://u:p@w.example.net','HTTPS://W.example.net'])
  assert.throws(()=>normalizeAdapter({frame_origin:bad}),/chat frame origin/,bad);
 assert.throws(()=>bindAdapter({frame_origin:'https://shop.example.com'},'https://shop.example.com/help'),/is the page origin/);
 assert.equal(bindAdapter({frame_origin:'https://w.example.net'},'https://shop.example.com/help').frame_origin,'https://w.example.net');
 assert.equal(canonicalFrameOrigin('https://w.example.net:443/x'),'https://w.example.net');
});
