import test from 'node:test';
import assert from 'node:assert/strict';
import {enterChat,reloadChat} from '../src/lib/reopen.ts';

const WIDGET='https://widget.test';
/** A browser tab as the extension sees it. Until a new document is there, the old one still answers. */
function tab(url,{loadMs=300,lands,frame}={}){
 const t={url,document:1,adapters:new Set(),log:[],frameOpen:frame==='open'};
 const load=next=>setTimeout(()=>{t.document++;t.url=lands??next;t.adapters.clear();t.frameOpen=frame==='open';},loadMs);
 const page=address=>address.split('#')[0];
 globalThis.chrome={
  tabs:{
   get:async()=>({id:1,url:t.url}),
   update:async(_,{url:next})=>{t.log.push('go to '+next);if(page(next)===page(t.url))setTimeout(()=>{t.url=next;},20);else load(next);},
   reload:async()=>{t.log.push('reload '+t.url);load(t.url);},
   sendMessage:async(_,message,{frameId})=>{
    if(!t.adapters.has(frameId))throw new Error('Could not establish connection. Receiving end does not exist.');
    if(message.type==='identity')return {page_id:'document '+t.document+(frameId?' frame '+frameId:'')};
    if(message.type==='forget-visit'){t.log.push('forget '+(frameId?'the chat frame':'the page'));return {forgotten:true};}
    if(message.type==='open-chat'){t.log.push('click '+message.launcher);t.frameOpen=true;return {open:true};}
    if(message.type==='discover'){t.log.push('look for a button');return {report:{launcher:{selector:'#bubble'}}};}
    throw new Error('unexpected '+message.type);
   }},
  scripting:{executeScript:async({target,func})=>{
   if(func)return [{frameId:0,result:new URL(t.url).origin},...(t.frameOpen?[{frameId:7,result:WIDGET}]:[])];
   t.adapters.add(target.frameIds?.[0]??0);return [];
  }}};
 return t;
}
const place={frame_origin:'',launcher:''};

test('a reload is over only when a new document answers, never while the old one still does',async()=>{
 const t=tab('https://chat.test/');
 assert.deepEqual(await reloadChat({tabId:1,target:'https://chat.test/',place}),{url:'https://chat.test/',pageId:'document 2',frameId:undefined,launcher:undefined});
 assert.deepEqual(t.log,['reload https://chat.test/']);
});

test('a site that gives each conversation an address is taken back to the start address',async()=>{
 const t=tab('https://chat.test/c/123');
 assert.equal((await reloadChat({tabId:1,target:'https://chat.test/',place})).url,'https://chat.test/');
 assert.deepEqual(t.log,['go to https://chat.test/']);
});

test('also when the conversation is only named after the # of the address',async()=>{
 const t=tab('https://chat.test/#/c/123');
 const result=await reloadChat({tabId:1,target:'https://chat.test/#/',place});
 assert.deepEqual([result.url,result.pageId],['https://chat.test/#/','document 2']);
 assert.deepEqual(t.log,['go to https://chat.test/#/','reload https://chat.test/#/']);
});

test('a tab that is between two pages when HYDRA reaches for it is waited for, and any other refusal is not',async()=>{
 const t=tab('https://chat.test/'),{executeScript}=chrome.scripting;let refusals=2;
 // A New chat link was clicked just before: the page it loads is not there yet.
 chrome.scripting.executeScript=async o=>{if(refusals-->0)throw new Error('Frame with ID 0 was removed.');return executeScript(o);};
 const by=async()=>{t.log.push('click New chat');setTimeout(()=>{t.document++;t.adapters.clear();refusals=1;},50);};
 assert.equal((await reloadChat({tabId:1,target:'https://chat.test/',place,by})).pageId,'document 2');
 assert.deepEqual(t.log,['click New chat']);
 chrome.scripting.executeScript=async()=>{throw new Error('Cannot access contents of the page. Extension manifest must request permission to access the respective host.');};
 const began=Date.now();await assert.rejects(reloadChat({tabId:1,target:'https://chat.test/',place}),/Cannot access/);assert.ok(Date.now()-began<1000);
});

test('a page that ends up on another site is not used',async()=>{
 tab('https://chat.test/',{lands:'https://login.test/'});
 await assert.rejects(reloadChat({tabId:1,target:'https://chat.test/',place}),/ORIGIN_CHANGED/);
});

test('a stop is noticed before the page is touched and while it loads',async()=>{
 const t=tab('https://chat.test/');
 const stopped=()=>{throw new Error('stopped');};
 await assert.rejects(reloadChat({tabId:1,target:'https://chat.test/',place,live:stopped}),/stopped/);assert.deepEqual(t.log,[]);
 let checks=0;
 await assert.rejects(reloadChat({tabId:1,target:'https://chat.test/',place,live:()=>{if(++checks>2)stopped();}}),/stopped/);
});

test('as a new visitor, what the site saved is deleted before the page is loaded, in the chat frame as well; otherwise never',async()=>{
 const framed={frame_origin:WIDGET,launcher:''},address='https://shop.test/';
 const plain=tab(address,{frame:'open'});await reloadChat({tabId:1,target:address,place:framed});assert.deepEqual(plain.log,['reload '+address]);
 const visitor=tab(address,{frame:'open'});await reloadChat({tabId:1,target:address,place:framed,visitor:true});
 assert.deepEqual(visitor.log,['forget the chat frame','forget the page','reload '+address]);
 // A stop that arrives while the data is being deleted still keeps the page from being loaded.
 const stopped=tab(address);await assert.rejects(reloadChat({tabId:1,target:address,place,visitor:true,live:()=>{if(stopped.log.length)throw new Error('stopped');}}),/stopped/);
 assert.deepEqual(stopped.log,['forget the page']);
});

test('a chat behind a bubble is opened with the configured button, and only if it is closed',async()=>{
 const embedded={frame_origin:WIDGET,launcher:'#open'};
 const closed=tab('https://shop.test/',{frame:'closed'});
 assert.deepEqual(await enterChat(1,embedded,500),{frameId:7});assert.deepEqual(closed.log,['click #open']);
 const open=tab('https://shop.test/',{frame:'open'});
 assert.deepEqual(await enterChat(1,embedded,500),{frameId:7});assert.deepEqual(open.log,[]);
});

test('only setup looks for a button that opens the chat; a scan clicks nothing that is not configured',async()=>{
 const embedded={frame_origin:WIDGET,launcher:''};
 const scan=tab('https://shop.test/',{frame:'closed'});
 await assert.rejects(enterChat(1,embedded,300),/No prompt was sent\. \[FRAME_NOT_FOUND\]/);assert.deepEqual(scan.log,[]);
 const setup=tab('https://shop.test/',{frame:'closed'});
 assert.deepEqual(await enterChat(1,embedded,300,true),{frameId:7,launcher:'#bubble'});assert.deepEqual(setup.log,['look for a button','click #bubble']);
});
