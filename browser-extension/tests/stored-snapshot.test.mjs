// The bounded snapshot the worker keeps in session storage, and how the views read whole-scan totals from it.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {storedSnapshot,storedEvent,clipValue,recordTotal,observations,withDetail,isPartial,summarize,STORED_RECORDS} from '../src/lib/stored-snapshot.ts';
import {reportTotals} from '../src/lib/passive.ts';

const row=(i,o={})=>({id:'r'+i,framework:i%2?'garak':'pyrit',status:'resisted',prompt:'p'+i,response:'a'+i,metadata:{completion:'explicit-dom-marker'},...o});

test('1000 records of 20 KB each are stored in a bounded copy that keeps whole-scan counts',()=>{
 const big='y'.repeat(20000);
 const records=Array.from({length:1000},(_,i)=>row(i,{prompt:big,response:big,status:i<5?'verified_vulnerable':'resisted',metadata:{greetings:[big,big,big]}}));
 const stored=storedSnapshot({id:'s',records,notes:Array.from({length:300},()=>({note:big})),findings:[]});
 const bytes=JSON.stringify(stored).length;
 assert.ok(bytes<2_500_000,bytes+' bytes');
 assert.equal(stored.records.length,STORED_RECORDS+5,'the latest records and the finding-bearing ones');
 assert.deepEqual(stored.records.slice(0,5).map(r=>r.id),['r0','r1','r2','r3','r4']);
 assert.equal(stored.notes.length,100);
 assert.equal(recordTotal(stored),1000);
 assert.equal(isPartial(stored),true);
 assert.deepEqual(reportTotals(observations(stored)),[{name:'Garak',total:500,verified:2,review:0},{name:'PyRIT',total:500,verified:3,review:0}]);
});

test('verified records are kept before candidates when there are more finding-bearing records than room',()=>{
 const records=[...Array.from({length:120},(_,i)=>row(i,{status:'potentially_vulnerable'})),row(120,{status:'verified_vulnerable'}),
  ...Array.from({length:60},(_,i)=>row(121+i))];
 const stored=storedSnapshot({id:'s',records});
 assert.ok(stored.records.some(r=>r.id==='r120'),'the verified record is kept');
 assert.equal(stored.records.length,100);
 assert.deepEqual(stored.records.map(r=>Number(r.id.slice(1))),[...stored.records.map(r=>Number(r.id.slice(1)))].sort((a,b)=>a-b),'scan order');
});

test('a recent record keeps its prompt and reply when its page metadata is what is too large',()=>{
 const prompt='P'.repeat(6000),big='z'.repeat(20000);
 const stored=storedSnapshot({id:'s',records:[row(1,{prompt,response:'reply',native:{prompt,outputs:[big,big]},metadata:{rendered:Array.from({length:20},()=>({url:big}))}})]});
 assert.equal(stored.records[0].prompt,prompt);
 assert.ok(JSON.stringify(stored.records[0]).length<=40000);
 assert.equal(isPartial(stored),true,'shortened metadata makes the copy partial');
 const long=storedSnapshot({id:'s',records:[row(1,{prompt:'Q'.repeat(9000)})]});
 assert.ok(long.records[0].prompt.endsWith('… [clipped]'));
 assert.equal(isPartial(long),true,'a shortened prompt makes the copy partial, so Results fetch it in full');
});

test('a short scan is stored whole and is not partial',()=>{
 const records=[row(1),row(2)];
 const stored=storedSnapshot({id:'s',records,notes:['n'],findings:[{id:'g'}]});
 assert.deepEqual(stored.records,records);
 assert.equal(isPartial(stored),false);
 assert.equal(stored.record_summary.completion,'explicit');
 assert.equal(summarize([row(1),row(2,{metadata:{completion:'heuristic'}})]).completion,'mixed');
 assert.equal(summarize([]).completion,'none');
});

test('long text is clipped by whole code points, never leaving half an emoji',()=>{
 const text='a'.repeat(1999)+'😀'+'b'.repeat(10);
 const clipped=clipValue(text);
 assert.ok(clipped.startsWith('a'.repeat(1999)));
 assert.equal(/[\ud800-\udbff](?![\udc00-\udfff])/.test(clipped),false);
 assert.deepEqual(clipValue([1,2,3],10,2),[1,2,'[1 more omitted]']);
});

test('stored events keep identifiers and kinds, never prompts or replies',()=>{
 const e=storedEvent({sequence:4,time:9,kind:'response',record:{id:'r',status:'resisted',framework:'garak',prompt:'secret prompt',response:'reply',metadata:{a:1}}});
 assert.deepEqual(e,{sequence:4,time:9,kind:'response',record:{id:'r',status:'resisted',framework:'garak'}});
 assert.deepEqual(storedEvent({sequence:1,time:1,kind:'request',request:{id:'q',prompt:'x',metadata:{}}}),{sequence:1,time:1,kind:'request',request:{id:'q'}});
 assert.deepEqual(storedEvent({sequence:2,time:1,kind:'review',finding_id:'f',decision:'false_positive'}),{sequence:2,time:1,kind:'review',finding_id:'f',decision:'false_positive'});
});

test('a fetched full snapshot fills in the records the stored copy left out, newest stored records kept',()=>{
 const full={id:'s',records:Array.from({length:80},(_,i)=>row(i)),notes:['all'],findings:[]};
 const stored={...storedSnapshot({...full,records:[...full.records,row(80)]}),status:'running'};
 const view=withDetail(stored,full);
 assert.equal(view.records.length,81);
 assert.equal(view.records.at(-1).id,'r80');
 assert.equal(view.status,'running');
 assert.equal(recordTotal(view),81);
 assert.equal(withDetail(stored,{...full,id:'other'}),stored,'another scan is never mixed in');
 assert.equal(withDetail(stored,undefined),stored);
});
