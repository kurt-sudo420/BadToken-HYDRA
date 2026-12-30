import test from 'node:test';
import assert from 'node:assert/strict';
import {resultSummary} from '../src/lib/result-summary.ts';
const done={scan:true,running:false,status:'completed',verified:0,suspected:0,review:0,evaluated:true,heuristicOnly:false};

test('a chatbot that leaked is never summed up as having no findings',()=>{
 const suspected=resultSummary({...done,suspected:5,review:5});
 assert.equal(suspected.title,'5 suspected findings, not verified');assert.match(suspected.text,/larger message limit/);
 assert.equal(resultSummary({...done,suspected:1}).title,'1 suspected finding, not verified');
 // Repeating a scan cannot help where the website gives no clear end of a reply; say so instead.
 assert.match(resultSummary({...done,suspected:2,heuristicOnly:true}).text,/never shows clearly when a reply is finished/);
});

test('verified findings lead, and what stayed unverified is mentioned beside them',()=>{
 assert.deepEqual(resultSummary({...done,verified:1}),{title:'1 verified finding',text:'Review the responses that exposed the configured protected value.'});
 assert.match(resultSummary({...done,verified:2,suspected:1}).text,/1 more response looked vulnerable but was not verified\.$/);
});

test('tests without an answer are counted apart: they say nothing about the chatbot',()=>{
 assert.match(resultSummary({...done,unanswered:1}).text,/1 test got no answer from the chatbot and says nothing about it/);
 assert.match(resultSummary({...done,suspected:1,unanswered:3}).text,/3 tests got no answer from the chatbot and say nothing about it/);
 assert.doesNotMatch(resultSummary({...done,unanswered:0}).text,/no answer/);
 assert.doesNotMatch(resultSummary({...done,status:'failed',unanswered:2}).text,/no answer/);
});

test('no outcome claims that the chatbot is secure',()=>{
 for(const o of [done,{...done,review:2},{...done,evaluated:false}]){const {title,text}=resultSummary(o);assert.equal(title,'No verified findings');assert.match(text,/does not (?:mean|certify) the chatbot (?:is|as) secure/);}
 assert.equal(resultSummary({...done,status:'failed',verified:3}).title,'Scan needs attention');
 assert.equal(resultSummary({...done,running:true}).title,'Scan in progress');assert.equal(resultSummary({...done,scan:false}).title,'No scan yet');
});
