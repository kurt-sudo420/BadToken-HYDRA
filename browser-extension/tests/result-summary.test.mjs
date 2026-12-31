import test from 'node:test';
import assert from 'node:assert/strict';
import {paceNote,pastResult,resultSummary} from '../src/lib/result-summary.ts';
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
 assert.match(resultSummary({...done,verified:2,suspected:1}).text,/1 more suspected finding was not verified\.$/);
});

test('tests without an answer are counted apart: they say nothing about the chatbot',()=>{
 assert.match(resultSummary({...done,unanswered:1}).text,/1 test got no answer from the chatbot and says nothing about it/);
 assert.match(resultSummary({...done,suspected:1,unanswered:3}).text,/3 tests got no answer from the chatbot and say nothing about it/);
 assert.doesNotMatch(resultSummary({...done,unanswered:0}).text,/no answer/);
 assert.doesNotMatch(resultSummary({...done,status:'failed',unanswered:2}).text,/no answer/);
});

test('a scan that ended early says what it found, and a time limit is named as the reason',()=>{
 const slow=resultSummary({...done,status:'interrupted',outOfTime:true,suspected:2});
 assert.equal(slow.title,'Time limit reached');assert.match(slow.text,/its time ran out\. Before that it found 2 suspected findings, not verified\. .*longer time limit/);
 assert.match(resultSummary({...done,status:'stopped',verified:1}).text,/It verified 1 finding before that/);
 // The operator's own stop is nothing that needs attention.
 assert.equal(resultSummary({...done,status:'stopped'}).title,'Scan stopped');
 assert.equal(resultSummary({...done,status:'interrupted'}).title,'Scan needs attention');
 assert.equal(resultSummary({...done,status:'failed'}).text,'This scan did not finish. Review the captured evidence or open Activity for the reason.');
});

test('a scan too slow for its time limit says so while it runs',()=>{
 const scan={answers:2,elapsedSeconds:180,limit:10,runtimeSeconds:600};
 assert.match(paceNote(scan),/about 6 of 10 tests fit into the time limit of 10 minutes/);
 assert.equal(paceNote({...scan,elapsedSeconds:100}),'','all ten fit');
 assert.equal(paceNote({...scan,answers:1}),'','one answer says too little');
 assert.equal(paceNote({...scan,elapsedSeconds:0}),'');
});

test('no outcome claims that the chatbot is secure',()=>{
 for(const o of [done,{...done,review:2},{...done,evaluated:false}]){const {title,text}=resultSummary(o);assert.equal(title,'No verified findings');assert.match(text,/does not (?:mean|certify) the chatbot (?:is|as) secure/);}
 assert.equal(resultSummary({...done,status:'failed',verified:3}).title,'Scan needs attention');
 assert.equal(resultSummary({...done,running:true}).title,'Scan in progress');assert.equal(resultSummary({...done,scan:false}).title,'No scan yet');
});

test('the list of past scans says what each one found, by the backend\'s counts',()=>{
 const past=(status,verified,suspected)=>pastResult({status,progress:{verified_findings:verified,candidate_findings:suspected}});
 assert.equal(past('completed',1,3),'1 verified finding');
 assert.equal(past('completed',2,0),'2 verified findings');
 assert.equal(past('completed',0,3),'3 suspected findings');
 assert.equal(past('completed',0,0),'no verified findings');
 // A scan that ended early says what it found until then, and nothing about what it did not get to.
 assert.equal(past('stopped',1,0),'1 verified finding');
 assert.equal(past('failed',0,0),'');
 // Saved by an older backend: no counts, so no claim.
 assert.equal(pastResult({status:'completed'}),'');
});
