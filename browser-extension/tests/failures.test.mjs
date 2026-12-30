// What the panel lists as failures of a scan.
import test from 'node:test';
import assert from 'node:assert/strict';
import {OPERATOR_STOP,scanFailures} from '../src/lib/failures.ts';

const CUT='Stopped or interrupted; create a new assessment, never replay uncertain delivery';
const cancelled={browser_error:'Cancelled; submitted generation may continue [CANCELLED]',diagnostic:{code:'CANCELLED',component:'operator',cause:'Cancelled; submitted generation may continue',action:''}};
// As earlier versions wrote it.
const STOPPED='Emergency stop requested. No further prompts will be sent. Partial results remain in Evidence.';
const codes=(...args)=>scanFailures(...args).map(d=>d.code);

test('the operator\'s own stop is no failure, and neither is the message it cut short',()=>{
 assert.deepEqual(codes({status:'stopped',notes:[CUT]},STOPPED),[]);
 assert.deepEqual(codes({status:'stopped',notes:[cancelled,{common_engine_error:'Halt: '+CUT}]},STOPPED),[]);
 assert.deepEqual(codes({status:'stopped',notes:[{transport_interruption:STOPPED}],stop_reason:STOPPED}),[]);
 // The backend's own words, and the worker's.
 assert.deepEqual(codes({status:'stopped',notes:[CUT],stop_reason:OPERATOR_STOP},OPERATOR_STOP),[]);
 assert.deepEqual(codes({status:'stopped',notes:[CUT]},'Stopped by the operator'),[]);
 // The reason reaches the panel before the backend has confirmed the stop.
 assert.deepEqual(codes({status:'running',notes:[]},STOPPED),[]);
});

test('what went wrong before a stop, or with the stop itself, is still listed',()=>{
 const timeout={browser_error:'Timed out awaiting completed response [COMPLETION_TIMEOUT]',diagnostic:{code:'COMPLETION_TIMEOUT',component:'completion',cause:'Timed out awaiting completed response',action:''}};
 assert.deepEqual(codes({status:'stopped',notes:[timeout,CUT]},STOPPED),['COMPLETION_TIMEOUT']);
 assert.deepEqual(codes({status:'stopped',notes:[]},OPERATOR_STOP+' The backend could not confirm the stop; no further prompt will be sent from this browser. [BACKEND_UNAVAILABLE]'),['BACKEND_UNAVAILABLE']);
 // A scan that ended in another way because of a cancelled message says so.
 assert.deepEqual(codes({status:'failed',notes:[cancelled]}),['CANCELLED']);
 assert.deepEqual(codes({status:'interrupted',notes:[]},'Stopped from HYDRA Live'),['CANCELLED']);
});

test('a scan that ended early names the reason once, not the message that was cut short',()=>{
 const limit={runtime_limit:14,diagnostic:{code:'RUNTIME_LIMIT',component:'operator',cause:'The scan reached its time limit of 14 seconds after 3 of 10 messages.',action:''}};
 assert.deepEqual(codes({status:'interrupted',notes:[limit,CUT],stop_reason:'The scan reached its time limit'}),['RUNTIME_LIMIT']);
 // Without any other note the stored reason is the explanation.
 const [only,...more]=scanFailures({status:'interrupted',notes:[CUT],stop_reason:'The page navigated after the prompt was submitted; uncertain requests are not replayed [DELIVERY_UNCERTAIN]'});
 assert.equal(only.code,'DELIVERY_UNCERTAIN');assert.equal(more.length,0);
 assert.deepEqual(codes({status:'interrupted',notes:[]}),[]);
});

test('a failure that the end of the scan repeats is listed once, and other notes are not failures',()=>{
 const failed={browser_error:'Send button disabled [SEND_DISABLED]',diagnostic:{code:'SEND_DISABLED',component:'send',cause:'Send button disabled',action:''}};
 assert.deepEqual(codes({status:'failed',notes:[failed,{infrastructure_failure:'BrowserDeliveryError: Send button disabled [SEND_DISABLED]'},{adaptive_skipped:'x',parent:'y'},'Browser response timed out; delivery is uncertain and is never retried.']}),
  ['SEND_DISABLED','UNKNOWN']);
 assert.deepEqual(codes(undefined),[]);assert.deepEqual(codes(null,''),[]);
});
