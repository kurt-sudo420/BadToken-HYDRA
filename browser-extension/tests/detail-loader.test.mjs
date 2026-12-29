// The panel's full-snapshot fetch for Results and Evidence (lib/detail-loader.ts). Audit finding: the panel's
// effect restarted on every scan event, discarding the in-flight GET /api/scans/{id} each time and, until the
// first answer landed, starting another GET for each event (up to 4/s).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {detailLoader,DETAIL_REFRESH_MS,DETAIL_MAX_RETRIES} from '../src/lib/detail-loader.ts';

function clock(){
 let now=1000,next=1;const timers=new Map();
 return {
  now:()=>now,
  setTimeout:(fn,ms)=>{const id=next++;timers.set(id,{fn,at:now+ms});return id;},
  clearTimeout:id=>{timers.delete(id);},
  async advance(ms){
   const end=now+ms;
   for(;;){
    const due=[...timers].filter(([,t])=>t.at<=end).sort((a,b)=>a[1].at-b[1].at)[0];
    if(!due)break;
    timers.delete(due[0]);now=due[1].at;due[1].fn();await settle();
   }
   now=end;await settle();
  },
  get scheduled(){return timers.size;}
 };
}
const settle=async()=>{for(let i=0;i<5;i++)await Promise.resolve();};
function backend(){
 const calls=[];
 const fetchDetail=id=>new Promise((resolve,reject)=>calls.push({id,resolve,reject}));
 return {calls,fetchDetail};
}
const running=(sequence,id='s1')=>({want:true,id,sequence,status:'running'});

test('new events never cancel the pending request, and none starts while it is pending',async()=>{
 const c=clock(),b=backend(),shown=[];
 const loader=detailLoader(b.fetchDetail,d=>shown.push(d),c);
 loader.update(running(1));
 await c.advance(0);
 assert.equal(b.calls.length,1,'the first fetch starts at once');
 for(let s=2;s<=20;s++){loader.update(running(s));await c.advance(250);}   // 4 events a second for ~5 s
 assert.equal(b.calls.length,1,'no second GET while the first is pending');
 b.calls[0].resolve({id:'s1',status:'running',sequence:1});
 await settle();
 assert.equal(shown.length,1,'the answer of the request that outlived many events is used');
 assert.equal(shown[0].sequence,1);
});

test('a running scan is refreshed at most every 10 s',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update(running(1));await c.advance(0);
 b.calls[0].resolve({id:'s1',status:'running'});await settle();
 for(let s=2;s<=40;s++){loader.update(running(s));await c.advance(250);}   // 9.75 s of events
 assert.equal(b.calls.length,1);
 await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,2,'one refresh after 10 s');
});

test('a failed fetch is not retried immediately on the next event',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update(running(1));await c.advance(0);
 b.calls[0].reject(new Error('Backend request failed (500)'));await settle();
 for(let s=2;s<=8;s++){loader.update(running(s));await c.advance(250);}
 assert.equal(b.calls.length,1,'the next try waits for the refresh interval');
 await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,2);
});

test('events that arrive while a request is out schedule the next one when it ends',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update(running(1));await c.advance(0);
 loader.update({want:true,id:'s1',sequence:2,status:'completed'});   // the scan ends while the GET is out
 await c.advance(3000);
 b.calls[0].resolve({id:'s1',status:'running'});await settle();
 await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,2,'the terminal state is fetched without another event');
 b.calls[1].resolve({id:'s1',status:'completed'});await settle();
 loader.update({want:true,id:'s1',sequence:3,status:'completed'});
 await c.advance(DETAIL_REFRESH_MS*3);
 assert.equal(b.calls.length,2,'a terminal scan with terminal detail is not fetched again');
});

test('a quiet scan is not polled: nothing changed since the last fetch started',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update(running(1));await c.advance(0);
 b.calls[0].resolve({id:'s1',status:'running'});await settle();
 await c.advance(DETAIL_REFRESH_MS*5);
 assert.equal(b.calls.length,1);
});

test('a change of scan drops the pending answer and fetches the new scan at once',async()=>{
 const c=clock(),b=backend(),shown=[];
 const loader=detailLoader(b.fetchDetail,d=>shown.push(d),c);
 loader.update(running(1,'s1'));await c.advance(0);
 loader.update(running(1,'s2'));await c.advance(0);
 assert.deepEqual(b.calls.map(x=>x.id),['s1','s2']);
 b.calls[0].resolve({id:'s1',status:'running'});b.calls[1].resolve({id:'s2',status:'running'});await settle();
 assert.deepEqual(shown.map(d=>d.id),['s2']);
});

test('leaving Findings and Evidence keeps the pending request; closing the panel drops it',async()=>{
 const c=clock(),b=backend(),shown=[];
 const loader=detailLoader(b.fetchDetail,d=>shown.push(d),c);
 loader.update(running(1));await c.advance(0);
 loader.update({...running(2),want:false});
 b.calls[0].resolve({id:'s1',status:'running'});await settle();
 assert.equal(shown.length,1);
 loader.update(running(3));await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,2);
 loader.cancel();
 b.calls[1].resolve({id:'s1',status:'running'});await settle();
 assert.equal(shown.length,1,'an answer after the panel closed is ignored');
 assert.equal(c.scheduled,0);
});

test('a fetch that fails after the scan ended is tried again once the refresh interval has passed',async()=>{
 // Audit R11 F11-4: a terminal scan sends no further changes, so nothing used to schedule another try.
 const c=clock(),b=backend(),shown=[];
 const loader=detailLoader(b.fetchDetail,d=>shown.push(d),c);
 const ended={want:true,id:'s1',sequence:5,status:'completed'};
 loader.update(ended);await c.advance(0);
 b.calls[0].reject(new Error('Backend request failed (500)'));await settle();
 await c.advance(DETAIL_REFRESH_MS-1);
 assert.equal(b.calls.length,1,'not before the refresh interval');
 await c.advance(1);
 assert.equal(b.calls.length,2,'one retry after the refresh interval');
 b.calls[1].resolve({id:'s1',status:'completed'});await settle();
 assert.equal(shown.length,1);
 await c.advance(DETAIL_REFRESH_MS*5);
 assert.equal(b.calls.length,2,'loaded: no further fetches');
 assert.equal(c.scheduled,0);
});

test('a failed fetch is retried one at a time, and cancel clears the retry',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update({want:true,id:'s1',sequence:5,status:'completed'});await c.advance(0);
 b.calls[0].reject(new Error('down'));await settle();
 await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,2);
 b.calls[1].reject(new Error('down'));await settle();
 assert.equal(c.scheduled,1,'one retry scheduled');
 loader.cancel();
 assert.equal(c.scheduled,0,'cancel clears the retry timer');
 await c.advance(DETAIL_REFRESH_MS*5);
 assert.equal(b.calls.length,2);
});

test('retries after failures stop after DETAIL_MAX_RETRIES, with backoff',async()=>{
 // Audit R12 F12-5: the retry used to reschedule on every failure, polling a dead scan for as long as the panel was open.
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update({want:true,id:'s1',sequence:5,status:'completed'});await c.advance(0);
 b.calls[0].reject(new Error('Backend request failed (500)'));await settle();
 const waits=[];
 for(let n=1;n<=DETAIL_MAX_RETRIES;n++){
  const before=b.calls.length,from=c.now();
  while(b.calls.length===before&&c.now()-from<DETAIL_REFRESH_MS*16)await c.advance(1000);
  assert.equal(b.calls.length,before+1,'retry '+n+' happens');
  waits.push(c.now()-from);
  b.calls.at(-1).reject(new Error('Backend request failed (502)'));await settle();
 }
 assert.deepEqual(waits,[DETAIL_REFRESH_MS,DETAIL_REFRESH_MS*2,DETAIL_REFRESH_MS*4],'backoff doubles');
 assert.equal(DETAIL_MAX_RETRIES,3);
 assert.equal(c.scheduled,0,'no retry after the last one failed');
 await c.advance(DETAIL_REFRESH_MS*60);
 assert.equal(b.calls.length,1+DETAIL_MAX_RETRIES,'the panel stops polling');
 loader.update({want:true,id:'s1',sequence:6,status:'completed'});await c.advance(0);
 assert.equal(b.calls.length,2+DETAIL_MAX_RETRIES,'a new change of the scan may still fetch it');
});

test('a success starts the retry count again',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update(running(1));await c.advance(0);
 b.calls[0].reject(new Error('down'));await settle();
 await c.advance(DETAIL_REFRESH_MS);
 b.calls[1].reject(new Error('down'));await settle();
 await c.advance(DETAIL_REFRESH_MS*2);
 b.calls[2].resolve({id:'s1',status:'running'});await settle();
 loader.update(running(2));await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,4);
 b.calls[3].reject(new Error('down'));await settle();
 assert.equal(c.scheduled,1,'after a success the first failure is retried again');
 await c.advance(DETAIL_REFRESH_MS);
 assert.equal(b.calls.length,5,'after the base interval, not a backed-off one');
});

for(const status of [404,410]){
 test('a '+status+' (scan deleted or expired) stops fetching that scan at once',async()=>{
  const c=clock(),b=backend();
  const loader=detailLoader(b.fetchDetail,()=>{},c);
  loader.update({want:true,id:'s1',sequence:5,status:'completed'});await c.advance(0);
  b.calls[0].reject(Object.assign(new Error('Scan not found'),{status}));await settle();
  assert.equal(c.scheduled,0,'no retry is scheduled');
  await c.advance(DETAIL_REFRESH_MS*10);
  loader.update({want:true,id:'s1',sequence:6,status:'completed'});await c.advance(DETAIL_REFRESH_MS*3);
  assert.equal(b.calls.length,1,'not even a later change fetches the gone scan');
  loader.update(running(1,'s2'));await c.advance(0);
  assert.deepEqual(b.calls.map(x=>x.id),['s1','s2'],'another scan is still fetched');
 });
}

test('a failure for a scan the panel no longer shows schedules nothing',async()=>{
 const c=clock(),b=backend();
 const loader=detailLoader(b.fetchDetail,()=>{},c);
 loader.update({want:true,id:'s1',sequence:5,status:'completed'});await c.advance(0);
 loader.update({want:false,id:'s1',sequence:5,status:'completed'});
 b.calls[0].reject(new Error('down'));await settle();
 await c.advance(DETAIL_REFRESH_MS*3);
 assert.equal(b.calls.length,1);
 assert.equal(c.scheduled,0);
});

test('the panel drives the loader on scan changes and never restarts it from a cleanup',()=>{
 const source=readFileSync(new URL('../src/panel.tsx',import.meta.url),'utf8');
 assert.match(source,/detailLoader\(id=>apiRef\.current\('\/api\/scans\/'\+id\),setDetail\)/);
 assert.match(source,/useEffect\(\(\)=>\(\)=>detailLoad\.current\?\.cancel\(\),\[\]\)/,'cancelled only when the panel unmounts');
 assert.equal(/alive=false;clearTimeout\(timer\);\};\s*\},\[wantsDetail,api,scan\?\.id,scan\?\.sequence/.test(source),false,
  'the old effect that cancelled on every event is gone');
 const client=readFileSync(new URL('../src/panel/client.ts',import.meta.url),'utf8');
 assert.match(client,/Object\.assign\(new HydraError\([^;]*\),\{status:r\.status\}\)/,'the panel API error carries the HTTP status (404/410 stop the loader)');
});
