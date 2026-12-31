// The stored snapshot is bounded (lib/stored-snapshot.ts): its latest records serve Activity, but Results and
// Evidence list every record, so the panel fetches the full snapshot (GET /api/scans/{id}) from the backend.
// A running scan changes several times a second. The panel used to restart this fetch on every change, which
// discarded the in-flight request each time and, until the first answer landed, started another one at once.
// Here one request at a time is kept per scan: a change of sequence or status never cancels it (only a change
// of scan, or the panel closing, does), a new fetch waits for the pending one, and fetches for the same scan
// start at most every DETAIL_REFRESH_MS, whether the last one succeeded or not. A failed fetch with nothing newer
// to fetch is tried again, so detail missing at the end of a scan is not left out: at most DETAIL_MAX_RETRIES times
// in a row per scan id, after DETAIL_REFRESH_MS, then twice and four times that. A 404 or 410 (the scan was deleted
// or expired) stops fetching that scan at once, events included; a success starts the count again.
import {terminal} from './session.ts';

export const DETAIL_REFRESH_MS=10000;
export const DETAIL_MAX_RETRIES=3;
/** The backend says the scan is gone (deleted or expired): fetching it again cannot help. */
const goneStatus=(e:unknown)=>{const status=(e as {status?:unknown}|null)?.status;return status===404||status===410;};

/** What the panel shows now: whether it wants the full snapshot, and the scan's id, sequence and status. */
export interface DetailWanted{want:boolean;id?:string;sequence?:unknown;status?:string}
export interface DetailClock{now():number;setTimeout(fn:()=>void,ms:number):unknown;clearTimeout(handle:unknown):void}

const systemClock:DetailClock={now:()=>Date.now(),setTimeout:(fn,ms)=>setTimeout(fn,ms),clearTimeout:h=>clearTimeout(h as ReturnType<typeof setTimeout>)};
const keyOf=(s:DetailWanted)=>JSON.stringify([s.id??null,s.sequence??null,s.status??null]);

export function detailLoader(fetchDetail:(id:string)=>Promise<any>,onDetail:(full:any)=>void,clock:DetailClock=systemClock){
 let latest:DetailWanted|undefined;
 let pending:{id:string;key:string}|undefined;   // the one request in flight, for this scan id
 let started:{id:string;at:number}|undefined;    // when the last request for a scan started
 let received:{id:string;status:string}|undefined;
 let failures:{id:string;count:number}|undefined;   // failed fetches in a row for this scan id
 let gone:string|undefined;                          // a scan id the backend answered 404 or 410 for
 let timer:unknown;
 const clear=()=>{if(timer!==undefined){clock.clearTimeout(timer);timer=undefined;}};
 function start(){
  timer=undefined;
  const s=latest;
  if(!s?.want||!s.id||pending)return;
  const request={id:s.id,key:keyOf(s)};
  pending=request;started={id:s.id,at:clock.now()};
  let call:Promise<any>;
  try{call=Promise.resolve(fetchDetail(s.id));}catch(e){call=Promise.reject(e);}
  let failed=false,isGone=false;
  void call.then(full=>{
   if(pending!==request||full?.id!==request.id)return;
   received={id:request.id,status:String(full.status)};onDetail(full);
  },e=>{failed=true;isGone=goneStatus(e);}).finally(()=>{
   if(pending!==request)return;      // cancelled: a newer scan or a closed panel owns what happens next
   pending=undefined;
   if(isGone){gone=request.id;failures=undefined;return;}   // deleted or expired: never fetched again
   if(failed)failures={id:request.id,count:failures?.id===request.id?failures.count+1:1};
   else if(failures?.id===request.id)failures=undefined;
   // The scan moved on while this request was out: schedule the next one (still at most every DETAIL_REFRESH_MS).
   if(latest&&keyOf(latest)!==request.key)update(latest);
   // It failed and nothing new arrived (a scan that already ended sends no more changes): try again, at most
   // DETAIL_MAX_RETRIES failures in a row, after DETAIL_REFRESH_MS, 2x and 4x that, unless the answer is loaded
   // by then. update() drops the retry when a terminal scan's terminal detail is already shown; a later change or
   // cancel() clears this timer like any other.
   else if(failed&&failures&&failures.count<=DETAIL_MAX_RETRIES&&latest?.want&&latest.id===request.id){
    clear();
    timer=clock.setTimeout(()=>{timer=undefined;if(latest)update(latest);},DETAIL_REFRESH_MS*2**(failures.count-1));
   }
  });
 }
 /** Called on every change the panel sees. Never cancels the pending request unless the scan id changed. */
 function update(state:DetailWanted){
  latest=state;
  if(pending&&pending.id!==state.id)pending=undefined;   // another scan: its answer is no longer wanted
  clear();
  if(!state.want||!state.id||pending||state.id===gone)return;
  if(received?.id===state.id&&terminal(state.status)&&terminal(received.status))return;
  const wait=started?.id===state.id?Math.max(0,started.at+DETAIL_REFRESH_MS-clock.now()):0;
  timer=clock.setTimeout(start,wait);
 }
 /** The panel closed: drop the timer and any answer still on its way. */
 function cancel(){clear();pending=undefined;latest=undefined;failures=undefined;}
 return {update,cancel,get pending(){return pending?.id;}};
}
