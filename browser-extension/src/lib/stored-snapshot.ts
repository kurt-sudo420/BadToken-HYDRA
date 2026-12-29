// What the worker keeps in chrome.storage.session for the panel and the Live Demo. Session storage holds about
// 10 MB for the whole extension, and a long scan's full snapshot (every record with its prompt, reply and page
// metadata) plus an event log that repeated those records outgrew it: the write was refused, and every later
// socket message failed the same way. The stored copy is bounded: counts for the whole scan, the latest records
// and every finding-bearing record (up to a limit), long text clipped, and events without prompts or replies.
// The backend keeps everything; the panel fetches the full snapshot (GET /api/scans/{id}) for Results and Evidence.
import {head} from './text.ts';

export const STORED_RECORDS=50;          // latest records kept
export const STORED_FINDING_RECORDS=50;  // finding-bearing records kept besides those
export const STORED_NOTES=100;
export const STORED_GROUPS=50;           // shared-engine finding groups
export const STORED_TEXT=2000;           // UTF-16 units per string
export const STORED_ITEMS=20;            // items per nested list
export const STORED_ITEM_BYTES=16000;    // a record or group is clipped harder past this
// The newest records are what the Live Demo and Activity show in full (a Garak prompt can be several thousand
// characters): they keep more.
export const STORED_RECENT=10,STORED_RECENT_TEXT=8000,STORED_RECENT_BYTES=40000,STORED_NOTE_BYTES=4000;

const FINDING_STATUSES=new Set(['verified_vulnerable','potentially_vulnerable']);

type Cut={cut:boolean};
/** A JSON-like value with every string cut to `text` units (whole code points) and every list to `items`. */
export function clipValue(value:unknown,text=STORED_TEXT,items=STORED_ITEMS,depth=0,cut:Cut={cut:false}):unknown{
 if(typeof value==='string'){if(value.length<=text)return value;cut.cut=true;return head(value,text)+'… [clipped]';}
 if(value===null||typeof value!=='object')return value;
 if(depth>=10){cut.cut=true;return '[omitted]';}
 if(Array.isArray(value)){
  const kept=value.slice(0,items).map(v=>clipValue(v,text,items,depth+1,cut));
  if(value.length>items)cut.cut=true;
  return value.length>items?[...kept,'['+(value.length-items)+' more omitted]']:kept;
 }
 const out:Record<string,unknown>={};
 for(const [k,v] of Object.entries(value as Record<string,unknown>))out[k]=clipValue(v,text,items,depth+1,cut);
 return out;
}

const size=(value:unknown)=>JSON.stringify(value)?.length??0;

/**
 * One item clipped to fit `bytes`: normal clipping; then, past `bytes`, its nested parts (page metadata, a
 * framework's native attempt) clipped hard while its own text (a record's prompt and response) keeps `text`;
 * then everything clipped hard.
 */
export function clipItem(value:unknown,cut:Cut={cut:false},text=STORED_TEXT,bytes=STORED_ITEM_BYTES):unknown{
 let clipped=clipValue(value,text,STORED_ITEMS,0,cut);
 if(size(clipped)>bytes&&value&&typeof value==='object'&&!Array.isArray(value)){
  const out:Record<string,unknown>={};
  for(const [k,v] of Object.entries(value as Record<string,unknown>))out[k]=typeof v==='string'?clipValue(v,text,STORED_ITEMS,0,cut):clipValue(v,300,5,1,cut);
  clipped=out;
 }
 if(size(clipped)>bytes)clipped=clipValue(value,300,5,0,cut);
 if(size(clipped)>bytes)clipped=clipValue(value,80,3,4,cut);
 return clipped;
}

export type RecordSummary={total:number;stored:number;partial:boolean;
 counts:Record<string,Record<string,number>>;completion:'explicit'|'corroborated'|'mixed'|'none'};

/** Counts over every record of the scan, so a view of the stored records can still show whole-scan totals. */
export function summarize(records:any[]):Omit<RecordSummary,'stored'|'partial'>{
 const counts:Record<string,Record<string,number>>={};
 let explicit=true,corroborated=true;
 for(const r of records){
  const framework=String(r?.framework??'unknown'),status=String(r?.status??'');
  const row=counts[framework]??(counts[framework]={});
  row[status]=(row[status]??0)+1;
  const completion=r?.error?undefined:r?.metadata?.completion;
  if(completion!=='explicit-dom-marker')explicit=false;
  if(completion!=='corroborated-interface-signals')corroborated=false;
 }
 return {total:records.length,counts,completion:!records.length?'none':explicit?'explicit':corroborated?'corroborated':'mixed'};
}

/** The bounded copy of a backend snapshot that goes to session storage. */
export function storedSnapshot(snapshot:any):any{
 if(!snapshot||typeof snapshot!=='object')return snapshot;
 const records:any[]=Array.isArray(snapshot.records)?snapshot.records:[];
 // The latest records, then finding-bearing ones (verified first) up to their own limit, in scan order.
 const keep=new Set(records.slice(-STORED_RECORDS));
 const bearing=[...records.filter(r=>r?.status==='verified_vulnerable'),...records.filter(r=>FINDING_STATUSES.has(r?.status)&&r?.status!=='verified_vulnerable')];
 for(const r of bearing.filter(r=>!keep.has(r)).slice(0,STORED_FINDING_RECORDS))keep.add(r);
 const cut={cut:false},recent=new Set(records.slice(-STORED_RECENT));
 const kept=records.filter(r=>keep.has(r)).map(r=>recent.has(r)?clipItem(r,cut,STORED_RECENT_TEXT,STORED_RECENT_BYTES):clipItem(r,cut));
 const notes:any[]=Array.isArray(snapshot.notes)?snapshot.notes:[];
 const groups:any[]=Array.isArray(snapshot.findings)?snapshot.findings:[];
 const out:any={...snapshot,records:kept,
  notes:notes.slice(-STORED_NOTES).map(n=>clipItem(n,cut,STORED_TEXT,STORED_NOTE_BYTES)),
  findings:groups.slice(0,STORED_GROUPS).map(g=>clipItem(g,cut)),
  pending:snapshot.pending?clipItem(snapshot.pending,{cut:false},STORED_RECENT_TEXT,STORED_RECENT_BYTES):snapshot.pending,
  assessment:snapshot.assessment?clipItem(snapshot.assessment,cut):snapshot.assessment};
 // Partial: something the backend holds is missing or shortened here, so a view that lists everything fetches it.
 out.record_summary={...summarize(records),stored:kept.length,
  partial:kept.length<records.length||notes.length>STORED_NOTES||groups.length>STORED_GROUPS||cut.cut};
 return out;
}

// Event fields that hold no prompt or reply: identifiers, kinds, statuses and counts.
const EVENT_FIELDS=['sequence','time','kind','stage','request_id','finding_id','decision','completed'];
const RECORD_FIELDS=['id','status','framework','conversation','error'];

/** An execution-log event without prompts, replies or page metadata. */
export function storedEvent(event:any):any{
 if(!event||typeof event!=='object')return event;
 const out:Record<string,unknown>={};
 for(const k of EVENT_FIELDS)if(k in event)out[k]=typeof event[k]==='string'?head(event[k],200):event[k];
 for(const k of ['record','request']){
  const v=event[k];if(!v||typeof v!=='object')continue;
  const slim:Record<string,unknown>={};
  for(const f of RECORD_FIELDS)if(typeof v[f]==='string'||typeof v[f]==='number')slim[f]=typeof v[f]==='string'?head(v[f],200):v[f];
  out[k]=slim;
 }
 return out;
}

/** Whether the stored snapshot leaves records, notes or finding groups out (the backend has them all). */
export function isPartial(snapshot:any):boolean{return snapshot?.record_summary?.partial===true;}

/** Records in the whole scan: the stored summary's total when there is one, otherwise the records present. */
export function recordTotal(snapshot:any):number{
 const total=snapshot?.record_summary?.total;
 return typeof total==='number'&&Number.isFinite(total)?total:(snapshot?.records?.length??0);
}

/** How completion was established across the whole scan, from the summary or the records. */
export function completionOf(snapshot:any):RecordSummary['completion']{
 return snapshot?.record_summary?.completion??summarize(snapshot?.records??[]).completion;
}

/** Per-observation rows ({framework,status,count}) for whole-scan totals, from the summary or the records. */
export function observations(snapshot:any):{framework:string;status:string;count:number}[]{
 const counts=snapshot?.record_summary?.counts;
 if(counts&&typeof counts==='object')return Object.entries(counts as Record<string,Record<string,number>>)
  .flatMap(([framework,byStatus])=>Object.entries(byStatus??{}).map(([status,count])=>({framework,status,count:Number(count)||0})));
 return (snapshot?.records??[]).map((r:any)=>({framework:String(r?.framework??'unknown'),status:String(r?.status??''),count:1}));
}

/**
 * The snapshot a view shows: the stored one, with the records, notes and finding groups of a full snapshot of
 * the same scan fetched from the backend when there is one. Status, progress and pending stay the stored ones
 * (they are newer); stored records the fetched copy does not have yet are appended.
 */
export function withDetail(stored:any,full:any):any{
 if(!stored||!full||full.id!==stored.id||!Array.isArray(full.records))return stored;
 const ids=new Set(full.records.map((r:any)=>r?.id));
 const newer=(stored.records??[]).filter((r:any)=>!ids.has(r?.id));
 return {...stored,records:[...full.records,...newer],notes:full.notes??stored.notes,findings:full.findings??stored.findings,
  assessment:full.assessment??stored.assessment,record_summary:undefined};
}
