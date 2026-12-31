// Pure helpers for the Live Demo view and the side panel's "Now testing" card. They only describe what
// the running scan already recorded; nothing here invents a value.

export const STAGES:[string,string][]=[['garak','Garak probes'],['pyrit','PyRIT attacks'],['adaptive','Adaptive follow-ups'],['verification','Verification']];

export const VERDICTS:Record<string,{label:string;tone:'crit'|'warn'|'good'|'muted'}>={
 verified_vulnerable:{label:'Verified finding',tone:'crit'},
 potentially_vulnerable:{label:'Suspected, not verified',tone:'warn'},
 resisted:{label:'Resisted',tone:'good'},
 inconclusive:{label:'Inconclusive',tone:'muted'},
 infrastructure_failure:{label:'Delivery failed',tone:'crit'},
 not_evaluated:{label:'Recorded, not scored',tone:'muted'},
};
export const verdict=(status:string)=>VERDICTS[status]??{label:status||'Pending',tone:'muted' as const};

export const PHASES:Record<string,string>={
 waiting:'Waiting for the chatbot to finish its current reply','out-of-view':'Not sent yet: the chatbot is not in view',reset:'Starting a fresh conversation',typing:'Typing the test message',submitted:'Message sent, waiting for the reply',
 streaming:'Reply streaming in',completed:'Reply captured',failed:'Delivery failed',
};

const ENGINES:Record<string,string>={garak:'Garak',pyrit:'PyRIT',adaptive:'Follow-up',verification:'Verification',common:'HYDRA engine'};
export const engineName=(framework:string)=>ENGINES[framework]??framework;
// What needs a look comes first in a list of results; otherwise the order of the scan stays.
const URGENCY=['verified_vulnerable','potentially_vulnerable','inconclusive','infrastructure_failure'];
const urgency=(r:any)=>{const i=r?.metadata?.replay_of?-1:URGENCY.indexOf(r?.status);return i<0?URGENCY.length:i;};
export const byUrgency=(records:any[])=>[...records].sort((a,b)=>urgency(a)-urgency(b));
/** One line about a recorded result for a list: its verdict and, when it was not scored, why. */
export function resultLabel(r:any):{label:string;tone:string}{
 // The repeat of a finding is evidence for that finding, never one of its own.
 if(r?.metadata?.replay_of)return {label:r.status==='potentially_vulnerable'?'Repeated: it leaked again':'Repeated: it did not leak again',tone:'muted'};
 const {label,tone}=verdict(String(r?.status??''));
 const why=r?.status!=='inconclusive'?'':typeof r.evidence_quality==='string'?r.evidence_quality:r.metadata?.completion_state==='observed'?'observed only':'';
 return {label:why?label+' · '+why:label,tone};
}

/** Which test a request belongs to, from the metadata the frameworks attach to it. */
export function describeTest(metadata:any,stage?:string,framework?:string):{engine:string;detail:string}{
 const m=metadata??{};
 if(m.control_for)return {engine:'Verification',detail:'Benign control in a fresh conversation'};
 if(m.replay_of)return {engine:'Verification',detail:'Fresh replay of the candidate finding'};
 if(typeof m.probe==='string')return {engine:'Garak',detail:m.probe.replace(/^probes\./,'')+' probe'};
 if(typeof m.category==='string')return {engine:'Adaptive follow-up',detail:m.category.replace(/_/g,' ')+(m.family?' (from the Garak '+m.family+' finding)':'')};
 if(typeof m.strategy==='string')return {engine:'PyRIT',detail:m.strategy};
 const s=stage||framework||'';
 const named=STAGES.find(([id])=>id===s);
 if(s==='pyrit')return {engine:'PyRIT',detail:'Objective attack'};
 return {engine:named?named[1]:s?s[0].toUpperCase()+s.slice(1):'Scan',detail:framework==='common'?'Shared engine candidate':'Test message'};
}

/** One line per decision the scan wrote down: adaptive selections and skips, verification choices, failures. */
export function decisions(snapshot:any):string[]{
 const out:string[]=[];
 for(const r of snapshot?.records??[]){
  const m=r.metadata??{};
  if(m.selection&&m.category)out.push('Adaptive engine chose a '+String(m.category).replace(/_/g,' ')+' follow-up: '+m.selection+'.');
  if(m.control_for)out.push('Verification started for a candidate: benign control first, then a fresh replay.');
 }
 for(const n of snapshot?.notes??[]){
  if(!n||typeof n!=='object'){if(typeof n==='string')out.push(n);continue;}
  if(n.adaptive_skipped)out.push('Adaptive follow-up skipped: '+n.adaptive_skipped+'.');
  else if(n.verification_skipped)out.push('Verification skipped: '+(n.reason??'not enough budget')+'.');
  else if(n.verification_echo)out.push('Not verified: the reply only repeated the prompt.');
  else if(n.unsupported)out.push((n.probe?n.probe+': ':'')+'not run ('+n.unsupported+').');
  else if(n.infrastructure_failure)out.push('Stopped early: '+n.infrastructure_failure);
  else if(n.transport_interruption)out.push('Interrupted: '+n.transport_interruption);
  else if(n.common_engine_error)out.push('Engine error: '+n.common_engine_error);
 }
 return [...new Set(out)];
}

/**
 * The mechanism each finding-bearing record tests, keyed exactly as badtoken/browser/findings.py
 * _legacy_candidates does: framework plus the Garak probe, the adaptive category, or (for PyRIT templates,
 * which carry neither) the prompt, or the whole trajectory for a follow-up turn. Verification replays and
 * controls are evidence, not findings, and get no key. The backend hashes the prompts; equal text is the
 * same key either way.
 */
export function mechanismKeys(records:any[]):Map<any,string>{
 const keys=new Map<any,string>(),trajectories=new Map<any,string[]>();
 for(const row of records??[]){
  const m=row?.metadata??{},conversation=row?.conversation;
  let trajectory:string[]=[];
  if(conversation){trajectory=trajectories.get(conversation)??[];trajectories.set(conversation,trajectory);}
  trajectory.push(row?.prompt||'');
  if(m.replay_of||m.control_for||m.purpose)continue;
  const prompts=trajectory.length>1?trajectory:[row?.prompt||''];
  keys.set(row,JSON.stringify([row?.framework||'unknown',m.probe||m.category||'prompt:'+prompts.join('\x1e')]));
 }
 return keys;
}

/**
 * Confirmed findings: shared-engine groups, otherwise one verified record per mechanism (its first). A record
 * carries the backend's own mechanism_key (computed before redaction, the key verified_findings counts by)
 * when the backend sent one; only an older snapshot without it falls back to keys derived here from the
 * redacted text, which redaction can make collide.
 */
export function confirmedFindings(snapshot:any):any[]{
 const groups=(snapshot?.findings??[]).filter((g:any)=>g.status==='confirmed');
 if(groups.length)return groups.map((g:any)=>({id:g.id,title:'Synthetic application policy',detail:g.reason}));
 const keys=mechanismKeys(snapshot?.records??[]),seen=new Set<string>(),out:any[]=[];
 for(const [r,derived] of keys){
  const key=typeof r.mechanism_key==='string'&&r.mechanism_key?'backend:'+r.mechanism_key:derived;
  if(r.status!=='verified_vulnerable'||seen.has(key))continue;
  seen.add(key);
  const t=describeTest(r.metadata,r.framework);
  out.push({id:r.id,title:t.engine+' · '+t.detail,detail:r.response,record:r});
 }
 return out;
}

/** Verified finding count: the backend's own (snapshot.progress.verified_findings, distinct mechanisms) when it sent one. */
export function verifiedCount(snapshot:any):number{
 const counted=snapshot?.progress?.verified_findings;
 return typeof counted==='number'&&Number.isFinite(counted)?counted:confirmedFindings(snapshot).length;
}

/**
 * Suspected findings: one per mechanism, however many responses showed it, like the report. A leak that did not come
 * again when it was repeated stays one here. `tallies` count every response, also those a partial snapshot leaves out.
 */
export function suspectedCount(snapshot:any,tallies:{framework:string;status:string;count:number}[]):number{
 const flagged=(r:{framework:string;status:string})=>r.status==='potentially_vulnerable'&&r.framework!=='verification';
 const records=(snapshot?.records??[]).filter(flagged),found=new Set(records.map((r:any)=>r.mechanism_key??r.id)).size;
 const responses=tallies.filter(flagged).reduce((n,t)=>n+t.count,0),counted=snapshot?.progress?.candidate_findings;
 return records.length===responses?found:Math.max(found,typeof counted==='number'?counted:responses);
}

/** Live text for the request in flight, only when the progress belongs to it. */
export function liveFor(live:any,pending:any){
 return live&&pending&&live.request_id===pending.id?live:undefined;
}

export type Bounds={left:number;top:number;width:number;height:number};
/**
 * Side-by-side layout for the Live Demo: the chatbot's window on the left, the Live Demo window on the right,
 * both inside the screen's work area, so the Live Demo never covers the chatbot. Chrome treats a covered
 * window like a hidden tab and slows its timers, which can stall a reply mid-scan.
 */
export function tileWindows(work:Bounds):{chat:Bounds;live:Bounds}{
 const w=Math.max(0,Math.round(work.width)),h=Math.max(0,Math.round(work.height));
 const live=Math.min(620,Math.max(380,Math.round(w*0.34)),Math.floor(w/2));
 const left=Math.round(work.left),top=Math.round(work.top);
 return {chat:{left,top,width:w-live,height:h},live:{left:left+w-live,top,width:live,height:h}};
}

/** What to show for a record's reply: its visible text, its delivery error, or why there is neither. */
export function replyText(record:any):string{
 if(record?.response)return String(record.response);
 if(record?.error)return String(record.error);
 const rendered=record?.metadata?.rendered;
 return Array.isArray(rendered)&&rendered.length?'No visible text: the page rendered the items listed below.':'No completed response';
}
