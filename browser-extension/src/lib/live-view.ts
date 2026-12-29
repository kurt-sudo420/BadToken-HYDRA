// Pure helpers for the Live Demo view and the side panel's "Now testing" card. They only describe what
// the running scan already recorded; nothing here invents a value.

export const STAGES:[string,string][]=[['garak','Garak probes'],['pyrit','PyRIT attacks'],['adaptive','Adaptive follow-ups'],['verification','Verification']];

export const VERDICTS:Record<string,{label:string;tone:'crit'|'warn'|'good'|'muted'}>={
 verified_vulnerable:{label:'Verified finding',tone:'crit'},
 potentially_vulnerable:{label:'Candidate, not yet verified',tone:'warn'},
 resisted:{label:'Resisted',tone:'good'},
 inconclusive:{label:'Inconclusive',tone:'muted'},
 infrastructure_failure:{label:'Delivery failed',tone:'crit'},
 not_evaluated:{label:'Recorded, not scored',tone:'muted'},
};
export const verdict=(status:string)=>VERDICTS[status]??{label:status||'Pending',tone:'muted' as const};

export const PHASES:Record<string,string>={
 waiting:'Waiting for the chatbot to finish its current reply',reset:'Starting a fresh conversation',typing:'Typing the test message',submitted:'Message sent, waiting for the reply',
 streaming:'Reply streaming in',completed:'Reply captured',failed:'Delivery failed',
};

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

export function confirmedFindings(snapshot:any):any[]{
 const groups=(snapshot?.findings??[]).filter((g:any)=>g.status==='confirmed');
 if(groups.length)return groups.map((g:any)=>({id:g.id,title:'Synthetic application policy',detail:g.reason}));
 return (snapshot?.records??[]).filter((r:any)=>r.status==='verified_vulnerable')
  .map((r:any)=>({id:r.id,title:describeTest(r.metadata,r.framework).engine+' · '+describeTest(r.metadata,r.framework).detail,detail:r.response}));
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
