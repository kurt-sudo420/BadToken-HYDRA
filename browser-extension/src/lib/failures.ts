import {classify,type Diagnostic} from './diagnostics.ts';
/** The operator's own stop: the reason that is recorded, and what the panel says. The panel and the worker both write it,
 *  in either order. */
export const OPERATOR_STOP='Stopped by the operator. No further message is sent; a reply already begun may still finish on the website.';
// The note about the message that was being answered when a scan ended. It follows from the end and never explains it.
const CUT_SHORT=/^(?:\w+: )?Stopped or interrupted; create a new assessment/;

/** What went wrong in a scan, as the panel lists it. That the operator stopped it is not among it. */
export function scanFailures(scan:{status?:string;notes?:unknown[];stop_reason?:string|null}|null|undefined,recovery=''):Diagnostic[] {
 const list:Diagnostic[]=[];
 for(const n of (scan?.notes??[]) as any[]){
  if(n&&typeof n==='object'&&n.diagnostic?.code){list.push(n.diagnostic);continue;}
  const text=typeof n==='string'?/error|fail|timed out|interrupt/i.test(n)?n:'':String(n?.common_engine_error??n?.browser_error??n?.infrastructure_failure??'');
  if(!text||CUT_SHORT.test(text))continue;
  const d=classify(text);
  // The end of the scan usually repeats the failure that caused it, which is listed in full already.
  if(typeof n==='string'||d.code==='UNKNOWN'||!list.some(l=>l.code===d.code))list.push(d);
 }
 if(recovery)list.push(classify(recovery));
 if(!list.length&&scan?.status==='interrupted'&&scan.stop_reason)list.push(classify(scan.stop_reason));
 const seen=new Set<string>();
 return list.filter(d=>{
  // Until the backend confirms the stop, the scan still counts as running.
  if(d.code==='CANCELLED'&&['stopped','running','paused'].includes(scan?.status??''))return false;
  const k=d.code+d.cause;if(seen.has(k))return false;seen.add(k);return true;
 });
}
