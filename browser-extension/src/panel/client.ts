// Panel-side transport helpers: every failure becomes an actionable Diagnostic.
import {HydraError,classify,type Diagnostic} from '../lib/diagnostics.ts';
import {httpBase} from '../lib/connection.ts';
import {CONTRACT} from '../lib/presence.ts';

export class PanelError extends Error {
 diagnostic:Diagnostic;
 constructor(diagnostic:Diagnostic){super(diagnostic.cause);this.diagnostic=diagnostic;}
}

function detail(body:string){
 try{
  const data=JSON.parse(body);
  if(typeof data.detail==='string')return data.detail;
  if(Array.isArray(data.detail))return data.detail.map((d:any)=>String(d.msg??d).replace(/^Value error, /,'')).join('; ');
 }catch{/* not JSON */}
 return body.slice(0,700);
}

export function backend(port:number,token:string){
 return async function api(path:string,body?:unknown,timeout=15000){
  let r:Response;
  try{
   r=await fetch(httpBase(port)+path,{method:body===undefined?'GET':'POST',redirect:'error',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json','X-Hydra-Contract':CONTRACT},
    body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(timeout)});
  }catch{throw new HydraError('BACKEND_UNAVAILABLE','Backend unavailable at 127.0.0.1:'+port);}
  if(r.status===401)throw new HydraError('BACKEND_AUTH','Backend authentication failed (401): the pairing token was rejected');
  if(r.status===403)throw new HydraError('BACKEND_ORIGIN','Backend refused this extension (403): its ID is not registered');
  if(!r.ok){
   const text=detail(await r.text());
   const coded=classify(text);
   // The HTTP status rides along so callers can tell a gone resource (404/410) from a passing failure.
   throw Object.assign(new HydraError(coded.code==='UNKNOWN'?'BACKEND_REJECTED':coded.code,text),{status:r.status});
  }
  return r.json();
 };
}

// A chat embedded from another site is driven inside its frame: messages for that tab go to that frame only.
export type FrameRoute={frameId:number;origin:string};
const routes=new Map<number,FrameRoute>();
export function setFrameRoute(tab:number,route?:FrameRoute){if(route)routes.set(tab,route);else routes.delete(tab);}
export function frameRoute(tab:number){return routes.get(tab);}

// The setup takes several steps, and every step asks the page something. So this is the one place where Cancel ends it,
// whatever it is doing: nothing more is asked, the step that runs in the page stops, and its answer is not used.
let cancelled=false,asked:number|undefined;
export function resumePage(){cancelled=false;}
export async function cancelPage(){
 cancelled=true;
 if(asked!==undefined)await chrome.tabs.sendMessage(asked,{type:'cancel'}).catch(()=>{});
}
export const pageCancelled=()=>cancelled;
/** Throws once the operator cancelled. */
export function stillWanted(){if(cancelled)throw new HydraError('CANCELLED','The setup was cancelled. HYDRA sends nothing more.');}

// Message the content adapter; structured adapter errors are rethrown with their diagnostic.
export async function page<T=any>(tab:number,message:Record<string,unknown>):Promise<T> {
 stillWanted();asked=tab;
 let reply:any;
 const route=routes.get(tab);
 // Always one frame: a page can hold HYDRA's adapter both in itself and in its chat frame.
 try{reply=await chrome.tabs.sendMessage(tab,message,{frameId:route?.frameId??0});}
 catch{throw new HydraError('TARGET_CHANGED','The chatbot page is not reachable; reload it or detect the tab again');}
 stillWanted();
 if(reply&&typeof reply==='object'&&reply.error){
  throw new PanelError(reply.diagnostic??classify(String(reply.error)));
 }
 return reply as T;
}

export function diagnosticOf(error:unknown):Diagnostic {
 if(error instanceof HydraError||error instanceof PanelError)return error.diagnostic;
 return classify(String(error instanceof Error?error.message:error));
}
