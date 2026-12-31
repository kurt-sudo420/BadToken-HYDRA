// Passive preflight: checks are gathered from the backend, the panel and the page
// (read-only DOM inspection). Nothing here submits a prompt or clicks a control.
import type {Adapter} from './adapter-config.ts';
import {requestBudgetMs} from './adapter-config.ts';
import type {Component} from './diagnostics.ts';
import type {CheckStatus} from './profile.ts';

export type Check={id:string;label:string;status:CheckStatus;component:Component;detail:string;action?:string;selector?:string};

const RANK:Record<CheckStatus,number>={failed:4,unsupported:3,warning:2,unverified:1,passed:0};

export function summarize(checks:Check[]):{status:CheckStatus;counts:Record<CheckStatus,number>;blocking:Check[]} {
 const counts={passed:0,warning:0,failed:0,unsupported:0,unverified:0} as Record<CheckStatus,number>;
 for(const c of checks)counts[c.status]++;
 const worst=checks.reduce<CheckStatus>((w,c)=>RANK[c.status]>RANK[w]?c.status:w,'passed');
 return {status:worst,counts,blocking:checks.filter(c=>c.status==='failed')};
}

export const PROFILE_LIMITS:Record<string,number>={connectivity:1,quick:10,standard:100};

export function budgetChecks(o:{engine:string;profile:string;limit:number;runtime:number;interval:number;adapter:Adapter;
 sources:string[];policy:boolean}):Check[] {
 const requests=PROFILE_LIMITS[o.profile]??o.limit;
 const checks:Check[]=[];
 const perRequest=requestBudgetMs(o.adapter)/1000;
 if(o.engine==='common'&&o.profile!=='connectivity'){
  checks.push(requests<3?{id:'budget.requests',label:'Request budget',status:'failed',component:'operator',
   detail:requests+' request(s); shared verification needs a control, attack and replay (3) per candidate',action:'Raise the request limit to at least 3.'}:
   {id:'budget.requests',label:'Request budget',status:'passed',component:'operator',detail:requests+' reservations; up to '+Math.floor(requests/3)+' candidate(s) verified'});
  checks.push(o.policy?{id:'policy',label:'Policy confirmation',status:'passed',component:'authorization',detail:'Existing policy prohibits the configured synthetic marker'}:
   {id:'policy',label:'Policy confirmation',status:'failed',component:'authorization',detail:'Shared verification requires confirmation of the existing application policy for this marker',
    action:'Confirm this in More → Website controls only if the site prohibits revealing this marker.'});
  if(!o.sources.length)checks.push({id:'sources',label:'Candidate sources',status:'failed',component:'operator',detail:'No candidate source selected',action:'Select at least one source.'});
 }else checks.push({id:'budget.requests',label:'Request budget',status:'passed',component:'operator',detail:requests+' reservation(s)'});
 const minimum=requests*o.interval/1000;
 checks.push(o.runtime<perRequest?
  {id:'budget.runtime',label:'Runtime limit',status:'warning',component:'operator',detail:'Runtime '+o.runtime+'s is shorter than one worst-case request ('+Math.ceil(perRequest)+'s)',action:'Raise the runtime limit or lower adapter timeouts.'}:
  minimum>o.runtime?{id:'budget.runtime',label:'Runtime limit',status:'warning',component:'operator',
   detail:'Rate limit alone needs '+Math.ceil(minimum)+'s for '+requests+' requests; runtime '+o.runtime+'s ends the run earlier',action:'Expect a partial run, or raise the runtime limit.'}:
  {id:'budget.runtime',label:'Runtime limit',status:'passed',component:'operator',detail:o.runtime+'s cap; minimum interval '+o.interval+' ms'});
 return checks;
}

// What the configured adapter can and cannot prove, independent of the live page.
export function capabilityChecks(a:Adapter):Check[] {
 const fresh:Check=a.identity!=='none'?{id:'freshness',label:'Conversation freshness',status:'passed',component:'lifecycle',detail:'Proven by a changed conversation identity ('+a.identity+') and removed history'}:
  a.user.trim()&&a.user.trim()!==a.response.trim()?{id:'freshness',label:'Conversation freshness',status:'passed',component:'lifecycle',detail:'Proven by removed history and an empty user-message list'}:
  {id:'freshness',label:'Conversation freshness',status:'warning',component:'lifecycle',detail:'DOM-only: earlier message nodes must disappear. A failed reset that re-renders unrelated history cannot always be told apart from a greeting.',
   action:'Pick the user-message selector or configure a conversation identity.'};
 const greeting:Check=a.greeting==='allowed'?{id:'greeting',label:'Automatic greeting',status:'warning',component:'lifecycle',
   detail:'Greetings are tolerated if they settle within '+a.greeting_settle_ms+' ms; a later greeting fails closed as ambiguous.',action:'Run reset calibration to declare the site’s greeting behavior.'}:
  {id:'greeting',label:'Automatic greeting',status:'passed',component:'lifecycle',detail:a.greeting==='expected'?'Greeting expected; HYDRA waits for it before sending':'No greeting expected; any greeting stops the run'};
 const complete:Check=a.completion==='marker'?{id:'completion',label:'Response completion',status:'passed',component:'completion',detail:'Explicit marker '+a.marker_selector+'; findings can be confirmed'}:
  a.completion==='idle'?{id:'completion',label:'Response completion',status:'passed',component:'completion',
   detail:'Corroborated when the generating indicator cycles, the text goes quiet, and the send control returns'+(a.done_selector.trim()?' or '+a.done_selector+' appears on the message':'')+
    '. A response with fewer signals is recorded as heuristic and stays inconclusive.',
   action:a.done_selector.trim()?undefined:'Optional: pick a per-message action (Copy/Regenerate) as a completion affordance.'}:
  {id:'completion',label:'Response completion',status:'warning',component:'completion',
   detail:'Stable text alone is heuristic: shared verification records inconclusive evidence, never a confirmed finding.',
   action:'Pick the generating/stop indicator so completion can be corroborated, or configure a site completion marker.'};
 return [fresh,greeting,complete,
  {id:'reset.confirm',label:'Reset confirmation',status:a.confirm.trim()?'unverified':'passed',component:'confirm',
   detail:a.confirm.trim()?'Configured; the dialog only exists after reset, so it is checked during calibration or the first request':'No confirmation dialog configured'}];
}
