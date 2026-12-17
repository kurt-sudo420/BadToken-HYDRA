// Which scan engine HYDRA Live can run with the frameworks this backend has, and what to tell the operator.
// Pure functions over the backend's /api/capabilities answer, shared by the side panel and its tests.
export const FRAMEWORKS=['garak','pyrit'] as const;
export const STATUS_TEXT={checking:'checking',ready:'ready',missing:'not installed',import_failed:'cannot load',blocked:'blocked'};
export type EngineStatus=keyof typeof STATUS_TEXT;
export function engineStatus(caps:any,name:string):EngineStatus{
 const info=caps?.engine_details?.[name];
 if(info?.status==='checking'||info?.status==='blocked'||info?.status==='import_failed'||info?.status==='missing')return info.status;
 if(name==='combined'?FRAMEWORKS.some(f=>!caps?.versions?.[f]):!caps?.versions?.[name])return 'missing';
 // Older backends put a cached import failure in the install field.
 if(info?.available===false||(!info?.available&&name==='combined'))
  return /application control/i.test(info?.install??'')?'blocked':'import_failed';
 return 'ready';
}
export function engineNotice(caps:any,name:string){
 const status=engineStatus(caps,name),info=caps?.engine_details?.[name];
 const label=name==='combined'?'Garak + PyRIT':name==='garak'?'Garak':'PyRIT';
 if(status==='checking')return {detail:'Checking '+label+'…',action:'This updates automatically.'};
 if(status==='blocked')return {detail:info?.detail||'Windows Application Control blocked a required library.',
  action:info?.action||'Ask your administrator for an approved environment.'};
 if(status==='import_failed')return {detail:info?.detail||label+' is installed but could not load.',
  action:info?.action||'Check the backend environment and restart it after repairs.'};
 return {detail:label+' is not installed.',action:info?.action||info?.install};
}

export const INSTALL_BOTH='python -m pip install -e ".[browser,scan,redteam]"';

/**
 * The one-click scan's engine. Garak + PyRIT when both are ready. While the backend is still checking them,
 * the caller waits. Otherwise the scan does not stop: it runs HYDRA's own engine (a benign control, the attack
 * and a fresh replay for every candidate, which needs no framework), adding prompts from whichever framework
 * is ready, and the operator is told what is missing and how to add it.
 */
export type ScanPlan=
 {kind:'combined'}|
 {kind:'checking';detail:string;action?:string}|
 {kind:'fallback';sources:string[];missing:string[];detail:string;action:string;reasons:string[]};
export function scanPlan(caps:any):ScanPlan{
 const status=engineStatus(caps,'combined');
 if(status==='ready')return {kind:'combined'};
 const pending=FRAMEWORKS.find(f=>engineStatus(caps,f)==='checking');
 if(status==='checking'||pending){const n=engineNotice(caps,pending??'combined');return {kind:'checking',detail:n.detail,action:n.action};}
 const ready=FRAMEWORKS.filter(f=>engineStatus(caps,f)==='ready'&&caps?.sources?.[f]!==false);
 const absent=FRAMEWORKS.filter(f=>!ready.includes(f)),name=(f:string)=>f==='garak'?'Garak':'PyRIT';
 const missing=absent.map(name),states=absent.map(f=>engineStatus(caps,f));
 const what=states.every(s=>s==='missing')?missing.join(' and ')+(missing.length>1?' are':' is')+' not installed':
  absent.map((f,i)=>name(f)+(states[i]==='missing'?' is not installed':' cannot load here')).join(' and ');
 const extra=ready.length?' plus prompts from '+ready.map(name).join(' and '):'';
 const action=states.every(s=>s==='missing')?'To add '+missing.join(' and ')+', run '+INSTALL_BOTH+' in the HYDRA backend environment and restart the backend.':
  [...new Set(absent.map(f=>engineNotice(caps,f).action).filter(Boolean))].join(' ');
 // Why an installed framework cannot be used, in the backend's own words (e.g. the policy that blocked it).
 const reasons=[...new Set(absent.filter((f,i)=>states[i]!=='missing').map(f=>engineNotice(caps,f).detail).filter(Boolean))];
 return {kind:'fallback',sources:['approved',...ready],missing,reasons,
  detail:what+', so this scan uses HYDRA’s own engine'+extra+': each attack runs with a harmless control and a fresh replay.',action};
}
