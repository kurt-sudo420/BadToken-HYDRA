// Scans configured in the HYDRA dashboard wait here until the operator starts them on the live tab.
// The dashboard never drives a page: the operator's click, the saved site setup and the usual
// validation in this panel are still required.
import React,{useEffect,useState} from 'react';

export type Handoff={id:string;status:string;origin:string;note:string;created_at:number;expires_at:number;
 config:{framework:string;profile:string;limit:number;max_runtime_seconds:number;application_name:string;completion_policy:string;
  policy_confirmed:boolean;scheduler:string;common_sources:string[];strategy:string}};

const PROFILE_LIMIT:Record<string,number>={connectivity:1,quick:10,standard:100};

export function HandoffList({api,origin,enabled,onStart}:{api:(path:string,body?:unknown)=>Promise<any>;origin:string;enabled:boolean;
 onStart:(h:Handoff)=>Promise<void>}){
 const [items,setItems]=useState<Handoff[]>([]),[note,setNote]=useState('');
 useEffect(()=>{
  if(!enabled||!origin){setItems([]);return;}
  let alive=true;
  const load=()=>api('/api/handoffs?origin='+encodeURIComponent(origin)).then(r=>{if(alive)setItems((r.handoffs??[]).filter((h:Handoff)=>h.status==='pending'));},()=>{});
  void load();const timer=setInterval(load,5000);
  return ()=>{alive=false;clearInterval(timer);};
 },[api,origin,enabled]);
 if(!items.length)return null;
 return <div className="notice handoff" role="region" aria-label="Dashboard-configured scans">
  <b>Scan configured in the HYDRA dashboard</b>
  {items.map(h=><div key={h.id} className="handoff-item">
   <p>{h.config.application_name} · {h.config.framework} · {h.config.profile} · {PROFILE_LIMIT[h.config.profile]??h.config.limit} requests · {h.config.max_runtime_seconds} s
    {h.note?<><br/><span className="muted">{h.note}</span></>:null}<br/>
    <small className="muted">For {h.origin}. Expires {new Date(h.expires_at*1000).toLocaleTimeString()}. Uses this site's saved, validated setup.</small></p>
   <button className="primary" onClick={()=>{setNote('');onStart(h).catch(e=>setNote(String(e?.message??e)));}}>Start on this tab</button>
   <button onClick={()=>api('/api/handoffs/'+h.id+'/cancel',{}).then(()=>setItems(items.filter(x=>x.id!==h.id)),()=>{})}>Dismiss</button>
  </div>)}
  {note&&<p className="muted">{note}</p>}
 </div>;
}
