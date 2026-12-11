// Panel presence: while the side panel is open it tells the local backend that the extension is
// present, which contract it speaks, and which origins have saved setups. Selectors, tokens and
// conversation text are never sent. The worker reports separately while it delivers requests.
import type {Profile} from './profile.ts';

export const CONTRACT='hydra.browser/v3';
export const PRESENCE_INTERVAL_MS=15000;

export function profileSummaries(profiles:Record<string,Profile>){
 return Object.values(profiles).slice(0,200).map(p=>({origin:p.origin,
  saved_at:Date.parse(p.updated_at)/1000||null,completion:p.adapter.completion,greeting:p.adapter.greeting,identity:p.adapter.identity,
  validated:p.validation?p.validation.status==='passed':null}));
}

export function presenceBody(profiles:Record<string,Profile>,tabUrl?:string,boundScan?:string){
 let origin:string|null=null;
 try{origin=tabUrl?new URL(tabUrl).origin:null;}catch{origin=null;}
 return {surface:'panel',extension_version:chrome.runtime.getManifest?.().version??'',contract:CONTRACT,
  bound_scan:boundScan&&/^[a-f0-9]{32}$/.test(boundScan)?boundScan:null,tab_origin:origin,profiles:profileSummaries(profiles)};
}
