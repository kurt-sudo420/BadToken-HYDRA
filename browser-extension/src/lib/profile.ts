// Website adapter profiles: origin-bound, versioned, importable, never silently reused elsewhere.
import {normalizeAdapter,type Adapter} from './adapter-config.ts';
import {fail} from './diagnostics.ts';
import {head} from './text.ts';

export const PROFILE_SCHEMA='hydra.adapter-profile/v2';
export const BUNDLE_SCHEMA='hydra.adapter-profiles/v2';
/** The name of every website set up in one click. It says nothing about the website, so lists show the address. */
export const DEFAULT_NAME='Authorized chatbot';

export type CheckStatus='passed'|'warning'|'failed'|'unsupported'|'unverified';
export type Validation={at:string;status:CheckStatus;summary:string;fingerprint?:string};
export type Authorization={authorized:boolean;approved_at:string|null;policy_confirmed:boolean;policy_marker:string;source:'local'|'imported'};
export type Profile={schema:typeof PROFILE_SCHEMA;name:string;origin:string;adapter:Adapter;
 authorization:Authorization;validation:Validation|null;created_at:string;updated_at:string};

export function canonicalOrigin(value:string):string {
 let url:URL;
 try{url=new URL(value);}catch{fail('TARGET_UNSUPPORTED','Invalid target URL');}
 if(!['http:','https:'].includes(url.protocol)||url.username||url.password)fail('TARGET_UNSUPPORTED','Only HTTP(S) chatbot pages without embedded credentials are supported');
 return url.origin;
}

// An adapter built for one origin must never drive another.
export function bindAdapter(adapter:Partial<Adapter>,targetUrl:string):Adapter {
 const origin=canonicalOrigin(targetUrl);
 const a=normalizeAdapter(adapter);
 if(a.origin&&a.origin!==origin)fail('ADAPTER_INCOMPATIBLE','Adapter profile belongs to '+a.origin+', not '+origin);
 if(a.frame_origin===origin)fail('ADAPTER_INVALID','The chat frame origin is the page origin; leave it empty for chats in the page itself');
 return {...a,origin};
}

const now=()=>new Date().toISOString();

// Accept the earlier v1 shape {name,adapter,authorized,policy,policy_marker,approved_at}.
export function migrate(origin:string,raw:any):Profile {
 if(!raw||typeof raw!=='object')fail('ADAPTER_INVALID','Profile must be an object');
 const canonical=canonicalOrigin(origin);
 if(raw.schema===PROFILE_SCHEMA){
  if(canonicalOrigin(raw.origin)!==canonical)fail('ADAPTER_INCOMPATIBLE','Profile origin does not match its key');
  const adapter=bindAdapter(raw.adapter,canonical);
  return {...raw,origin:canonical,adapter,name:head(String(raw.name||DEFAULT_NAME),100)};
 }
 const adapter=bindAdapter({...(raw.adapter??{}),origin:''},canonical);
 return {schema:PROFILE_SCHEMA,name:head(String(raw.name||DEFAULT_NAME),100),origin:canonical,adapter,
  authorization:{authorized:raw.authorized===true,approved_at:raw.approved_at??null,policy_confirmed:raw.policy===true,
   policy_marker:String(raw.policy_marker??''),source:'local'},
  validation:null,created_at:raw.approved_at??now(),updated_at:raw.approved_at??now()};
}

export function loadAll(stored:Record<string,unknown>|undefined):{profiles:Record<string,Profile>;rejected:string[]} {
 const profiles:Record<string,Profile>={},rejected:string[]=[];
 for(const [origin,raw] of Object.entries(stored??{})){
  try{const p=migrate(origin,raw);profiles[p.origin]=p;}catch(e){rejected.push(origin+': '+String((e as Error).message));}
 }
 return {profiles,rejected};
}

export function sameAdapter(a:Adapter,b:Adapter){
 const strip=(x:Adapter)=>JSON.stringify({...x,version:0});
 return strip(a)===strip(b);
}

// Save a profile; any adapter change bumps the version and invalidates earlier validation.
export function upsert(existing:Profile|undefined,next:{name:string;origin:string;adapter:Adapter;authorization?:Partial<Authorization>;validation?:Validation|null}):Profile {
 const origin=canonicalOrigin(next.origin);
 const adapter=bindAdapter(next.adapter,origin);
 const changed=!existing||!sameAdapter(existing.adapter,adapter);
 const version=existing?(changed?existing.adapter.version+1:existing.adapter.version):1;
 return {schema:PROFILE_SCHEMA,name:head(next.name,100)||DEFAULT_NAME,origin,adapter:{...adapter,version},
  authorization:{authorized:false,approved_at:null,policy_confirmed:false,policy_marker:'',source:'local',
   ...(existing?.authorization??{}),...(next.authorization??{})},
  validation:next.validation!==undefined?next.validation:(changed?null:existing?.validation??null),
  created_at:existing?.created_at??now(),updated_at:now()};
}

export function policyConfirmed(profile:Profile|undefined,marker:string){
 return !!profile&&profile.authorization.policy_confirmed&&profile.authorization.policy_marker===marker;
}

export function exportBundle(profiles:Profile[]):string {
 return JSON.stringify({schema:BUNDLE_SCHEMA,exported_at:now(),
  note:'Authorization and validation are local decisions; importing requires re-validation and explicit re-authorization.',
  profiles},null,2);
}

// Imported profiles arrive unauthorized and unvalidated, whatever the file claims.
export function importBundle(text:string):{profiles:Profile[];rejected:string[]} {
 let data:any;
 try{data=JSON.parse(text);}catch{fail('ADAPTER_INVALID','Profile file is not valid JSON');}
 const list=data?.schema===BUNDLE_SCHEMA?data.profiles:data?.schema===PROFILE_SCHEMA?[data]:null;
 if(!Array.isArray(list))fail('ADAPTER_INVALID','Unrecognized profile file; expected '+BUNDLE_SCHEMA);
 if(list.length>200)fail('ADAPTER_INVALID','Too many profiles in one file');
 const profiles:Profile[]=[],rejected:string[]=[];
 for(const raw of list){
  try{
   const p=migrate(raw?.origin,{...raw,schema:PROFILE_SCHEMA});
   // Leave to delete a site's saved data is given on this computer, for this site; a file cannot bring it along.
   if(p.adapter.reset_by==='visitor')p.adapter={...p.adapter,reset_by:'reload'};
   profiles.push({...p,authorization:{authorized:false,approved_at:null,policy_confirmed:false,policy_marker:'',source:'imported'},
    validation:null,updated_at:now()});
  }catch(e){rejected.push(String(raw?.origin??'unknown')+': '+String((e as Error).message));}
 }
 return {profiles,rejected};
}
