// Serializable website adapter. Selectors are data, never executable code.
// Mirrors badtoken/browser/api.py::BrowserAdapter; keep the two in step.
import {fail} from './diagnostics.ts';

export type Completion='marker'|'idle'|'stable';
export type Greeting='none'|'expected'|'allowed';
export type Identity='none'|'url'|'attribute';
export type Submit='click'|'enter';
export type ResetBy='control'|'reload'|'visitor';
/** Whether a new conversation starts by loading the page again (as the same visitor, or as a new one). */
export const reloads=(a?:{reset_by?:string}|null)=>a?.reset_by==='reload'||a?.reset_by==='visitor';
export type Replies='added'|'replaced';
export type Drawing='unknown'|'frames'|'free';
export type Adapter={
 kind:'hydra'|'generic';
 origin:string;          // exact origin this adapter was built for ('' = unbound legacy adapter)
 version:number;         // profile revision, incremented on every saved edit
 input:string;send:string;response:string;reset:string;
 submit:Submit;          // how a typed prompt is sent: click the send control, or press Enter in the editor
 user:string;            // user-message selector (optional; strengthens freshness and delivery proof)
 busy:string;            // generating / stop indicator (optional)
 replies:Replies;        // each reply in a message of its own, or all in one area whose text is replaced (question and answer pages)
 drawing:Drawing;        // whether the site draws replies frame by frame (a hidden page gets no frames) or whenever it likes; measured by the setup
 frame:string;           // same-origin iframe hosting the chat (optional)
 frame_origin:string;    // origin of a cross-origin iframe hosting the chat ('' = the chat is in the page itself)
 reset_by:ResetBy;       // how a new conversation starts: click the reset control, reload the page (no such control), or reload it as a
                         // new visitor (the operator allowed HYDRA to delete what this site saved in this browser)
 launcher:string;        // control that opens a closed chat, clicked only while the chat is not open (optional)
 confirm:string;         // explicitly configured reset confirmation control (optional)
 container:string;       // conversation container (optional; scopes message queries)
 completion:Completion;
 marker_selector:string; // explicit completion marker, matched on or inside a response
 done_selector:string;   // optional per-message completion affordance (e.g. Copy/Regenerate actions)
 idle_ms:number;timeout_ms:number;
 reset_timeout_ms:number;greeting:Greeting;greeting_settle_ms:number;
 identity:Identity;identity_selector:string;identity_attribute:string;
};

export const SELECTOR_KEYS=['input','send','response','user','reset','launcher','confirm','busy','container','frame','identity_selector','marker_selector','done_selector'] as const;

export const DEFAULT_ADAPTER:Adapter={kind:'hydra',origin:'',version:1,
 input:'[data-hydra="input"]',send:'[data-hydra="send"]',response:'[data-hydra="response"]',reset:'[data-hydra="reset"]',submit:'click',
 user:'',busy:'',frame:'',frame_origin:'',reset_by:'control',launcher:'',replies:'added',drawing:'unknown',confirm:'',container:'',completion:'marker',marker_selector:'[data-complete="true"]',done_selector:'',
 idle_ms:2000,timeout_ms:80000,reset_timeout_ms:8000,greeting:'allowed',greeting_settle_ms:1200,
 identity:'none',identity_selector:'',identity_attribute:''};

export const LIMITS={idle_ms:[1000,10000],timeout_ms:[5000,300000],reset_timeout_ms:[1000,30000],greeting_settle_ms:[0,10000]} as const;

function range(name:keyof typeof LIMITS,value:number){
 const [low,high]=LIMITS[name];
 if(!Number.isFinite(value)||value<low||value>high)fail('ADAPTER_INVALID','Invalid timing: '+name+' must be between '+low+' and '+high);
}

export function normalizeAdapter(value?:Partial<Adapter>|null):Adapter {
 // Absent and undefined fields take their defaults (profiles saved before a field existed).
 const given=Object.fromEntries(Object.entries(value??{}).filter(([,v])=>v!==undefined));
 const a={...DEFAULT_ADAPTER,...given} as Adapter;
 for(const key of Object.keys(a))if(!(key in DEFAULT_ADAPTER))fail('ADAPTER_INVALID','Unknown adapter field: '+key);
 if(!['hydra','generic'].includes(a.kind)||!['marker','idle','stable'].includes(a.completion))fail('ADAPTER_INVALID','Unsupported adapter configuration');
 if(!['click','enter'].includes(a.submit))fail('ADAPTER_INVALID','Unsupported send method: '+String(a.submit));
 if(!['control','reload','visitor'].includes(a.reset_by))fail('ADAPTER_INVALID','Unsupported way to start a new conversation: '+String(a.reset_by));
 if(!['added','replaced'].includes(a.replies))fail('ADAPTER_INVALID','Unsupported way to show replies: '+String(a.replies));
 if(!['unknown','frames','free'].includes(a.drawing))fail('ADAPTER_INVALID','Unsupported way to draw replies: '+String(a.drawing));
 if(!['none','expected','allowed'].includes(a.greeting)||!['none','url','attribute'].includes(a.identity))fail('ADAPTER_INVALID','Unsupported lifecycle configuration');
 for(const key of SELECTOR_KEYS)if(typeof a[key]!=='string'||a[key].length>1000)fail('ADAPTER_INVALID','Missing or excessive CSS selector for '+key);
 // Sites without a send button submit with Enter, and sites without a New chat control start afresh when the page
 // is reloaded; the selector that does not apply may stay empty.
 for(const key of ['input','send','response','reset'] as const)
  if(!a[key].trim()&&!(key==='send'&&a.submit==='enter')&&!(key==='reset'&&reloads(a)))fail('ADAPTER_INVALID','A '+key+' selector is required');
 for(const key of Object.keys(LIMITS) as (keyof typeof LIMITS)[])range(key,a[key]);
 if(a.completion==='idle'&&!a.busy.trim())fail('ADAPTER_INVALID','Idle completion requires a generating/stop indicator selector');
 if(a.completion==='marker'&&!a.marker_selector.trim())fail('ADAPTER_INVALID','Marker completion requires a marker selector');
 if(a.identity==='attribute'&&(!a.identity_selector.trim()||!/^[A-Za-z_:][-A-Za-z0-9_:.]{0,99}$/.test(a.identity_attribute)))
  fail('ADAPTER_INVALID','Attribute identity requires an identity selector and a valid attribute name');
 if(typeof a.frame_origin!=='string'||(a.frame_origin&&canonicalFrameOrigin(a.frame_origin)!==a.frame_origin))
  fail('ADAPTER_INVALID','The chat frame origin must be an HTTP(S) origin such as https://chat.example.com');
 if(a.frame_origin&&a.origin&&a.frame_origin===a.origin)fail('ADAPTER_INVALID','The chat frame origin is the page origin; leave it empty for chats in the page itself');
 if(!Number.isInteger(a.version)||a.version<1||a.version>100000)fail('ADAPTER_INVALID','Invalid adapter version');
 return a;
}

// An origin exactly as the browser reports it for a frame (scheme, host and non-default port; no path).
export function canonicalFrameOrigin(value:string){
 let url:URL;
 try{url=new URL(value);}catch{return '';}
 if(!['http:','https:'].includes(url.protocol)||url.username||url.password)return '';
 return url.origin;
}

export function adapterName(a:Adapter){return a.kind==='hydra'?'hydra-dom-v2':'generic-dom-v2';}

// Loading the page again and opening its chat, when that is how a new conversation starts.
export const RELOAD_MS=30000;

// Worst-case time one request may take inside the page; the backend waits a little longer.
export function requestBudgetMs(a:Adapter){return a.reset_timeout_ms+a.greeting_settle_ms+3000+a.timeout_ms+(reloads(a)?RELOAD_MS:0);}
