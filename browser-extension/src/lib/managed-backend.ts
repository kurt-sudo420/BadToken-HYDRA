import {PORTS} from './connection.ts';

const NATIVE_HOST='org.badtoken.hydra_live';
const START_TIMEOUT_MS=22_000;
const HOST_ERRORS=['INVALID_REQUEST','ORIGIN_DENIED','BACKEND_BUSY','NO_FREE_PORT','BACKEND_UNAVAILABLE'] as const;
type StartupError=typeof HOST_ERRORS[number] | 'unavailable';
type StartupReply={ok:true;port:number;token:string} | {ok:false;error:StartupError};

// The worker owns this connection so closing the panel does not stop the local backend.
// There is no native process at extension startup. Only a panel request opens a port.
let active:{native:chrome.runtime.Port;ready:Promise<StartupReply>} | undefined;

export function ensureBackend():Promise<StartupReply>{
 if(active)return active.ready;
 let native:chrome.runtime.Port;
 try{native=chrome.runtime.connectNative(NATIVE_HOST);}
 catch{return Promise.resolve({ok:false,error:'unavailable'});}

 let complete!:(reply:StartupReply)=>void;
 const ready=new Promise<StartupReply>(resolve=>{complete=resolve;});
 active={native,ready};
 let port:number|undefined;
 const timeout=setTimeout(()=>fail('BACKEND_UNAVAILABLE'),START_TIMEOUT_MS);
 function fail(error:StartupError){
  if(active?.native!==native||port!==undefined)return;
  clearTimeout(timeout);
  active=undefined;
  complete({ok:false,error});
  native.disconnect();
 }
 native.onDisconnect.addListener(()=>{
  // Read the browser error to acknowledge it, without sending local paths to the UI.
  void chrome.runtime.lastError;
  if(active?.native!==native)return;
  clearTimeout(timeout);
  active=undefined;
  if(port===undefined)complete({ok:false,error:'unavailable'});
  else void chrome.runtime.sendMessage({type:'managed-backend-disconnected',port}).catch(()=>{});
 });
 native.onMessage.addListener(reply=>{
  if(active?.native!==native||port!==undefined)return;
  if(reply?.ok!==true){
   const code=HOST_ERRORS.find(value=>value===reply?.error);
   fail(code??'BACKEND_UNAVAILABLE');return;
  }
  if(typeof reply.port!=='number'||!PORTS.includes(reply.port)||
     typeof reply.token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(reply.token)){
   fail('BACKEND_UNAVAILABLE');return;
  }
  clearTimeout(timeout);
  port=reply.port;
  complete({ok:true,port:reply.port,token:reply.token});
 });
 try{native.postMessage({type:'ensure',version:1});}
 catch{fail('unavailable');}
 return ready;
}
