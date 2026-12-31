// Getting (back) into the chat of a tab: used by the panel during setup and by the worker during a scan.
// Some chatbots have no New chat control at all; for them a new conversation starts by loading the page again.
// Nothing here types or sends a message. The only clicks are on the control that opens a closed chat.
import {RELOAD_MS} from './adapter-config.ts';
import {findFrame} from './frames.ts';

export type ChatPlace={frame_origin:string;launcher:string};
const sleep=(ms:number)=>new Promise(r=>setTimeout(r,ms));
const originOf=(url?:string)=>{try{return url?new URL(url).origin:'';}catch{return '';}};
const withoutHash=(url?:string)=>(url??'').split('#')[0];

const inject=(tabId:number,frameId?:number)=>chrome.scripting.executeScript({target:frameId===undefined?{tabId}:{tabId,frameIds:[frameId]},files:['adapter.js']});
export async function pageIdentity(tabId:number,frameId=0):Promise<string|undefined>{
 return (await chrome.tabs.sendMessage(tabId,{type:'identity'},{frameId}))?.page_id;
}

// What Chrome says while a tab is between two documents: there is no page for a moment. It passes.
const betweenPages=(e:unknown)=>/Frame with ID \d+ was removed|No frame with id|Receiving end does not exist|message channel|back\/forward cache/i.test(String((e as Error)?.message??e));
const forget=(tabId:number,frameId:number)=>chrome.tabs.sendMessage(tabId,{type:'forget-visit'},{frameId});

/** Puts HYDRA's adapter where the chat is: the page itself, or the one frame on the approved chat frame origin,
 *  which may only exist once the chat has been opened. Returns that frame's ID, or none for the page itself.
 *  `find` (setup only, never a scan): a chat the operator had opened by hand is closed again after a reload, so look
 *  for the button that opens it and return it too. */
export async function enterChat(tabId:number,place:ChatPlace,waitMs:number,find=false):Promise<{frameId?:number;launcher?:string}> {
 if(!place.frame_origin){await inject(tabId);return {};}
 let launcher=place.launcher.trim(),looked=false;
 let found=await findFrame(tabId,place.frame_origin,launcher?0:waitMs);
 if(found.frameId===undefined&&!launcher&&find){
  await inject(tabId);looked=true;
  const reply=await chrome.tabs.sendMessage(tabId,{type:'discover'},{frameId:0}).catch(()=>undefined);
  launcher=reply?.report?.launcher?.selector??'';
 }
 if(found.frameId===undefined&&launcher){
  await inject(tabId);
  await chrome.tabs.sendMessage(tabId,{type:'open-chat',launcher,frame_origin:place.frame_origin},{frameId:0});
  found=await findFrame(tabId,place.frame_origin,waitMs);
 }
 if(found.frameId===undefined)throw new Error((found.problem??'The chat frame from '+place.frame_origin+' is not open.')+' No prompt was sent. [FRAME_NOT_FOUND]');
 await inject(tabId,found.frameId);
 return {frameId:found.frameId,...(looked&&launcher?{launcher}:{})};
}

/** Loads the chatbot's page again and returns once a new document is there with HYDRA's adapter in its chat.
 *  `target` is the address to load: the one the scan started on, because some sites give every conversation an
 *  address of its own, and reloading that address would bring the conversation back.
 *  `by` loads the new page in another way: by clicking a New chat control that is a link.
 *  `visitor` first deletes what the chat's site saved in this browser, so that it does not recognise the visitor
 *  (only for a site where the operator allowed it).
 *  `live` throws when the operator stopped in the meantime; it is checked at every step. */
export async function reloadChat(o:{tabId:number;target:string;place:ChatPlace;by?:()=>Promise<unknown>;visitor?:boolean;live?:()=>void;find?:boolean}):Promise<{url:string;pageId?:string;frameId?:number;launcher?:string}> {
 const live=o.live??(()=>{}),origin=originOf(o.target);
 const here=async()=>{
  const tab=await chrome.tabs.get(o.tabId);
  // An address can be missing for a moment between two documents; it is never taken for another site.
  if(tab.url&&originOf(tab.url)!==origin)throw new Error('The page left '+origin+' when it was reloaded; no prompt was sent [ORIGIN_CHANGED]');
  return tab;
 };
 const tab=await here();
 // Recognise the old document by its adapter, so it is never mistaken for the new one. It may itself have only just
 // begun: a New chat link that was clicked a moment ago is loading it.
 let before:string|undefined;
 for(const until=Date.now()+10000;;await sleep(100)){
  try{await inject(o.tabId);before=await pageIdentity(o.tabId);break;}
  catch(e){if(!betweenPages(e)||Date.now()>until)throw e;}
  live();await here();
 }
 // New chat in an embedded chat may load a new page in its frame alone.
 const frameOnly=!!o.by&&!!o.place.frame_origin;
 const chatBefore=frameOnly?await enterChat(o.tabId,o.place,5000).then(c=>pageIdentity(o.tabId,c.frameId)):undefined;
 live();
 if(o.visitor){
  // The chat's own frame and the page around it: either may keep the number that identifies the visitor.
  if(o.place.frame_origin){
   const {frameId}=await findFrame(o.tabId,o.place.frame_origin);
   if(frameId!==undefined){await inject(o.tabId,frameId);await forget(o.tabId,frameId);}
  }
  await forget(o.tabId,0);live();
 }
 const samePage=withoutHash(tab.url)===withoutHash(o.target);
 if(o.by)await o.by();
 else if(tab.url!==o.target)await chrome.tabs.update(o.tabId,{url:o.target});
 if(samePage&&!o.by){
  // Some sites keep the conversation after the # of their address, and loading the page again keeps the address it
  // has. Going to the start address loads nothing in that case, so wait until the tab has left the old one.
  for(const until=Date.now()+2000;tab.url!==o.target&&(await here()).url===tab.url&&Date.now()<until;)await sleep(50);
  live();
  await chrome.tabs.reload(o.tabId);
 }
 // The adapter goes in as soon as the document is usable; slow images and trackers do not hold up the scan.
 const limit=RELOAD_MS-10000;
 for(const until=Date.now()+limit;Date.now()<until;await sleep(150)){
  live();await here();
  let id:string|undefined;
  try{await inject(o.tabId);id=await pageIdentity(o.tabId);}catch{continue;} // between two documents
  const moved=!!id&&id!==before;
  if(!moved&&!frameOnly)continue;
  live();
  let chat:{frameId?:number;launcher?:string},pageId=id;
  try{
   // While its frame changes page the chat can look closed; its button is clicked only in a page that is new.
   chat=await enterChat(o.tabId,moved?o.place:{...o.place,launcher:''},!moved?0:o.find&&!o.place.launcher?5000:10000,moved&&o.find);
   if(chat.frameId!==undefined)pageId=await pageIdentity(o.tabId,chat.frameId);
  }catch(e){if(moved&&!betweenPages(e))throw e;continue;} // a page may load another one right away
  if(!moved&&(!pageId||pageId===chatBefore))continue;
  live();
  return {url:(await here()).url??o.target,pageId,frameId:chat.frameId,launcher:chat.launcher};
 }
 throw new Error('The page did not finish loading within '+limit/1000+' s after it was reloaded; no prompt was sent [RESET_NAVIGATION_TIMEOUT]');
}
