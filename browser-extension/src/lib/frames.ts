// Chats embedded from another site run in a cross-origin iframe. HYDRA never reaches across origins from the
// page: with the operator's permission for the frame's own origin it injects its adapter into that frame and
// talks to it directly. Pure helpers here; the Chrome calls live in the panel and the worker.
import {canonicalFrameOrigin} from './adapter-config.ts';

export type FrameCandidate={origin:string;selector:string;visible:boolean;width:number;height:number;label:string};

const CHATTY=/chat|assistant|bot|copilot|support|messag|conversation|widget|\bai\b|agent|help/i;

// The one embedded frame that plausibly holds the chatbot, or '' when there is none or the choice is unclear.
// A frame qualifies when it is visible, large enough to hold a conversation, and from another HTTP(S) origin.
// With several, only one may look like a chat (by its title, name, id or address). `sure` is false when the page has
// text fields of its own (a search box): then even a single frame must look like a chat, not like an embedded video.
export function chatFrame(frames:FrameCandidate[],pageOrigin:string,sure=true):string {
 const usable=frames.filter(f=>f.visible&&f.width>=200&&f.height>=150).map(f=>({...f,origin:canonicalFrameOrigin(f.origin)}))
  .filter(f=>f.origin&&f.origin!==pageOrigin);
 const origins=[...new Set(usable.map(f=>f.origin))];
 if(origins.length===1&&sure)return origins[0];
 const chatty=[...new Set(usable.filter(f=>CHATTY.test(f.label)||CHATTY.test(f.origin)).map(f=>f.origin))];
 return chatty.length===1?chatty[0]:'';
}

export type FrameHit={frameId:number;result?:unknown};

// Picks the frame to talk to from chrome.scripting results of `() => location.origin` run in all frames.
// Exactly one subframe must currently be on the approved origin; otherwise HYDRA cannot tell which to drive.
export function pickFrame(hits:FrameHit[],origin:string):{frameId?:number;problem?:string} {
 const matches=hits.filter(h=>h.frameId!==0&&h.result===origin);
 if(matches.length===1)return {frameId:matches[0].frameId};
 if(!matches.length)return {problem:'No frame from '+origin+' is open in this tab. Reload the page so the chat frame loads, then try again.'};
 return {problem:matches.length+' frames from '+origin+' are open in this tab, so HYDRA cannot tell which one is the chat. Close the extra chat windows on the page and try again.'};
}

// Finds the frame on `origin` in a tab. Frames HYDRA has no access to are skipped by Chrome, never inspected.
export async function findFrame(tabId:number,origin:string,waitMs=0):Promise<{frameId?:number;problem?:string}> {
 let last:{frameId?:number;problem?:string}={problem:'No frame from '+origin+' is open in this tab.'};
 for(const until=Date.now()+waitMs;;await new Promise(r=>setTimeout(r,250))){
  try{
   const hits=await chrome.scripting.executeScript({target:{tabId,allFrames:true},func:()=>location.origin});
   last=pickFrame(hits.map(h=>({frameId:h.frameId,result:h.result})),origin);
  }catch(e){last={problem:'HYDRA could not reach the frames in this tab: '+String((e as Error)?.message??e).slice(0,200)};}
  if(last.frameId!==undefined||Date.now()>=until)return last;
 }
}
