// Chrome slows down a page that nobody can see (another tab in front, the window covered): its timers run once a
// second, and after one to five minutes the repeating ones once a minute. A scan must not crawl because the operator
// looks at something else, so HYDRA's worker, whose timers run normally, wakes this script in a hidden page.
export const isHidden=()=>document.visibilityState==='hidden';
let since=0,held=false;
if(typeof document!=='undefined'){ // not in the unit tests
 const look=()=>{since=isHidden()?Date.now():0;held=false;};
 look();document.addEventListener('visibilitychange',look);
}
/** When the page went out of view, as far as this script saw it; 0 while it is in view. */
export const hiddenSince=()=>isHidden()?since||(since=Date.now()):0;
// The page itself has to go on as well: with one step a minute, a site that types its replies out would never finish one.
// When the title of a page changes, Chrome lets its timers run once a second for three more seconds, so that a tab can
// blink for attention. HYDRA adds a character to the title and takes it away again at once: nobody sees a change. It has
// no effect on a chat embedded from another site. A site that draws its replies frame by frame is left alone: it gets no
// frames while it is hidden, and one of them (NLUX) freezes when its timers run on without them.
const LATE_MS=2500,NUDGE_MS=2000;
let leaveAlone=false;
export const keepsGoing=(on:boolean)=>{leaveAlone=!on;};
// A repeating timer like the page's own: when it runs, theirs do, and that it is late says that Chrome holds them back.
// Chrome gives every new series of timers a few quick turns before that, so the first ones say nothing about the page's.
const YOUNG=6;
let turning=false,turnAt=0,age=0,turns:number[]=[],waitedAt=0,nudgedAt=0;
function turn(){
 turnAt=Date.now();if(++age>YOUNG)turns=[...turns.slice(-5),turnAt];
 turning=isHidden()&&turnAt-waitedAt<5000;
 if(turning)setTimeout(turn,200);
}
function keepGoing(){
 const now=Date.now();waitedAt=now;
 if(!turning){turning=true;turnAt=now;age=0;turns=[];setTimeout(turn,200);}
 held||=now-turnAt>LATE_MS;
 if(!held||leaveAlone||now-nudgedAt<NUDGE_MS||window!==window.top)return;
 const title=document.head?.querySelector('title')?.firstChild,text=title?.nodeType===3?title.nodeValue:'';
 if(!title||!text?.trim())return;
 nudgedAt=now;title.nodeValue=text+'\u200b';title.nodeValue=text;
}
export function sleep(ms:number):Promise<void> {
 return new Promise(resolve=>{
  setTimeout(resolve,ms);
  if(!isHidden())return;
  keepGoing();
  try{void chrome.runtime.sendMessage({type:'wake',ms:Math.max(ms,100)}).then(()=>resolve(),()=>{/* the timer above still comes */});}
  catch{/* the extension was reloaded or removed */}
 });
}

/** How long nothing has changed since `at`. The scripts of a hidden page stay slowed down, and a site that types a reply
 *  out with timers stands still between two of them. So there the time counts only once the page's timers had another
 *  turn (all that are due run together, hence the margins). To be asked while waiting with sleep(). */
export function quietSince(at:number):number {
 const now=Date.now();
 return isHidden()&&!turns.some(t=>t>at+150&&t<now-150)?0:now-at;
}
