// Chrome slows down a page that nobody can see (another tab in front, the window covered): its timers run once a
// second, and after five minutes once a minute. A scan must not crawl because the operator looks at something else,
// so HYDRA's worker, whose timers run normally, wakes this script in a hidden page.
export const isHidden=()=>document.visibilityState==='hidden';
let since=0;
if(typeof document!=='undefined'){ // not in the unit tests
 const look=()=>{since=isHidden()?Date.now():0;};
 look();document.addEventListener('visibilitychange',look);
}
/** When the page went out of view, as far as this script saw it; 0 while it is in view. */
export const hiddenSince=()=>isHidden()?since||(since=Date.now()):0;
export function sleep(ms:number):Promise<void> {
 return new Promise(resolve=>{
  setTimeout(resolve,ms);
  if(!isHidden())return;
  try{void chrome.runtime.sendMessage({type:'wake',ms:Math.max(ms,100)}).then(()=>resolve(),()=>{/* the timer above still comes */});}
  catch{/* the extension was reloaded or removed */}
 });
}

/** The page's own scripts stay slowed down, and a site that types a reply out with timers stands still between two of
 *  them. Quiet time in a hidden page counts as the end of a reply only after the page's timers had another turn (all that
 *  are due run together, hence the margins). */
export function pageClock(){
 let beats:number[]=[],timer=0;
 const beat=()=>{beats=[...beats.slice(-5),Date.now()];timer=window.setTimeout(beat,100);};
 timer=window.setTimeout(beat,100);
 return {
  quietSince:(at:number)=>{const now=Date.now();return isHidden()&&!beats.some(b=>b>at+150&&b<now-150)?0:now-at;},
  stop:()=>clearTimeout(timer),
 };
}
