// What the texts of a page do while HYDRA waits for a reply. A reply grows, and then it stays as it is. A clock, a counter
// of visitors, a rotating quote or a headline that types itself goes on changing, and is no longer than it was before.

/** What changes by itself within this time before the test message goes out has nothing to do with it. */
export const WATCH_MS=1200;
// A blinking cursor at the end of a text does not change the text.
const CURSOR=/[\s▏▎▍▌▋▊▉█_|●⬤○◯•]+$/u;
// An answer area starts anew when it is emptied for the next answer. A headline that is cleared for its next phrase does
// so again and again.
const RESTARTS=2;

type Life={said:string;peak:number;idle:number;before:boolean;after:number;last:number;fastest:number;slowest:number;restarts:number};

export function watchTexts<N>(clock:()=>number=Date.now){
 const lives=new Map<N,Life>();let grewAt=clock(),sent=false;
 return {
  /** The text of a node has changed. */
  note(node:N,text:string){
   const said=text.replace(CURSOR,''),now=clock();let life=lives.get(node);
   if(life?.said===said)return;
   if(!life)lives.set(node,life={said:'',peak:-1,idle:0,before:false,after:0,last:now,fastest:Infinity,slowest:0,restarts:0});
   const anew=said.length*2<life.said.length&&life.restarts<RESTARTS;
   if(anew||said.length>life.peak){
    if(anew)life.restarts++;
    life.peak=said.length;life.idle=0;grewAt=now;
    if(sent)life.before=false;
   }else life.idle++;
   if(sent){if(life.after)life.fastest=Math.min(life.fastest,now-life.last);life.after++;}else life.before=true;
   life.slowest=Math.max(life.slowest,now-life.last);life.said=said;life.last=now;
  },
  /** What arrived until now belongs to the page; only what goes on by itself is remembered. */
  settle(){for(const [node,life] of lives)if(!life.idle)lives.delete(node);},
  send(){sent=true;for(const life of lives.values())life.restarts=0;},
  /** When a text last became longer than it had ever been. */
  grewAt:()=>grewAt,
  /** Whether the text of this node goes on changing by itself, at the pace it had so far. A reply that is only touched
   *  up at the end (code gets colours, sources get numbers) has stopped by the time anyone asks. */
  restless:(node:N)=>{const life=lives.get(node);return !!life&&life.idle>=(life.before?1:3)&&clock()-life.last<=2*life.slowest+500;},
  /** The nodes that changed after the message was sent, without those that had been changing before it. Something that
   *  changes too slowly to be seen before counts until it has changed several times and says no more than at first. */
  reacted:()=>[...lives].filter(([,life])=>life.after&&!life.before&&!(life.idle>=3&&life.fastest>WATCH_MS)).map(([node])=>node),
  /** Whether the text was exchanged as a whole, once or at long intervals, and not streamed. */
  exchanged:(node:N)=>{const life=lives.get(node);return !!life&&(life.after===1||life.fastest>WATCH_MS);},
  nodes:()=>[...lives.keys()],
 };
}
