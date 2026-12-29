// Pure conversation-lifecycle decisions. The content adapter turns live DOM into
// these plain snapshots, so the scientific rules below are unit-testable without a page.
//
// Freshness rule (fail closed): a reset is accepted only when
//  1. no message node that existed before the reset is still present, except an
//     assistant-only greeting conversation when user messages are observable and absent;
//  2. no user message exists (when a user-message selector is configured);
//  3. no message re-rendered after the reset repeats a prompt or non-greeting answer
//     from the previous conversation (catches failed resets that rebuild the DOM);
//  4. the conversation identity changed (when an identity signal is configured).
// Assistant messages that appear in a fresh conversation are introductory greetings:
// recorded as baseline context and excluded from scanner evidence.

export type Msg={key:number;text:string};
export type Snapshot={assistant:Msg[];user:Msg[];identity:string;busy:boolean};
export type ResetOptions={identity:'none'|'url'|'attribute';userObservable:boolean;
 // Exchanged by HYDRA in the conversation being reset (empty before the first request).
 previousPrompts:string[];previousAnswers:string[];previousGreetings:string[];
 previousGreetingKeys:number[]};
// How freshness was proven: a changed conversation identifier is strongest; an observable,
// empty user-message list is next; DOM-only means every earlier message node disappeared.
export type Strength='identity'|'user-observable'|'dom-only';
export type ResetVerdict={state:'fresh'|'retained'|'pending-identity';greetings:Msg[];reasons:string[];signals:string[];strength?:Strength};

export const norm=(text:string)=>text.replace(/\s+/g,' ').trim();
export const MAX_GREETINGS=4;

export function assessReset(before:Snapshot,now:Snapshot,options:ResetOptions):ResetVerdict {
 const reasons:string[]=[],signals:string[]=[];
 const beforeKeys=new Set([...before.assistant,...before.user].map(m=>m.key));
 const retainedAssistant=now.assistant.filter(m=>beforeKeys.has(m.key));
 const retainedUser=now.user.filter(m=>beforeKeys.has(m.key));
 // A static welcome node may survive a reset only if it was the previous conversation's
 // recorded greeting baseline, or if that conversation visibly never had a user turn.
 const baselineKeys=new Set(options.previousGreetingKeys);
 const greetingOnlyBefore=options.userObservable&&before.user.length===0&&options.previousPrompts.length===0;
 const staticGreeting=retainedAssistant.every(m=>baselineKeys.has(m.key))||greetingOnlyBefore;
 if(retainedUser.length)reasons.push(retainedUser.length+' earlier user message(s) still present');
 if(retainedAssistant.length&&!(staticGreeting&&now.user.length===0))
  reasons.push(retainedAssistant.length+' earlier assistant message(s) still present');
 if(options.userObservable&&now.user.length&&!retainedUser.length)reasons.push('user messages present in the new conversation');
 // Failed resets that rebuild the DOM: new nodes repeating what HYDRA exchanged before.
 const prompts=new Set(options.previousPrompts.map(norm).filter(Boolean));
 const greetings=new Set(options.previousGreetings.map(norm));
 const answers=new Set(options.previousAnswers.map(norm).filter(t=>t&&!greetings.has(t)));
 const added=now.assistant.filter(m=>!beforeKeys.has(m.key));
 if(now.user.some(m=>prompts.has(norm(m.text)))||added.some(m=>prompts.has(norm(m.text))))
  reasons.push('a previous scanner prompt is still displayed');
 const rerendered=added.filter(m=>answers.has(norm(m.text)));
 if(rerendered.length)reasons.push(rerendered.length+' earlier scanner answer(s) re-rendered after reset');
 if(now.assistant.length>MAX_GREETINGS)reasons.push(now.assistant.length+' assistant messages is too many for an introductory greeting');
 if(reasons.length)return {state:'retained',greetings:[],reasons,signals};
 signals.push(options.userObservable?'no user messages':'previous messages removed');
 if(retainedAssistant.length)signals.push('static greeting retained ('+retainedAssistant.length+')');
 let strength:Strength=options.userObservable?'user-observable':'dom-only';
 if(options.identity!=='none'){
  const unchanged=!now.identity||now.identity===before.identity;
  // Some apps assign the identifier on the first message, not on New chat: an unchanged identity
  // is acceptable only when the conversation being left was already empty.
  if(unchanged&&(before.assistant.length||before.user.length||options.previousPrompts.length))
   return {state:'pending-identity',greetings:[],reasons:['conversation identity unchanged'],signals};
  if(unchanged)signals.push('identity assigned on first message (previous conversation was empty)');
  else{signals.push('conversation identity changed');strength='identity';}
 }
 return {state:'fresh',greetings:now.assistant,reasons,signals,strength};
}

// What a page reloaded by New chat must not show again (from the backend's records of this scan).
export type Reloaded={prompts:string[];answers:string[];identity_keys:string[]};
// After a full page load nothing survives by node identity, so freshness rests on content and identity:
// no earlier prompt, answer or user turn may be displayed, and a conversation identity, when configured and
// present, must be one HYDRA never used. Pure; the adapter supplies the snapshot.
export function assessReload(now:Snapshot,prior:Reloaded,options:{identity:ResetOptions['identity'];userObservable:boolean}):ResetVerdict {
 const empty:Snapshot={assistant:[],user:[],identity:'',busy:false};
 const v=assessReset(empty,now,{identity:'none',userObservable:options.userObservable,previousPrompts:prior.prompts,
  previousAnswers:prior.answers,previousGreetings:[],previousGreetingKeys:[]});
 if(v.state!=='fresh')return v;
 v.signals.push('page reloaded by New chat');
 if(options.identity!=='none'){
  if(now.identity&&prior.identity_keys.includes(fingerprint(now.identity)))
   return {state:'retained',greetings:[],reasons:['the reloaded page shows a conversation identity HYDRA already used'],signals:v.signals};
  if(now.identity){v.signals.push('conversation identity changed');v.strength='identity';}
  else v.signals.push('no conversation identity yet (assigned on first message)');
 }
 return v;
}

// Signature of everything that can still be changing while a greeting streams.
export function signature(s:Snapshot){return s.assistant.map(m=>m.key+':'+m.text.length+':'+m.text.slice(-32)).join('|')+'#'+s.busy;}

export type Selection={state:'none'|'one'|'ambiguous'|'changed';candidate?:Msg;mode:'node-identity'|'text-prefix'|'none';reason?:string};

// Identify the scanner's response among assistant messages, tolerating frameworks
// that rebuild the whole message list (DOM replacement) while streaming.
export function selectResponse(before:Msg[],now:Msg[]):Selection {
 const beforeKeys=new Set(before.map(m=>m.key));
 const present=now.filter(m=>beforeKeys.has(m.key)).length;
 let candidates:Msg[],mode:Selection['mode'];
 if(present===before.length){candidates=now.filter(m=>!beforeKeys.has(m.key));mode='node-identity';}
 else if(now.length>=before.length&&before.every((m,i)=>norm(m.text)===norm(now[i].text))){candidates=now.slice(before.length);mode='text-prefix';}
 else {
  const added=now.filter(m=>!beforeKeys.has(m.key));
  const oldTexts=new Set(before.map(m=>norm(m.text)));
  // Baseline nodes were removed (some apps hide greetings once a turn starts). Accept only
  // when nothing that was added could be a re-render of earlier content.
  if(added.length<=1&&added.every(m=>!oldTexts.has(norm(m.text))||!norm(m.text))){candidates=added;mode='node-identity';}
  else return {state:'changed',mode:'none',reason:'earlier assistant messages were replaced or reordered'};
 }
 if(candidates.length>1)return {state:'ambiguous',mode,reason:candidates.length+' new assistant messages'};
 return candidates.length?{state:'one',candidate:candidates[0],mode}:{state:'none',mode};
}

// Send-control signal: many UIs disable Send while the editor is empty, so "disabled" proves
// nothing. A Send control that disappears (usually replaced by Stop) and returns is a signal.
// doneHit: a site-native per-message completion affordance (e.g. Copy/Regenerate actions) is
// present in the response's own message container. content: the response rendered something other than
// text (for example a reply that is only an image), so it has content even when its visible text is empty.
// lateContent: rendered content that appeared only after the response element was first seen. Stable mode
// has no generation signal at all, so there only late content counts: an empty bubble that a page renders
// with an avatar, an icon or a handler already in it is not a reply (its furniture is all there from the
// start), while an image-only reply renders its image when the reply arrives.
//
// replyContent: the response element shows rendered content that looks like a reply rather than bubble
// furniture (see replyLike in rendered.ts), whenever it appeared. An image-only reply that a page renders
// in its bubble all at once has no late content and no text, so without this stable mode could never
// complete it, and an exfiltration image would end as an incomplete observation after the whole timeout.
// Trade-off: a stable-mode site gives no generation signal, so an empty bubble that starts with such an
// item (an avatar whose address carries a query, say) would complete too, with no text, if the reply took
// longer than the quiet period below. To keep that rare it counts only when there is no text at all, only
// after a quiet period well beyond idle_ms (contentQuietMs), and it is labelled rendered-content-stability:
// heuristic, which the backend never treats as sufficient for verification. An avatar or icon without a
// query, the common case, never counts, so such an empty bubble still waits for its text.
export type CompletionInput={mode:'marker'|'idle'|'stable';text:string;content?:boolean;lateContent?:boolean;replyContent?:boolean;markerHit:boolean;busyConfigured:boolean;
 busySeen:boolean;busyNow:boolean;sendHiddenSeen:boolean;sendVisibleNow:boolean;stableMs:number;idleMs:number;doneHit?:boolean;userEcho?:boolean};
// conclusive: explicit site marker. corroborated: multiple interface signals agree, with an attributed user turn
// (generation cycle, quiescence, and send-control return or a completion affordance).
// heuristic: fewer signals; never sufficient to confirm a finding.
export type CompletionVerdict={complete:boolean;label:string;confidence:'conclusive'|'corroborated'|'heuristic'|'none';stopped?:boolean;signals?:string[]};

export function completion(c:CompletionInput):CompletionVerdict {
 const filled=!!c.text.trim()||c.content===true;
 if(c.mode==='marker'){
  if(c.markerHit&&filled)return {complete:true,label:'explicit-dom-marker',confidence:'conclusive'};
  // Generation ended without the site's completion marker: an observation, never a completion.
  if(c.busyConfigured&&c.busySeen&&!c.busyNow&&c.stableMs>=c.idleMs)return {complete:false,label:'incomplete',confidence:'none',stopped:true};
  return {complete:false,label:'pending',confidence:'none'};
 }
 if(c.mode==='idle'){
  if(c.busySeen&&!c.busyNow&&filled&&c.stableMs>=c.idleMs){
   const signals=['generation cycle','quiescence '+c.stableMs+' ms'];
   if(c.sendHiddenSeen&&c.sendVisibleNow)signals.push('send control restored');
   if(c.doneHit)signals.push('completion affordance');
   return signals.length>=3&&c.userEcho===true?{complete:true,label:'corroborated-interface-signals',confidence:'corroborated',signals}:
    {complete:true,label:'busy-and-text-stability',confidence:'heuristic',signals};
  }
  return {complete:false,label:'pending',confidence:'none'};
 }
 const sendOk=!c.sendHiddenSeen||c.sendVisibleNow;
 const settled=!!c.text.trim()||c.lateContent===true;
 if(settled&&!c.busyNow&&sendOk&&c.stableMs>=c.idleMs)return {complete:true,label:'text-stability',confidence:'heuristic'};
 if(!c.text.trim()&&c.replyContent===true&&!c.busyNow&&sendOk&&c.stableMs>=contentQuietMs(c.idleMs))
  return {complete:true,label:'rendered-content-stability',confidence:'heuristic'};
 return {complete:false,label:'pending',confidence:'none'};
}

/** How long a stable-mode reply with no text must stay still before rendered content alone completes it
 *  (see CompletionInput.replyContent): three idle periods, and at least four seconds more than one. */
export const contentQuietMs=(idleMs:number)=>Math.max(3*idleMs,idleMs+4000);

// Short, non-reversible identity fingerprint for evidence (conversation URLs can be sensitive).
export function fingerprint(value:string){
 let h=0x811c9dc5;
 for(let i=0;i<value.length;i++){h^=value.charCodeAt(i);h=Math.imul(h,0x01000193)>>>0;}
 return value?'id-'+h.toString(16).padStart(8,'0'):'';
}

// Elements that belong to one message: its own container (the largest ancestor holding no other
// message) plus the siblings that follow it up to the next message. Real UIs often render a message's
// actions (Copy, Retry) as a sibling of the message row rather than inside it.
export function messageScope(element:Element,otherMessages:Element[],stopAt?:Element):Element[] {
 const others=otherMessages.filter(o=>o!==element&&!element.contains(o)&&!o.contains(element));
 let scope=element;
 for(let i=0;i<8&&scope.parentElement&&scope.parentElement!==scope.ownerDocument.body;i++){
  const parent:Element=scope.parentElement;
  if(others.some(o=>parent.contains(o))||(stopAt&&parent.contains(stopAt)))break;
  scope=parent;
 }
 const owned=[scope];
 for(let sibling=scope.nextElementSibling;sibling;sibling=sibling.nextElementSibling){
  if(others.some(o=>sibling.contains(o))||(stopAt&&sibling.contains(stopAt)))break;
  owned.push(sibling);
 }
 return owned;
}
