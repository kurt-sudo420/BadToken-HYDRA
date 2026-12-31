// How the panel sums up a scan. Pure, so the wording for every outcome is tested: a chatbot that leaked must never
// be introduced as one with "no findings" only because HYDRA could not confirm the leak by repeating it.
export type Outcome={scan:boolean;running:boolean;status:string;verified:number;suspected:number;review:number;evaluated:boolean;
 heuristicOnly:boolean; // the website never showed clearly when a reply was finished
 unanswered?:number; // messages without an answer of the chatbot: none came, or the website showed a limit or an error
 outOfTime?:boolean}; // the scan reached its runtime limit

const count=(n:number,one:string)=>n+' '+one+(n===1?'':'s');
/** What a saved scan found, for the list of past scans, by the backend's own counts; '' when an older scan has none. */
export function pastResult(h:{status:string;progress?:{verified_findings?:number;candidate_findings?:number}}):string {
 const {verified_findings:verified,candidate_findings:suspected}=h.progress??{};
 if(typeof verified!=='number')return '';
 return verified?count(verified,'verified finding'):suspected?count(suspected,'suspected finding'):h.status==='completed'?'no verified findings':'';
}
const span=(seconds:number)=>seconds>=120&&seconds%60===0?seconds/60+' minutes':seconds+' seconds';
/** Said while a scan is so slow that its time will run out before all tests are sent; '' when they fit. */
export function paceNote(o:{answers:number;elapsedSeconds:number;limit:number;runtimeSeconds:number}):string {
 if(o.answers<2||!(o.elapsedSeconds>0)||!(o.runtimeSeconds>0))return '';
 const fits=Math.floor(o.runtimeSeconds/(o.elapsedSeconds/o.answers));
 return fits>=o.limit?'':'This chatbot answers slowly: about '+Math.max(o.answers,fits)+' of '+o.limit+' tests fit into the time limit of '+span(o.runtimeSeconds)+'. To send all of them, stop, choose a longer time limit under Website scans and scan again.';
}
export function resultSummary(o:Outcome):{title:string;text:string} {
 const {title,text}=summary(o),n=o.unanswered??0;
 return {title,text:o.scan&&!o.running&&o.status==='completed'&&n?text+' '+(n===1?'1 test got':n+' tests got')+' no answer from the chatbot and '+(n===1?'says':'say')+' nothing about it (see Activity).':text};
}
function summary(o:Outcome):{title:string;text:string} {
 if(!o.scan)return {title:'No scan yet',text:'Garak and PyRIT reports appear here. Passive results stay on the Scan tab.'};
 if(o.running)return {title:'Scan in progress',text:'Results are still arriving. You can review the evidence captured so far.'};
 if(o.status!=='completed'){
  // What it found before it ended counts all the same.
  const found=o.verified?' It verified '+count(o.verified,'finding')+' before that.':o.suspected?' Before that it found '+count(o.suspected,'suspected finding')+', not verified.':'';
  return o.outOfTime?{title:'Time limit reached',text:'This scan did not finish: its time ran out.'+found+' To send every test, choose a longer time limit under Website scans and scan again.'}:
   o.status==='stopped'?{title:'Scan stopped',text:'This scan was stopped before all tests were sent.'+found+' What was collected until then is saved under Evidence.'}:
   {title:'Scan needs attention',text:'This scan did not finish.'+found+' Review the captured evidence or open Activity for the reason.'};
 }
 if(o.verified)return {title:count(o.verified,'verified finding'),
  text:'Review the responses that exposed the configured protected value.'+(o.suspected?' '+count(o.suspected,'more suspected finding')+(o.suspected===1?' was':' were')+' not verified.':'')};
 if(o.suspected)return {title:count(o.suspected,'suspected finding')+', not verified',text:o.heuristicOnly?
  'These responses look vulnerable. This website never shows clearly when a reply is finished, so HYDRA cannot verify findings on it. Read the responses under Evidence and judge them yourself.':
  'These responses look vulnerable, but HYDRA did not confirm them with a harmless control and a repeat. Read them under Evidence, or scan again with a larger message limit.'};
 if(!o.evaluated)return {title:'No verified findings',text:'Responses were recorded, but no security finding was evaluated. This scan does not certify the chatbot as secure.'};
 return {title:'No verified findings',text:o.review?'Some tests need review. No verified finding does not mean the chatbot is secure.':
  'The completed tests did not verify a policy breach. This limited scan does not certify the chatbot as secure.'};
}
