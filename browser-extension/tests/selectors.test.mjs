// Selector building over a small in-memory DOM (December 2026 audit, round 3): learned completion-action
// selectors, generating-indicator selectors and uniqueness across shadow roots. The real pages run in
// Playwright (tests/browser/lifecycle.spec.ts); this mock implements only the selector forms HYDRA builds.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {stableSelector,affordanceSelector,indicatorSelector,quote,deepQuery} from '../src/content/selectors.ts';

globalThis.CSS??={escape:s=>String(s).replace(/[^\w-]/g,c=>'\\'+c)};

// --- a minimal DOM: elements, a document and shadow roots; querySelectorAll never crosses a shadow boundary ---
function unescape(v){return v.replace(/\\([0-9a-f]{1,6}) ?|\\(.)/gi,(_,hex,ch)=>hex?String.fromCodePoint(parseInt(hex,16)):ch);}
function tokens(selector){ // descendant parts, split on spaces outside quotes and brackets
 const out=[];let cur='',quoteChar='',depth=0;
 for(let i=0;i<selector.length;i++){
  const c=selector[i];
  if(quoteChar){cur+=c;if(c==='\\'){cur+=selector[++i];continue;}if(c===quoteChar)quoteChar='';continue;}
  if(c==='"'||c==="'"){quoteChar=c;cur+=c;continue;}
  if(c==='[')depth++;if(c===']')depth--;
  if(c===' '&&!depth){if(cur)out.push(cur);cur='';continue;}
  cur+=c;
 }
 if(cur)out.push(cur);
 return out;
}
function compound(part){
 const attrs=[],classes=[];let tag='',id='',rest=part;
 rest=rest.replace(/\[([\w:-]+)="((?:[^"\\]|\\.)*)"\]/g,(_,n,v)=>{attrs.push([n,unescape(v)]);return '';});
 const m=/^([a-z][a-z0-9-]*)?/i.exec(rest);tag=m[1]??'';rest=rest.slice(tag.length);
 for(const piece of rest.match(/[#.](?:\\.|[\w-])+/g)??[]){const name=unescape(piece.slice(1));if(piece[0]==='#')id=name;else classes.push(name);}
 return e=>(!tag||e.tagName.toLowerCase()===tag.toLowerCase())&&(!id||e.id===id)&&classes.every(c=>e.classList.includes(c))&&attrs.every(([n,v])=>e.getAttribute(n)===v);
}
function matcher(selector){
 const parts=tokens(selector).map(compound);
 return e=>{
  if(!parts.at(-1)(e))return false;
  let i=parts.length-2;
  for(let a=e.parentElement;a&&i>=0;a=a.parentElement)if(parts[i](a))i--;
  return i<0;
 };
}
function descendants(nodes){return nodes.flatMap(n=>[n,...descendants(n.children)]);}
function el(tag,attrs={},children=[],text=''){
 const e={tagName:tag.toUpperCase(),localName:tag,id:attrs.id??'',classList:(attrs.class??'').split(' ').filter(Boolean),children,parentElement:null,shadowRoot:null,
  getAttribute:n=>n==='class'?(attrs.class??null):attrs[n]??null,getAttributeNames:()=>Object.keys(attrs),
  get textContent(){return text+children.map(c=>c.textContent).join('');},
  matches:s=>matcher(s)(e),querySelectorAll:s=>descendants(children).filter(matcher(s)),
  contains:o=>{for(let x=o;x;x=x.parentElement)if(x===e)return true;return false;}};
 for(const c of children)c.parentElement=e;
 return e;
}
function shadow(host,children){
 const root={children,host,querySelectorAll:s=>descendants(children).filter(matcher(s))};
 host.shadowRoot=root;return root;
}
function documentOf(children){
 const doc={children,querySelectorAll:s=>descendants(children).filter(matcher(s))};
 const own=nodes=>{for(const n of nodes){n.ownerDocument=doc;own(n.children);if(n.shadowRoot)own(n.shadowRoot.children);}};
 own(children);
 return doc;
}
const label=e=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.textContent||'').trim();
const affordance=e=>/^(copy|copy message|regenerate|retry)\b/i.test(label(e));
// A reply and its actions bar, as messageScope returns them: the message and its following siblings.
function reply(actions){
 const message=el('div',{class:'message'},[el('p',{},[],'The reply text.')]);
 const bar=el('div',{class:'actions'},actions);
 const row=el('div',{class:'row'},[message,bar]);
 documentOf([el('main',{},[row])]);
 return [row];
}

test('a plain Copy button with no attributes gets a selector that finds it, anchored to its actions bar',()=>{
 const copy=el('button',{},[],'Copy');
 const scope=reply([copy]);
 // What the learner used to propose: a label that came from the button's text, written as an aria-label.
 const old='button[aria-label="Copy"]';
 assert.equal(scope.some(x=>x.matches(old)||deepQuery(x,old).length),false,'the old selector matches nothing');
 const selector=affordanceSelector(copy,scope,affordance);
 assert.equal(selector,'div.actions button');
 assert.deepEqual(deepQuery(scope[0],selector),[copy]);
});

test('a title or an aria-label is used as it is, quoted and escaped',()=>{
 const titled=el('button',{title:'Copy message'},[],'⧉');
 assert.equal(affordanceSelector(titled,reply([titled]),affordance),'button[title="Copy message"]');
 const quoted=el('button',{'aria-label':'Copy "answer" \\ now'},[],'⧉');
 const scope=reply([quoted]);
 const selector=affordanceSelector(quoted,scope,affordance);
 assert.equal(selector,'button[aria-label="Copy \\"answer\\" \\\\ now"]');
 assert.deepEqual(deepQuery(scope[0],selector),[quoted],'the escaped selector matches the button');
});

test('no selector is proposed when every candidate would also match a control that is not a completion action',()=>{
 const copy=el('button',{class:'icon-btn'},[],'Copy');
 const report=el('button',{class:'icon-btn'},[],'Report');
 assert.equal(affordanceSelector(copy,reply([copy,report]),affordance),undefined);
 // A per-message id is never the selector: later replies have other ids.
 const own=el('button',{id:'copy-reply'},[],'Copy');
 assert.equal(affordanceSelector(own,reply([own]),affordance),'div.actions button');
});

test('a Stop control is named by its label or test id, escaped',()=>{
 assert.equal(indicatorSelector(el('button',{'aria-label':'Stop "now"'})),'button[aria-label="Stop \\"now\\""]');
 assert.equal(indicatorSelector(el('div',{'data-testid':'stop\nbutton'})),'[data-testid="stop\\a button"]');
 assert.equal(quote('a\\b'),'"a\\\\b"');
});

test('a selector is unique only if it is unique where the adapter searches: the document and every shadow root',()=>{
 const inner=el('button',{'aria-label':'Copy'});
 const tools=el('div',{id:'reply-tools'},[inner]);
 const host=el('chat-reply');shadow(host,[tools]);
 const outer=el('button',{'aria-label':'Copy'});
 const doc=documentOf([el('body',{},[outer,host])]);
 // Counted inside the button's own shadow root only (the old default), the bare selector looked unique.
 assert.equal(stableSelector(inner,host.shadowRoot).selector,'button[aria-label="Copy"]');
 assert.equal(deepQuery(doc,'button[aria-label="Copy"]').length,2,'but the adapter finds two');
 const p=stableSelector(inner);
 assert.equal(p.selector,'#reply-tools button[aria-label="Copy"]');
 assert.equal(p.unique,true);
 assert.deepEqual(deepQuery(doc,p.selector),[inner]);
});
