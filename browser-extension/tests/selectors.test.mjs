// Selector building over a small in-memory DOM (December 2026 audit, round 3): learned completion-action
// selectors, generating-indicator selectors and uniqueness across shadow roots. The real pages run in
// Playwright (tests/browser/lifecycle.spec.ts); this mock implements only the selector forms HYDRA builds.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {stableSelector,affordanceSelector,indicatorSelector,collectionSelector,layoutOnly,numbered,quote,deepQuery,splitLabel} from '../src/content/selectors.ts';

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
 const attrs=[],classes=[],without=[];let tag='',id='',rest=part.replace(/:not\(\.((?:\\.|[\w-])+)\)/g,(_,c)=>{without.push(unescape(c));return '';});
 rest=rest.replace(/\[([\w:-]+)="((?:[^"\\]|\\.)*)"\]/g,(_,n,v)=>{attrs.push([n,unescape(v)]);return '';});
 const m=/^([a-z][a-z0-9-]*)?/i.exec(rest);tag=m[1]??'';rest=rest.slice(tag.length);
 for(const piece of rest.match(/[#.](?:\\.|[\w-])+/g)??[]){const name=unescape(piece.slice(1));if(piece[0]==='#')id=name;else classes.push(name);}
 return e=>(!tag||e.tagName.toLowerCase()===tag.toLowerCase())&&(!id||e.id===id)&&classes.every(c=>e.classList.includes(c))&&!without.some(c=>e.classList.includes(c))&&attrs.every(([n,v])=>e.getAttribute(n)===v);
}
function matcher(selector){
 const list=selector.match(/(?:\[[^\]]*\]|[^,])+/g)??[];if(list.length>1){const any=list.map(matcher);return e=>any.some(m=>m(e));}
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
 const e={tagName:tag.toUpperCase(),localName:tag,id:attrs.id??'',classList:Object.assign((attrs.class??'').split(' ').filter(Boolean),{contains(c){return this.includes(c);}}),children,parentElement:null,shadowRoot:null,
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

test('a control with nothing but its words is named by them, wherever it moves',()=>{
 const chat=el('button',{class:'flex px-2 rounded'},[],'+ New chat'),other=el('button',{class:'flex px-2 rounded'},[],'Settings');
 const doc=documentOf([el('body',{},[el('div',{},[other,chat])])]);
 const p=stableSelector(chat);
 assert.deepEqual([p.selector,p.unique,p.strategy],['button:hydra-label("New chat")',true,'label']);
 assert.deepEqual(deepQuery(doc,p.selector),[chat]);assert.deepEqual(deepQuery(doc,'button:hydra-label("New")'),[],'the whole label must match');
 // Quotes in a label survive the round trip.
 assert.deepEqual(splitLabel('button:hydra-label("Say \\"hi\\"")'),{css:'button',label:'Say "hi"'});
 assert.deepEqual(splitLabel('button.send'),{css:'button.send'});
 // Two controls with the same words are not named by them.
 const twin=el('a',{class:'x'},[],'New chat'),twins=el('a',{class:'y'},[],'New chat');documentOf([el('body',{},[twin,twins])]);
 assert.equal(stableSelector(twin).selector,'a.x');
});

test('ids that are counters, and repeated ids, do not name a control by themselves',()=>{
 assert.ok(['ng-19','message_42','c7','42'].every(numbered));assert.ok(!['chat-input','step-2-form','prompt'].some(numbered));
 const input=el('input',{id:'ng-16',placeholder:'message'}),only=el('input',{id:'ng-17'});
 documentOf([el('body',{},[input,only])]);
 assert.equal(stableSelector(input).selector,'input[placeholder="message"]');assert.equal(stableSelector(only).selector,'#ng-17','still better than a position');
 const hidden=el('button',{id:'new-chat'}),link=el('a',{id:'new-chat'});documentOf([el('body',{},[hidden,link])]);
 assert.equal(stableSelector(link).selector,'a#new-chat');
});

test('layout classes are the last resort before a position in the page',()=>{
 assert.ok(['div.flex.flex-row','button.px-4','a.group.grow'.replace('.group','.items-center')].every(layoutOnly));
 assert.ok(!['div.chat-message','div.flex.bubble','#send','[role="log"]','div.message:not(.flex)'].some(layoutOnly));
 const send=el('button',{class:'px-4 py-2'}),bar=el('div',{class:'composer'},[send]);
 documentOf([el('body',{},[bar,el('button',{class:'py-2'})])]);
 assert.equal(stableSelector(send).selector,'div.composer button');
});

test('when only the user’s message is marked, a reply is a message without that mark',()=>{
 const mine=el('div',{class:'card card-current'},[],'Hello'),reply=el('div',{class:'card'},[],'Hi!');
 const doc=documentOf([el('body',{},[mine,reply])]);
 const p=collectionSelector(reply,[mine]);
 assert.equal(p.selector,'div.card:not(.card-current)');assert.equal(p.strategy,'collection');assert.deepEqual(deepQuery(doc,p.selector),[reply]);
 // Drawn exactly alike: no selector for one side is invented.
 const a=el('div',{class:'row'},[],'Hello'),b=el('div',{class:'row'},[],'Hi!');documentOf([el('body',{},[a,b])]);
 assert.notEqual(collectionSelector(b,[a]).strategy,'collection');
});

test('a class that only says what the page is doing now does not name a message when another one can',()=>{
 const reply=el('div',{class:'focused reply'},[],'Hi!'),mine=el('div',{class:'mine'},[],'Hello');documentOf([el('body',{},[mine,reply])]);
 assert.equal(collectionSelector(reply,[mine]).selector,'div.reply');
});

test('a message is named by the class that says so, not by one that any formatted text can carry',()=>{
 const reply=el('div',{class:'markup markdown message'},[],'Hi!'),about=el('div',{class:'markup markdown'},[],'About this page');documentOf([el('body',{},[about,reply])]);
 const p=collectionSelector(reply);assert.equal(p.selector,'div.markup.message');assert.equal(p.matches,1);
});
