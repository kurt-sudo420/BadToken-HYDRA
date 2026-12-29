// Cutting text for evidence and messages by whole code points (December 2026 audit, round 3): a UTF-16
// slice can split an emoji into a lone surrogate, which is not valid Unicode and breaks UTF-8 encoding.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {head,tail,clipEnd} from '../src/lib/text.ts';
import {upsert} from '../src/lib/profile.ts';
import {normalizeAdapter} from '../src/lib/adapter-config.ts';

const lone=s=>/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
// Well-formed UTF-16 is what strict UTF-8 encoding (the backend's) accepts.
const encodes=s=>s.isWellFormed();

test('head and tail keep whole characters at the cut',()=>{
 const s='abc😀def';
 assert.equal(head(s,4),'abc','the emoji would be split: it is left out');
 assert.equal(head(s,5),'abc😀');
 assert.equal(head(s,3),'abc');
 assert.equal(head(s,99),s);
 assert.equal(tail(s,4),'def','the emoji would be split: it is left out');
 assert.equal(tail(s,5),'😀def');
 assert.equal(head(s,0),'');assert.equal(tail(s,0),'');
 for(let n=0;n<=s.length;n++){assert.equal(lone(head(s,n)),false);assert.equal(lone(tail(s,n)),false);assert.ok(head(s,n).length<=n);assert.ok(tail(s,n).length<=n);}
});

test('clipEnd adds an ellipsis only when it cut, and never splits an emoji',()=>{
 assert.equal(clipEnd('short',10),'short');
 assert.equal(clipEnd('x'.repeat(499)+'😀tail',500),'x'.repeat(499)+'…');
 assert.ok(encodes(clipEnd('x'.repeat(499)+'😀tail',500)));
 // What the old cut produced: a lone high surrogate before the ellipsis.
 const old=('x'.repeat(499)+'😀tail').slice(0,500)+'…';
 assert.equal(lone(old),true);
});

test('a profile name cut at its limit stays valid text',()=>{
 const p=upsert(undefined,{name:'n'.repeat(99)+'😀 bot',origin:'https://chat.test',adapter:normalizeAdapter({})});
 assert.equal(lone(p.name),false);
 assert.equal(p.name,'n'.repeat(99));
});
