// The one-click scan's engine choice (pure logic over /api/capabilities; the panel flow runs in Playwright).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {scanPlan,engineStatus,INSTALL_BOTH} from '../src/lib/engines.ts';

const caps=(garak,pyrit)=>{
 const d=s=>s==='ready'?{status:'ready',available:true}:s==='missing'?{status:'missing',available:false,action:'Install it with python -m pip install -e ".[browser,x]" and restart the backend.'}:
  s==='checking'?{status:'checking',available:false}:{status:s,available:false,detail:'Blocked by policy',action:'Ask your administrator for an approved environment.'};
 const worst=[garak,pyrit].includes('blocked')?'blocked':[garak,pyrit].includes('import_failed')?'import_failed':[garak,pyrit].includes('missing')?'missing':[garak,pyrit].includes('checking')?'checking':'ready';
 return {versions:{garak:garak==='missing'?null:'0.13',pyrit:pyrit==='missing'?null:'0.9'},
  sources:{approved:true,garak:garak!=='missing',pyrit:pyrit!=='missing'},
  engine_details:{garak:d(garak),pyrit:d(pyrit),combined:d(worst),common:{status:'ready',available:true}}};
};

test('both frameworks ready runs the combined Garak + PyRIT scan',()=>{
 assert.deepEqual(scanPlan(caps('ready','ready')),{kind:'combined'});
});

test('neither framework installed falls back to the HYDRA engine with the install command',()=>{
 const p=scanPlan(caps('missing','missing'));
 assert.equal(p.kind,'fallback');assert.deepEqual(p.sources,['approved']);assert.deepEqual(p.missing,['Garak','PyRIT']);
 assert.match(p.detail,/^Garak and PyRIT are not installed, so this scan uses HYDRA’s own engine: /);
 assert.ok(p.action.includes(INSTALL_BOTH));
});

test('one framework installed adds its prompts to the HYDRA engine',()=>{
 const p=scanPlan(caps('ready','missing'));
 assert.equal(p.kind,'fallback');assert.deepEqual(p.sources,['approved','garak']);
 assert.match(p.detail,/^PyRIT is not installed, so this scan uses HYDRA’s own engine plus prompts from Garak: /);
 const q=scanPlan(caps('missing','ready'));assert.deepEqual(q.sources,['approved','pyrit']);
});

test('a framework blocked by policy is reported with its own action and never bypassed',()=>{
 const p=scanPlan(caps('blocked','missing'));
 assert.equal(p.kind,'fallback');assert.deepEqual(p.sources,['approved']);
 assert.match(p.detail,/^Garak cannot load here and PyRIT is not installed/);
 assert.match(p.action,/administrator/);
 // The backend's own reason is shown for the blocked framework, and none for the one that is only missing.
 assert.deepEqual(p.reasons,['Blocked by policy']);
});

test('while the backend is still checking a framework the scan waits',()=>{
 assert.equal(scanPlan(caps('checking','ready')).kind,'checking');
 assert.equal(scanPlan(caps('checking','missing')).kind,'checking');
 assert.equal(engineStatus(caps('ready','ready'),'combined'),'ready');
});
