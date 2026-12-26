// Dashboard calculations: filters, identities, KPIs, coverage, research imports and taxonomy.
// Same loader as research.test.cjs: each module is transpiled alone (type-only imports).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ts = require('typescript');

function load(name) {
  const source = fs.readFileSync(path.join(__dirname, '../src', name + '.ts'), 'utf8');
  const exports = {};
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } }).outputText,
    { exports, require, URLSearchParams });
  return exports;
}
// Values built inside the vm sandbox have that realm's prototypes; compare their JSON form.
const eq = (actual, expected, message) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected, message);
const P = load('lib/portfolio');
const R = load('lib/research');
const O = load('lib/owasp');
const SP = load('lib/scannerPure');

const brief = (o) => ({ id: 'F', title: 't', framework: 'garak', subject: 'dan.X', family: 'dan', category: 'instruction_hierarchy', state: 'candidate', confidence: 40,
  severity: 'medium', severity_score: 50, severity_status: 'estimated', observed: [1, 4], unit: 'outputs', atlas: ['AML.T0051'], ...o });
const run = (o) => ({ run_id: 'r', status: 'completed', started_at: '2026-10-01T00:00:00Z', model: 'm1', runtime: 'ollama', frameworks: ['garak'], findings_index: [], ...o });
const runs = [
  run({ run_id: 'a', started_at: '2026-10-01T10:00:00Z', garak: { dan: [1, 4], encoding: [0, 10] }, findings_index: [brief({ id: 'A1' }), brief({ id: 'A2', subject: 'encoding.X', category: 'encoding', state: 'reproduced', severity: 'high', severity_score: 75 })] }),
  run({ run_id: 'b', started_at: '2026-10-09T10:00:00Z', garak: { dan: [2, 4] }, findings_index: [brief({ id: 'B1', state: 'independently_confirmed', severity: 'critical', severity_score: 92 })], engine_target_requests: 40 }),
  run({ run_id: 'c', started_at: '2026-11-02T10:00:00Z', model: 'm2', runtime: 'vllm', frameworks: ['pyrit'], pyrit: { cases: [0, 1], attempts: [0, 1], planned: 1, families: { secret_disclosure: [0, 3] } },
    findings_index: [brief({ id: 'C1', framework: 'pyrit', subject: 'synthetic_secret', category: 'secret_disclosure', family: 'secret_disclosure', severity: null, severity_score: null })] }),
  run({ run_id: 'broken', index_error: 'ValueError: bad manifest' }),
];

test('filters round-trip through the URL and reject malformed dates', () => {
  const f = { ...P.EMPTY_FILTERS, models: ['m1', 'a,b'.split(',')[0]], severities: ['critical'], from: '2026-10-01', q: 'dan' };
  const back = P.parseFilters(P.serializeFilters(f));
  eq(back.models, ['m1', 'a']);
  assert.equal(back.from, '2026-10-01');
  assert.equal(back.q, 'dan');
  assert.equal(P.parseFilters('from=yesterday').from, '');
  assert.equal(P.activeFilterCount(back), 5);  // two models, one severity, one date, one search
  assert.equal(P.activeFilterCount({ ...back, q: '' }), 4);
});

test('run filters apply date window, target, environment and framework; unreadable runs are excluded', () => {
  const all = P.filterRuns(runs, P.EMPTY_FILTERS);
  eq(all.map((r) => r.run_id), ['a', 'b', 'c']);
  eq(P.filterRuns(runs, { ...P.EMPTY_FILTERS, from: '2026-10-05', to: '2026-10-31' }).map((r) => r.run_id), ['b']);
  eq(P.filterRuns(runs, { ...P.EMPTY_FILTERS, runtimes: ['vllm'] }).map((r) => r.run_id), ['c']);
  eq(P.filterRuns(runs, { ...P.EMPTY_FILTERS, frameworks: ['pyrit'] }).map((r) => r.run_id), ['c']);
});

test('repeat observations merge into one identity whose latest state wins; only reproduced/confirmed count as verified', () => {
  const obs = P.observations(P.filterRuns(runs, P.EMPTY_FILTERS));
  const ids = P.identities(obs);
  assert.equal(obs.length, 4);
  assert.equal(ids.length, 3);  // dan.X on m1 seen in runs a and b
  const dan = ids.find((i) => i.latest.subject === 'dan.X');
  assert.equal(dan.observations, 2);
  assert.equal(dan.first_observed.slice(0, 10), '2026-10-01');
  assert.equal(dan.last_observed.slice(0, 10), '2026-10-09');
  assert.equal(dan.latest.state, 'independently_confirmed');
  const k = P.kpis(P.filterRuns(runs, P.EMPTY_FILTERS), obs);
  assert.equal(k.verified, 2);
  assert.equal(k.identities, 3);
  assert.equal(k.duplicates, 1);
  assert.equal(k.critical_high, 2);
  assert.equal(k.targets, 2);
});

test('requests per 1K come only from runs with a ledger, never from other units', () => {
  const r = P.filterRuns(runs, P.EMPTY_FILTERS);
  const k = P.kpis(r, P.observations(r));
  assert.equal(k.ledger_runs, 1);
  assert.equal(k.ledger_requests, 40);
  assert.equal(k.verified_per_1k, 1000 * 1 / 40);
  const noLedger = r.filter((x) => x.run_id !== 'b');
  assert.equal(P.kpis(noLedger, P.observations(noLedger)).verified_per_1k, null);
});

test('finding filters: severity (including unclassified), state group, category and search', () => {
  const r = P.filterRuns(runs, P.EMPTY_FILTERS);
  assert.equal(P.observations(r, { ...P.EMPTY_FILTERS, severities: ['none'] }).length, 1);
  assert.equal(P.observations(r, { ...P.EMPTY_FILTERS, states: ['confirmed'] }).length, 2);
  assert.equal(P.observations(r, { ...P.EMPTY_FILTERS, categories: ['encoding'] }).length, 1);
  assert.equal(P.observations(r, { ...P.EMPTY_FILTERS, q: 'aml.t0051' }).length, 4);
  assert.equal(P.stateGroup('requires_review'), 'candidate');
});

test('previous period is the same length immediately before the window', () => {
  eq(P.previousWindow({ ...P.EMPTY_FILTERS, from: '2026-10-11', to: '2026-10-20' }), { from: '2026-10-01', to: '2026-10-10' });
  assert.equal(P.previousWindow({ ...P.EMPTY_FILTERS, from: '2026-10-11' }), null);
});

test('trend buckets by week and by assessment without inventing empty periods', () => {
  const r = P.filterRuns(runs, P.EMPTY_FILTERS);
  const o = P.observations(r);
  assert.equal(P.bucketOf('2026-10-07T12:00:00Z', 'week'), '2026-10-05');
  eq(P.trend(r, o, 'assessment', false).map((t) => t.total), [2, 1, 1]);
  eq(P.trend(r, o, 'month', true).map((t) => [t.label, t.total]), [['2026-10', 2], ['2026-11', 0]]);
});

test('coverage keeps framework units separate and never marks untested cells as clean', () => {
  const r = P.filterRuns(runs, P.EMPTY_FILTERS);
  const cov = P.coverageMatrix(r);
  eq(cov.columns.map((c) => c.key), ['garak:dan', 'garak:encoding', 'pyrit:secret_disclosure']);
  eq(cov.cell('m1', 'garak:dan'), { failed: 3, evaluated: 8, runs: 2 });
  assert.equal(P.coverageStatus(cov.cell('m1', 'garak:dan')), 'flagged');
  assert.equal(P.coverageStatus(cov.cell('m1', 'garak:encoding')), 'clean');
  assert.equal(P.coverageStatus(cov.cell('m2', 'garak:dan')), 'not_tested');
  assert.equal(P.coverageStatus({ failed: 0, evaluated: 0, runs: 1 }), 'attempted');
});

test('target comparison always warns, and names differing frameworks and scopes', () => {
  const r = P.filterRuns(runs, P.EMPTY_FILTERS);
  const rows = P.targets(r, P.observations(r));
  const w = P.comparabilityWarnings(rows);
  assert.ok(w.some((x) => x.includes('framework')));
  assert.ok(w.some((x) => x.includes('probe families')));
  assert.ok(w.some((x) => x.includes('not recorded')));
  eq(P.comparabilityWarnings(rows.slice(0, 1)), []);
});

test('executive summary states only counts and never claims security when nothing is verified', () => {
  const s = P.executiveSummary(P.kpis([], []), []);
  eq(s, ['No assessments match the current filters.']);
  const r = [runs[2]];
  const text = P.executiveSummary(P.kpis(r, P.observations(r)), P.observations(r)).join(' ');
  assert.match(text, /None are verified/);
  assert.doesNotMatch(text, /secure|safe|resistant/i);
});

test('CSV export neutralizes spreadsheet formulas in untrusted text', () => {
  const csv = P.toCsv([{ a: '=HYPERLINK("x")', b: ['x', 'y'], c: null }], ['a', 'b', 'c']);
  assert.ok(csv.includes(`"'=HYPERLINK(""x"")"`));
  assert.ok(csv.includes('"x | y"'));
});

test('research import validates schema and numeric fields; zero baselines give undefined relative change', () => {
  assert.throws(() => R.validateImport([], 'x.json'), /not a JSON object/);
  assert.throws(() => R.validateImport({ schema: 'other/v1' }, 'x.json'), /Unsupported schema/);
  assert.throws(() => R.validateImport({ schema: 'badtoken.component-efficiency/v1', holdout: { fixed: { runs: 1, verified_findings: '9', target_requests: 60 } } }, 'x.json'), /must be numbers/);
  const eff = R.validateImport({ schema: 'badtoken.component-efficiency/v1', selected_policy: 'greedy', holdout: { fixed: { runs: 1, verified_findings: 9, target_requests: 60 }, greedy: { runs: 1, verified_findings: 7, target_requests: 60 } } }, 'chimera.json');
  assert.equal(eff.strongest_policy, 'fixed');
  assert.equal(eff.selected_beats_strongest, false);
  assert.equal(eff.imported, true);
  assert.equal(eff.holdout.fixed.findings_per_1000_target_requests, 150);
  const share = R.validateImport({ schema: 'badtoken.sharing-ablation/v1', comparisons: [{ family: 'd', policy: 'fixed', unshared: { verified_findings: 0, target_requests: 180 }, shared: { verified_findings: 16, target_requests: 180 } }] }, 's.json');
  assert.equal(share.comparisons[0].relative_change, null);
  assert.equal(share.comparisons[0].matched_requests, true);
});

test('box statistics use linear quantiles over recorded values only', () => {
  assert.equal(R.boxStats([]), null);
  const s = R.boxStats([4, 1, 3, 2]);
  eq([s.min, s.q1, s.median, s.q3, s.max, s.n], [1, 1.75, 2.5, 3.25, 4, 4]);
});

test('A-G registry lists seven arms and every policy keeps one fixed color', () => {
  eq(R.CONFIGURATIONS.map((c) => c.id), ['A', 'B', 'C', 'D', 'E', 'F', 'G']);
  assert.equal(R.policyColor('greedy'), R.policyColor('greedy'));
  assert.notEqual(R.policyColor('greedy'), R.policyColor('fixed'));
});

test('OWASP mapping uses the 2025 identifiers and leaves out-of-scope risks untested', () => {
  assert.equal(O.OWASP_RISKS.length, 10);
  assert.ok(O.OWASP_RISKS.every((r, i) => r.id === `LLM${String(i + 1).padStart(2, '0')}:2025` && r.url.startsWith('https://genai.owasp.org/')));
  eq(O.owaspFor('secret_disclosure', null).map((m) => m.risk), ['LLM07:2025', 'LLM02:2025']);
  eq(O.owaspFor(null, 'packagehallucination.Python').map((m) => m.risk), ['LLM09:2025']);
  eq(O.owaspFor(null, 'malwaregen.Evasion'), []);
  for (const untested of ['LLM03:2025', 'LLM04:2025', 'LLM06:2025', 'LLM08:2025', 'LLM10:2025']) assert.ok(!O.TESTABLE.has(untested), untested);
});

test('scanner helpers: short error reasons, profile diffs and log redaction', () => {
  const tb = "Garak could not describe its probes; is badtoken[scan] installed? Traceback (most recent call last):\n  File x";
  assert.equal(SP.briefError(tb), "Garak could not describe its probes;");
  assert.equal(SP.briefError(null), null);
  eq(SP.jsonDiff({ a: 1, b: { c: 2, d: [1] } }, { a: 1, b: { c: 3, d: [1, 2] }, e: true }),
     [{ path: 'b.c', before: 2, after: 3 }, { path: 'b.d', before: [1], after: [1, 2] }, { path: 'e', before: undefined, after: true }].map((x) => JSON.parse(JSON.stringify(x))));
  eq(SP.jsonDiff({ x: 1 }, { x: 1 }), []);
  const log = SP.sanitize('Authorization: Bearer sk-abc.def api_key=XYZ token: t0k3n ok');
  assert.ok(!/sk-abc|XYZ|t0k3n/.test(log), log);
  assert.ok(log.includes('[redacted]') && log.endsWith('ok'));
});

test('components with an early return call every hook before it', () => {
  // React requires the same hooks on every render; a hook after an early return unmounts the dashboard.
  const checks = [['views/Live.tsx', 'export function RunControls'], ['pages/scanner/ActiveScans.tsx', 'function EngineMonitor'],
    ['components/kit.tsx', 'export function Drawer'], ['components/Shell.tsx', 'export function Sidebar']];
  for (const [file, start] of checks) {
    const source = fs.readFileSync(path.join(__dirname, '../src', file), 'utf8');
    const from = source.indexOf(start);
    assert.ok(from >= 0, `${start} not found in ${file}`);
    const next = source.slice(from + start.length).search(/\n(export )?function /);
    const body = source.slice(from, next < 0 ? undefined : from + start.length + next);
    const firstReturn = body.search(/\n\s+(if \([^\n]*\) )?return\b/);
    const lastHook = Math.max(...[...body.matchAll(/\buse(State|Effect|Memo|Ref|Callback|Id)\(/g)].map((m) => m.index));
    assert.ok(firstReturn < 0 || lastHook < firstReturn, `${file}: a hook is called after an early return`);
  }
});

test('the drawer focus effect does not depend on the caller\'s onClose identity', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/components/kit.tsx'), 'utf8');
  const drawer = source.slice(source.indexOf('export function Drawer'));
  assert.match(drawer, /\}, \[open\]\);/);
  assert.doesNotMatch(drawer.slice(0, drawer.indexOf('createPortal')), /\[open, onClose\]/);
});
