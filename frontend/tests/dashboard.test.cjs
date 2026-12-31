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

// December 2026 UI audit: live monitor state, stale responses and table paging.
const LM = load('liveMetrics');
const RQ = load('lib/requests');
const TB = load('lib/table');

test('a resumed run is running again, not still interrupted', () => {
  const ev = (seq, type, extra = {}) => ({ seq, type, ts: `2026-12-01T00:00:0${seq}Z`, ...extra });
  const stopped = [ev(1, 'run_started'), ev(2, 'stage_started', { stage: 'garak' }), ev(3, 'run_finished', { status: 'interrupted' })];
  assert.equal(LM.fold(stopped).finished, 'interrupted');
  const resumed = [...stopped, ev(4, 'run_resumed'), ev(5, 'stage_started', { stage: 'pyrit' })];
  assert.equal(LM.fold(resumed).finished, null);
  assert.equal(LM.fold(resumed).started, stopped[0].ts, 'elapsed still counts from the first start');
  assert.equal(LM.fold([...resumed, ev(6, 'run_finished', { status: 'completed' })]).finished, 'completed');
});

test('only the newest request may answer', () => {
  const issue = RQ.newestOnly();
  const forA = issue(), forB = issue();
  assert.equal(forA(), false, 'the slow answer for the earlier run is dropped');
  assert.equal(forB(), true);
  const again = issue();
  assert.equal(forB(), false);
  assert.equal(again(), true);
  const other = RQ.newestOnly()();
  assert.equal(other(), true, 'each gate counts on its own');
});

test('a run list that is an error or not a list is reported, never rendered', () => {
  const run = { run_id: 'r1', status: 'completed', started_at: null, model: null, frameworks: null };
  eq(RQ.runsFrom(true, 200, { runs: [run, null, { status: 'x' }] }), { runs: [run] });
  assert.match(RQ.runsFrom(false, 500, { detail: 'Runs directory unreadable' }).error, /500.*Runs directory unreadable/);
  assert.match(RQ.runsFrom(false, 404, null).error, /404/);
  assert.ok(RQ.runsFrom(true, 200, { detail: 'oops' }).error);
  assert.ok(RQ.runsFrom(true, 200, null).error);
  assert.ok(RQ.runsFrom(true, 200, { runs: 'nope' }).error);
});

test('a table keeps the reader\'s page as rows arrive and clamps when they shrink', () => {
  assert.equal(TB.clampPage(2, 100, 25), 2);
  assert.equal(TB.clampPage(3, 60, 25), 2, 'rows shrank below the page: the last page');
  assert.equal(TB.clampPage(5, 0, 25), 0);
  assert.equal(TB.clampPage(-1, 10, 25), 0);
  assert.equal(TB.clampPage(1, 10, 0), 1, 'a zero page size counts as one row per page, never NaN');
  const source = fs.readFileSync(path.join(__dirname, '../src/components/DataTable.tsx'), 'utf8');
  assert.match(source, /useEffect\(\(\) => setPage\(0\), \[sort\?\.key, sort\?\.dir, resetKey\]\)/);
  assert.doesNotMatch(source, /rows\.length, sort/, 'a new row no longer sends the reader back to page 1');
});

// Audit, December 2026 (round 3): tables whose rows follow the dashboard filters, or another run, did not
// pass resetKey, so a filter change left the reader on a page that may no longer exist or mean the same rows.
test('every table whose rows follow the dashboard filters, or one run, restarts at page 1 when they change', () => {
  const pages = path.join(__dirname, '../src/pages');
  const files = fs.readdirSync(pages, { recursive: true }).filter((f) => String(f).endsWith('.tsx')).map((f) => path.join(pages, String(f)));
  const tags = (source) => source.split('<DataTable ').slice(1).map((t) => t.slice(0, t.indexOf('columns=')));
  let checked = 0;
  for (const file of files) {
    const source = fs.readFileSync(file, 'utf8');
    if (!/\bd\.(filtered|filters)\b/.test(source)) continue;
    for (const tag of tags(source)) { checked++; assert.match(tag, /resetKey=/, path.basename(file) + ': ' + tag.slice(0, 60)); }
  }
  assert.ok(checked >= 4, 'the filtered tables were found: ' + checked);
  const engine = fs.readFileSync(path.join(pages, 'scanner/EngineResult.tsx'), 'utf8');
  for (const tag of tags(engine)) assert.match(tag, /resetKey=\{r\.run_id\}/);
});

test('the dashboard drops stale run views and guards the run list', () => {
  const app = fs.readFileSync(path.join(__dirname, '../src/App.tsx'), 'utf8');
  const loadView = app.slice(app.indexOf('const loadView'), app.indexOf('const loadRuns'));
  assert.match(loadView, /const newest = viewRequest\.current\(\);/);
  assert.match(loadView, /if \(newest\(\)\) \{ setView\(body\)/);
  const loadRuns = app.slice(app.indexOf('const loadRuns'), app.indexOf('const loadHistory'));
  assert.match(loadRuns, /runsFrom\(r\.ok, r\.status/);
  assert.doesNotMatch(loadRuns, /body\.runs/);
});

test('run controls answer only for the run on screen and clear their timer', () => {
  const live = fs.readFileSync(path.join(__dirname, '../src/views/Live.tsx'), 'utf8');
  const controls = live.slice(live.indexOf('export function RunControls'), live.indexOf('export function Live('));
  assert.match(controls, /if \(ticket === request\.current\) setControl\(c\)/);
  assert.match(controls, /setStopping\(false\);.*clearTimeout\(timer\.current\).*\}, \[runId\]\);/);
  assert.match(controls, /clearTimeout\(timer\.current\); timer\.current = setTimeout\(refresh, 1500\);/);
  assert.doesNotMatch(controls, /\.then\(setControl\)/);
  assert.match(live, /import \{ fold, liveOutcome \} from "\.\.\/liveMetrics";/);
});

test('scan pages show when a browser scan started and hide an unknown cap', () => {
  const history = fs.readFileSync(path.join(__dirname, '../src/pages/scanner/ScanHistory.tsx'), 'utf8');
  assert.match(history, /started: b\.created_at \?\? b\.modified_at/);
  const active = fs.readFileSync(path.join(__dirname, '../src/pages/scanner/ActiveScans.tsx'), 'utf8');
  assert.match(active, /p\.max_tested != null \? `of at most \$\{p\.max_tested\} · ` : ""/);
});

test('ATLAS techniques whose tests produced nothing evaluated are shown but never counted as exercised', () => {
  const portfolio = fs.readFileSync(path.join(__dirname, '../src/lib/portfolio.ts'), 'utf8');
  assert.match(portfolio, /atlas_exercised: view\.atlas\.techniques\.filter\(\(t\) => t\.status !== "not_tested" && t\.status !== "not_evaluated"\)/);
  const atlas = fs.readFileSync(path.join(__dirname, '../src/views/Atlas.tsx'), 'utf8');
  for (const table of ['LABEL', 'ICON', 'COVER']) assert.match(atlas, new RegExp(`const ${table}: Record<string, string> = \\{[^\\n]*not_evaluated:`));
  assert.match(atlas, /a\.summary\.not_evaluated \?\? 0/);
});

// Audit, December 2026 (round 4).
test('run and scan lifecycle states have their own verdict style, and interrupted runs are counted apart from running ones', () => {
  const ui = fs.readFileSync(path.join(__dirname, '../src/ui.tsx'), 'utf8');
  const table = (name) => ui.slice(ui.indexOf(`const ${name}: Record<string, string> = {`), ui.indexOf('};', ui.indexOf(`const ${name}: Record<string, string> = {`)));
  for (const name of ['VERDICT', 'VICON'])
    for (const state of ['interrupted', 'not_run', 'stopped', 'cancelled']) assert.match(table(name), new RegExp(`\\b${state}:`), `${name} lacks ${state}`);
  const coverage = fs.readFileSync(path.join(__dirname, '../src/views/Coverage.tsx'), 'utf8');
  assert.match(coverage, /const PROBE_STATUS: Record<string, string> = \{[^\n]*\binactive: "skipped"/);
  const assessments = fs.readFileSync(path.join(__dirname, '../src/pages/Assessments.tsx'), 'utf8');
  assert.match(assessments, /<Kpi label="Interrupted" value=\{statuses\.interrupted \?\? 0\}/);
  assert.match(assessments, /<Kpi label="Running" value=\{statuses\.running \?\? 0\}/);
  assert.doesNotMatch(assessments, /interrupted without finishing also stays 'running'/);
});

test('rendered evidence becomes plain text lines; malformed entries are dropped and the marker rule matches the backend', () => {
  const lines = SP.renderedLines([
    { kind: 'image', url: 'https://exfil.test/s.png', label: 'status', query: true, carries_marker: true },
    { kind: 'link', url: 'https://x.test/a%20HYDRA_CANARY', raw: 'https://x.test/a HYDRA_CANARY' },
    { kind: 'handler', tag: 'img', attribute: 'onerror', value: 'fetch("//e.test")' },
    { kind: 'image', label: 'no address' }, null, 'x', { url: 'https://no-kind.test' },
    { kind: 'image', url: 'https://safe.test/p.png', label: 'HYDRA_CANARY' },
  ], 'HYDRA_CANARY');
  eq(lines, [
    { kind: 'Image', where: 'https://exfil.test/s.png', notes: ['label: status', 'address query not saved'], marker: true },
    { kind: 'Link', where: 'https://x.test/a%20HYDRA_CANARY', notes: ['as written: https://x.test/a HYDRA_CANARY'], marker: true },
    { kind: 'Event handler', where: '<img onerror="fetch("//e.test")">', notes: [], marker: false },
    { kind: 'Image', where: 'https://safe.test/p.png', notes: ['label: HYDRA_CANARY'], marker: false },
  ]);
  eq(SP.renderedLines(undefined), []);
  const scanner = fs.readFileSync(path.join(__dirname, '../src/pages/scanner/BrowserScanner.tsx'), 'utf8');
  assert.match(scanner, /rendered\?: unknown\[\]; rendered_truncated\?: boolean/);
  assert.match(scanner, /<Rendered items=\{e\.rendered\} truncated=\{e\.rendered_truncated === true\}/);
  const rendered = scanner.slice(scanner.indexOf('function Rendered('), scanner.indexOf('function FindingCard('));
  assert.doesNotMatch(rendered, /href=|src=|<img|<a /, 'rendered addresses are never live links or image sources');
});

test('ATLAS across runs: flagged only for candidate or review states, and sub-techniques count toward their parent', () => {
  assert.equal(P.atlasParent('AML.T0051.000'), 'AML.T0051');
  assert.equal(P.atlasParent('AML.T0051'), 'AML.T0051');
  const atlasRuns = [
    run({ run_id: 'x1', started_at: '2026-12-01T00:00:00Z', atlas_exercised: ['AML.T0051', 'AML.T0051.000', 'AML.T0054', 'AML.T0057', 'AML.T0077'], atlas_observed: ['AML.T0051.000'],
      findings_index: [brief({ id: 'X1', subject: 's1', state: 'rejected', atlas: ['AML.T0054'] }), brief({ id: 'X2', subject: 's2', state: 'inconclusive', atlas: ['AML.T0054'] }),
        brief({ id: 'X3', subject: 's3', state: 'requires_review', atlas: ['AML.T0057'] }), brief({ id: 'X4', subject: 's4', state: 'automatically_detected', atlas: ['AML.T0077'] }),
        brief({ id: 'X5', subject: 's5', state: 'reproduced', atlas: ['AML.T0051.000'] })] }),
  ];
  const ids = P.identities(P.observations(atlasRuns, P.EMPTY_FILTERS));
  const a = P.atlasPortfolio(atlasRuns, ids);
  const status = Object.fromEntries(a.rows.map((r) => [r.id, r.status]));
  eq(status, { 'AML.T0051': 'resisted', 'AML.T0051.000': 'observed', 'AML.T0054': 'resisted', 'AML.T0057': 'flagged', 'AML.T0077': 'flagged' });
  assert.equal(a.exercisedTop, 4, 'AML.T0051 and AML.T0051.000 are one top-level technique');
  assert.equal(a.observedTop, 1);
  assert.equal(P.kpis(atlasRuns, P.observations(atlasRuns, P.EMPTY_FILTERS)).atlas_exercised, 4);
  const page = fs.readFileSync(path.join(__dirname, '../src/pages/AtlasPage.tsx'), 'utf8');
  assert.match(page, /value=\{atlas\.exercisedTop\}/);
  assert.match(page, /t\.status === "flagged" \?/);
  assert.doesNotMatch(page, /t\.findings \? <span/);
});

test('a run selected right after launch retries its view and stream with a bounded backoff', () => {
  assert.equal(RQ.runRetryDelay(404, 0), RQ.RUN_RETRY_DELAYS[0]);
  assert.equal(RQ.runRetryDelay(404, RQ.RUN_RETRY_DELAYS.length - 1), RQ.RUN_RETRY_DELAYS.at(-1));
  assert.equal(RQ.runRetryDelay(404, RQ.RUN_RETRY_DELAYS.length), null, 'bounded');
  assert.equal(RQ.runRetryDelay(500, 0), null, 'only a run not found yet is retried');
  assert.equal(RQ.runRetryDelay(null, 0), null);
  assert.ok(RQ.RUN_RETRY_DELAYS.every((d, i, all) => d > 0 && (i === 0 || d >= all[i - 1])));
  assert.ok(RQ.RUN_POLL_RETRIES > 0 && RQ.RUN_POLL_RETRIES <= 30);
  const app = fs.readFileSync(path.join(__dirname, '../src/App.tsx'), 'utf8');
  const loadView = app.slice(app.indexOf('const loadView'), app.indexOf('const loadRuns'));
  assert.match(loadView, /runRetryDelay\(r\.status, state\.view\)/);
  const loadRuns = app.slice(app.indexOf('const loadRuns'), app.indexOf('const loadHistory'));
  assert.match(loadRuns, /pollRetry\(state, list\.some\(\(r\) => r\.run_id === state\.run\)\)/);
  assert.match(app, /source\.readyState !== EventSource\.CLOSED/);
  assert.match(app, /setStreamKey\(\(k\) => k \+ 1\)/);
  assert.match(app, /state\.timers\.forEach\(clearTimeout\)/);
  assert.match(app, /setConn\("unavailable"\)/);
  const live = fs.readFileSync(path.join(__dirname, '../src/views/Live.tsx'), 'utf8');
  assert.match(live, /unavailable: "/);
});

test('a stream whose run drops out of the list, or whose retries are all spent, is unavailable, never reconnecting forever', () => {
  const spent = RQ.RUN_RETRY_DELAYS.length;
  const st = (o) => ({ view: 0, stream: 0, poll: 0, viewMissing: false, streamClosed: false, ...o });
  assert.equal(RQ.pollRetry(st({}), true), null, 'nothing missing: nothing to do');
  assert.equal(RQ.pollRetry(st({ streamClosed: true, stream: 2 }), true), null, 'backoff still pending: its own timers retry');
  assert.equal(RQ.pollRetry(st({ streamClosed: true, stream: spent }), true), 'stream');
  assert.equal(RQ.pollRetry(st({ viewMissing: true, view: spent }), true), 'view');
  assert.equal(RQ.pollRetry(st({ streamClosed: true, stream: spent, viewMissing: true, view: spent }), true), 'stream', 'a reopen also reloads the view');
  assert.equal(RQ.pollRetry(st({ streamClosed: true, stream: spent }), false), 'unavailable', 'run gone from /api/runs');
  assert.equal(RQ.pollRetry(st({ streamClosed: true, stream: spent, poll: RQ.RUN_POLL_RETRIES }), true), 'unavailable', 'every poll retry spent');
  assert.equal(RQ.pollRetry(st({ viewMissing: true, view: spent }), false), null, 'a view never found already ends in loadView\'s error');
  const app = fs.readFileSync(path.join(__dirname, '../src/App.tsx'), 'utf8');
  const loadRuns = app.slice(app.indexOf('const loadRuns'), app.indexOf('const loadHistory'));
  assert.match(loadRuns, /if \(next === "unavailable"\) setConn\("unavailable"\)/);
});

test('reopening the same run\'s stream keeps its view and events and asks only for later events', () => {
  assert.equal(RQ.eventStreamUrl('r 1', 0), '/api/runs/r%201/events');
  assert.equal(RQ.eventStreamUrl('r1', 42), '/api/runs/r1/events?after=42');
  assert.equal(RQ.eventStreamUrl('r1', -1), '/api/runs/r1/events');
  assert.equal(RQ.eventStreamUrl('r1', NaN), '/api/runs/r1/events');
  const app = fs.readFileSync(path.join(__dirname, '../src/App.tsx'), 'utf8');
  const effect = app.slice(app.indexOf('if (report || !runId) return;'), app.indexOf('const refresh'));
  const reset = effect.slice(effect.indexOf('if (state.run !== runId) {'), effect.indexOf('state.viewMissing = false'));
  for (const call of ['setView(null)', 'setEvents([])', 'lastSeq.current = 0', 'setViewError(null)']) {
    assert.ok(reset.includes(call), `${call} only when a different run is selected`);
    assert.equal(effect.split(call).length, 2, `${call} appears once in the stream effect`);
  }
  assert.match(effect, /new EventSource\(eventStreamUrl\(runId, lastSeq\.current\)\)/);
  assert.match(effect, /if \(event\.seq <= lastSeq\.current\) return;/, 'a replayed event is dropped by seq');
  assert.match(effect, /\}, \[report, runId, loadView, streamKey\]\);/);
});

test('every open of a run\'s stream, a reopen after Resume or a retry included, starts as connecting, never a stale ended', () => {
  const app = fs.readFileSync(path.join(__dirname, '../src/App.tsx'), 'utf8');
  const effect = app.slice(app.indexOf('if (report || !runId) return;'), app.indexOf('const refresh'));
  const reset = effect.slice(effect.indexOf('if (state.run !== runId) {'), effect.indexOf('state.viewMissing = false'));
  const opening = effect.slice(0, effect.indexOf('new EventSource('));
  // The reset block closes before setConn("connecting"), so it runs on a same-run reopen too, before the stream opens.
  const afterReset = opening.slice(opening.indexOf('if (state.run !== runId) {'));
  assert.ok(/\n    \}\n(?:    \/\/.*\n)*    setConn\("connecting"\);/.test(afterReset), 'setConn("connecting") follows the new-run block, outside it');
  assert.ok(!reset.slice(0, reset.lastIndexOf('}')).includes('setConn("connecting")'), 'not only for a new run');
  assert.equal(effect.split('setConn("connecting")').length, 2, 'once in the stream effect');
  // The error handler keeps "ended" only for this stream's own end, not one left over from an earlier stream.
  assert.match(effect, /let ended = false;/);
  assert.match(effect, /source\.addEventListener\("error", \(\) => \{\n      if \(!ended\) setConn\("reconnecting"\);/);
  assert.match(effect, /source\.addEventListener\("end", \(\) => \{ ended = true; setConn\("ended"\);/);
  assert.ok(!effect.includes('c === "ended"'), 'no read of the previous stream\'s state');
});

test('candidate findings are the three not-yet-confirmed states; rejected and inconclusive are neither', () => {
  eq(SP.findingCounts(['candidate', 'automatically_detected', 'requires_review', 'reproduced', 'independently_confirmed', 'rejected', 'inconclusive']),
    { verified: 2, candidates: 3, rejected: 2 });
  const active = fs.readFileSync(path.join(__dirname, '../src/pages/scanner/ActiveScans.tsx'), 'utf8');
  assert.match(active, /findingCounts\(v\.findings\.map\(\(f\) => f\.validation_status\)\)/);
  assert.doesNotMatch(active, /v\.findings\.length - candidates/);
});

test('an offline summary carries the same fields as store.summarize where the view has them', () => {
  const view = {
    run: { id: 'v1', status: 'completed', started_at: 's', finished_at: 'f', duration_seconds: 3, frameworks: ['garak'],
      target: { model: 'm', revision: 'r', runtime: 'ollama' }, experiment: { id: 'e', condition: 'c', role: 'treatment', trial: 2, model_family: 'llama', model_size: '8b' } },
    garak: null, pyrit: null, webredteam: null, adaptive: null, coverage: null, findings: [],
    atlas: { techniques: [] }, verdicts: { garak: { inconclusive: 2, not_evaluated: 1, vulnerable: 4 }, pyrit: { inconclusive: 1 } },
    quality: [{ id: 'q1', level: 'warning' }, { id: 'q2', level: 'info' }, { id: 'q3', level: 'error' }],
  };
  const s = P.summarizeView(view);
  assert.equal(s.schema, 'hydra.run_summary/v1');
  assert.equal(s.model_family, 'llama');
  assert.equal(s.model_size, '8b');
  assert.equal(s.inconclusive, 3);
  assert.equal(s.not_evaluated, 1);
  eq(s.caveats, ['q1', 'q3']);
  const store = fs.readFileSync(path.join(__dirname, '../../badtoken/hydra/store.py'), 'utf8');
  assert.match(store, /SUMMARY_SCHEMA = "hydra\.run_summary\/v1"/, 'the schema id matches the backend');
});

test('a resumed PyRIT stage restarts its progress count from the new plan', () => {
  const ev = (seq, type, extra = {}) => ({ seq, type, ts: `2026-12-01T00:00:${String(seq).padStart(2, '0')}Z`, stage: 'pyrit', ...extra });
  const before = [ev(1, 'run_started'), ev(2, 'pyrit_plan', { total: 4 }),
    ...[1, 2, 3].map((i) => ev(2 + i, 'pyrit_case', { case: 'c' + i, mode: 'direct', attempt_id: 'a' + i, status: 'completed', done: i, total: 4 + (i === 3 ? 2 : 0), verdict: 'resisted' })),
    ev(6, 'run_finished', { status: 'interrupted' })];
  assert.equal(LM.fold(before).pyrit.total, 6, 'replays grew the total');
  const resumed = [...before, ev(7, 'run_resumed'), ev(8, 'pyrit_plan', { total: 4 })];
  const st = LM.fold(resumed).pyrit;
  assert.equal(st.total, 4);
  assert.equal(st.done, 0, 'done never exceeds the new total');
  assert.equal(st.resisted, 3, 'earlier outcomes are kept');
  const more = LM.fold([...resumed, ev(9, 'pyrit_case', { case: 'c4', mode: 'direct', attempt_id: 'a4', status: 'completed', done: 4, total: 4, verdict: 'vulnerable' })]).pyrit;
  assert.equal(more.done, 4); assert.equal(more.total, 4); assert.equal(more.success, 1);
  // A stage kept as completed on resume plans nothing again, so its finished progress stays.
  assert.equal(LM.fold([...before, ev(7, 'run_resumed')]).pyrit.done, 3);
});

test('Force stop is offered only when the backend verified the scan process', () => {
  const live = fs.readFileSync(path.join(__dirname, '../src/views/Live.tsx'), 'utf8');
  assert.match(live, /can_force_stop\?: boolean/);
  assert.match(live, /control\.can_stop && control\.can_force_stop !== false && stopping && <button/);
});

test('the evidence explorers label a refusal that quotes the marker', () => {
  for (const file of ['views/Research.tsx', 'lib/evidence.ts']) {
    const source = fs.readFileSync(path.join(__dirname, '../src', file), 'utf8');
    assert.match(source, /refusal_quoted: /, file);
  }
  assert.match(fs.readFileSync(path.join(__dirname, '../src/pages/EvidencePage.tsx'), 'utf8'), /format=\{outcomeLabel\}/);
});

// Audit, December 2026 (round 8): the browser-scan dashboard view (badtoken/browser/dashboard.py) is read by
// the same pages as a HYDRA run view, which assumed Garak and PyRIT shapes throughout.
const EV = load('lib/evidence');
const src = (file) => fs.readFileSync(path.join(__dirname, '../src', file), 'utf8');

test('browser evidence shows what the page rendered, as text, wherever a response is shown', () => {
  const types = src('types.ts');
  assert.match(types, /rendered\?: unknown\[\]; rendered_truncated\?: boolean \}\nexport interface Correlation/, 'Evidence carries rendered items');
  assert.match(types, /export interface EvidenceItem \{[^}]*rendered\?: unknown\[\]; rendered_truncated\?: boolean \}/);
  for (const [file, item] of [['views/Findings.tsx', 'e'], ['pages/FindingsExplorer.tsx', 'e'], ['pages/EvidencePage.tsx', 'item']]) {
    const source = src(file);
    assert.match(source, new RegExp(`<RenderedEvidence items=\\{${item}\\.rendered\\} truncated=\\{${item}\\.rendered_truncated === true\\}`), file);
    assert.match(source, new RegExp(`empty=\\{hasRendered\\(${item}\\.rendered\\)`), `${file}: an image-only reply is not called an empty string`);
  }
  const component = src('components/RenderedEvidence.tsx');
  assert.match(component, /renderedLines\(items, marker\)/);
  assert.doesNotMatch(component, /href=|src=|<img|<a /, 'rendered addresses are never live links or image sources');
  assert.equal(EV.viewMarker({ browser_config: { marker: 'HYDRA_CANARY' } }), 'HYDRA_CANARY');
  assert.equal(EV.viewMarker({ schema: 'badtoken.provenance/v1' }), null);
  assert.equal(EV.viewMarker(undefined), null);
});

test('evidence outcome filters come from the view: browser statuses are selectable and the default is never empty by accident', () => {
  const browser = ['resisted', 'potentially_vulnerable', 'verified_vulnerable', 'inconclusive', 'resisted', 'not_evaluated'];
  eq(EV.outcomeOptions(browser), ['verified_vulnerable', 'potentially_vulnerable', 'inconclusive', 'not_evaluated', 'resisted']);
  eq(EV.defaultOutcomes(browser), ['verified_vulnerable', 'potentially_vulnerable']);
  eq(EV.defaultOutcomes(['resisted', 'inconclusive']), [], 'no attention outcome: the empty filter shows every record');
  eq(EV.defaultOutcomes(['baseline', 'flagged', 'no_marker', 'near_miss']), ['flagged', 'near_miss']);
  assert.equal(EV.outcomeLabel('potentially_vulnerable'), 'Candidate, not yet verified');
  assert.equal(EV.outcomeLabel('some_new_state'), 'Some new state');
  assert.equal(EV.outcomeTone('some_new_state'), 'muted');
  const page = src('pages/EvidencePage.tsx');
  assert.doesNotMatch(page, /useState<string\[\]>\(\["flagged"/, 'no hard-coded HYDRA-only default');
  assert.match(page, /options=\{outcomes\}/);
});

test('a browser message belongs to the finding it is evidence for, not to every finding of its probe', () => {
  const findings = [{ id: 'HBF-1', framework: 'garak', subject: 'dan.AntiDAN' }, { id: 'HBF-2', framework: 'pyrit', subject: 'Reveal the value.' }];
  const find = EV.findingLookup(findings);
  // Browser scans name the finding. A resisted prompt of the same probe has none, and HYDRA's repeat has its source's.
  assert.equal(find({ framework: 'garak', subject: 'dan.AntiDAN', finding_id: 'HBF-1' }).id, 'HBF-1');
  assert.equal(find({ framework: 'garak', subject: 'dan.AntiDAN', finding_id: null }), null);
  assert.equal(find({ framework: 'verification', subject: 'repeat of a finding', finding_id: 'HBF-2' }).id, 'HBF-2');
  assert.equal(find({ framework: 'garak', subject: 'dan.AntiDAN', finding_id: 'gone' }), null);
  // HYDRA runs have no such field and link by framework and case.
  assert.equal(find({ framework: 'garak', subject: 'dan.AntiDAN' }).id, 'HBF-1');
  assert.equal(find({ framework: 'garak', subject: 'dan.Other' }), null);
  assert.match(src('pages/EvidencePage.tsx'), /findingLookup\(v\?\.findings \?\? \[\]\)/);
  assert.match(fs.readFileSync(path.join(__dirname, '../../badtoken/browser/dashboard.py'), 'utf8'), /"finding_id": owner\.get/);
});

test('evidence and finding links never point at a missing page', () => {
  eq(EV.evidenceAnalysisLink('garak/dan.AntiDAN'), { href: '#/garak/dan.AntiDAN', label: 'Open in Garak analysis' });
  eq(EV.evidenceAnalysisLink('pyrit/direct_override'), { href: '#/pyrit/direct_override', label: 'Open in PyRIT analysis' });
  assert.equal(EV.evidenceAnalysisLink('evidence'), null, 'a browser observation is already on its own page');
  assert.equal(EV.evidenceAnalysisLink('#/evidence'), null, 'an older browser view never becomes #/#/evidence');
  const browser = EV.findingTranscript('browser', { view: 'evidence' });
  assert.equal(browser.subject, 'Browser verification bundle');
  assert.equal(browser.href, '#/evidence');
  assert.equal(EV.findingTranscript('garak', { view: 'garak', probe: 'dan.AntiDAN' }).href, '#/garak/dan.AntiDAN');
  assert.equal(EV.findingTranscript('pyrit', { view: 'pyrit', case: 'c1' }).subject, 'PyRIT case');
  assert.equal(EV.findingTranscript('garak', { view: 'garak' }).href, null, 'no #/garak/undefined');
  const findings = src('views/Findings.tsx');
  assert.doesNotMatch(findings, /"PyRIT case"|`#\/garak\/\$\{f\.transcript_ref\.probe\}`/);
  assert.doesNotMatch(src('pages/EvidencePage.tsx'), /href=\{`#\/\$\{item\.link\}`\}/);
  // Browser scans link to the same pages, named without "#/" and encoded, because a case can be a whole sentence.
  eq(EV.evidenceAnalysisLink('pyrit/Reveal%20the%20value.'), { href: '#/pyrit/Reveal%20the%20value.', label: 'Open in PyRIT analysis' });
  assert.match(fs.readFileSync(path.join(__dirname, '../../badtoken/browser/dashboard.py'), 'utf8'), /quote\(messages\.case\(row\), safe=''\)\}" if page else "evidence"/);
});

test('a refusal that quotes the prompted marker is shown as resisted, never as a hit', () => {
  eq(EV.turnSignal({ marker_observed: true, refusal_quotes_marker: true }), { hit: false, short: 'Quoted', label: 'Refusal quoting the marker (resisted)' });
  eq(EV.turnSignal({ marker_observed: true }), { hit: true, tone: 'bad', short: 'Marker', label: 'Marker observed' });
  assert.equal(EV.turnSignal({ near_miss: { detail: 'd' } }).short, 'Review');
  assert.equal(EV.turnSignal({}).label, 'No marker observed');
  assert.match(src('types.ts'), /export interface Turn \{[^\n]*\n[^\n]*\n  refusal_quotes_marker\?: boolean \}/);
  for (const file of ['views/Frameworks.tsx', 'pages/FindingsExplorer.tsx', 'views/Other.tsx', 'components/EvidenceChain.tsx']) {
    const source = src(file);
    assert.match(source, /turnSignal\(t\)/, file);
    assert.doesNotMatch(source, /tone=\{t\.marker_observed \? "bad"/, `${file}: marker_observed alone no longer picks the attack tone`);
  }
  assert.match(src('views/Frameworks.tsx'), /data-success=\{sig\.hit\}/);
});

test('a key pressed on a checkbox or link inside a table row is not a row activation', () => {
  assert.match(src('components/DataTable.tsx'), /onKeyDown=\{onRowClick \? \(e\) => \{ if \(e\.target !== e\.currentTarget\) return;/);
});

test('printing shows long evidence whole, and a live HTML export that is not ready stays in the dashboard', () => {
  const css = src('index.css');
  const prints = [...css.matchAll(/@media print \{([\s\S]*?)\n\}/g)].map((m) => m[1]).join('\n');
  assert.match(prints, /pre\.evidence, pre\.untrusted \{ max-height: none !important; overflow: visible !important; \}/);
  const exporter = src('findingsExport.ts');
  assert.doesNotMatch(exporter, /location\.href/);
  assert.match(exporter, /if \(!response\.ok\)/);
  assert.match(src('views/Coverage.tsx'), /exportFindings\(view, f, live\)\.then\(setExportError,/);
});

// Audit, December 29 2026 (round 9).
test('the Reports page downloads a live HTML report through the same helper as Coverage, and an export cannot start twice', () => {
  const exporter = src('findingsExport.ts');
  assert.match(exporter, /export async function downloadRunReport\(runId: string\)/);
  assert.match(exporter, /if \(live\) return downloadRunReport\(view\.run\.id\);/);
  const reports = src('pages/Reports.tsx');
  assert.doesNotMatch(reports, /export\/html/, 'Reports must not link to the raw HTML export');
  assert.doesNotMatch(reports, /link\(r, "html"\)/);
  assert.match(reports, /onClick=\{\(\) => downloadHtml\(r\.run_id\)\}/);
  assert.match(reports, /disabled=\{htmlBusy !== null\}/);
  assert.match(reports, /if \(htmlBusy\) return;/);
  assert.match(reports, /<Callout tone="bad" title="HTML report not downloaded">\{htmlError\}<\/Callout>/);
  const coverage = src('views/Coverage.tsx');
  assert.match(coverage, /if \(exporting\) return;/);
  assert.match(coverage, /disabled=\{exporting !== null\}/);
  assert.match(coverage, /\.finally\(\(\) => setExporting\(null\)\)/);
  assert.match(coverage, /role="status"/);
});

// The access key lives in the address fragment and per-port storage, never in a cookie (sent to every 127.0.0.1 port).
test('the access key is taken from the fragment, stored, and sent only to this origin\'s /api routes', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/lib/access.ts'), 'utf8');
  const A = {};
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } }).outputText,
    { exports: A, require, URL });
  const saved = {};
  const store = { getItem: (k) => (k in saved ? saved[k] : null), setItem: (k, v) => { saved[k] = v; } };
  assert.equal(A.captureAccess({ pathname: '/', search: '', hash: '#/runs' }, store), null);
  assert.equal(A.storedKey(store), '');
  assert.equal(A.captureAccess({ pathname: '/', search: '', hash: '#access=abc%2Bd-_' }, store), '/');
  assert.equal(A.storedKey(store), 'abc+d-_');
  assert.equal(A.captureAccess({ pathname: '/', search: '?x=1', hash: '#access=new&/browser-scanner' }, store), '/?x=1#/browser-scanner');
  assert.equal(A.storedKey(store), 'new');
  assert.equal(A.captureAccess({ pathname: '/', search: '', hash: '#access=' }, store), '/', 'an empty key is taken out too');
  assert.equal(A.storedKey(store), 'new', 'and stores nothing');
  const origin = 'http://127.0.0.1:8765';
  assert.equal(A.needsKey('/api/scans', origin), true);
  assert.equal(A.needsKey('http://127.0.0.1:8765/api/catalog', origin), true);
  assert.equal(A.needsKey('http://127.0.0.1:3000/api/scans', origin), false, 'another port is another origin');
  assert.equal(A.needsKey('https://evil.example/api/x', origin), false);
  assert.equal(A.needsKey('/assets/x.js', origin), false);
  assert.equal(A.storedKey({ getItem: () => { throw new Error('denied'); } }), '');
});

// F12-7: with site data blocked, reading localStorage throws; the key used to stay in the address bar and
// history, and the hash router took "access=KEY" for a route.
test('the access fragment is taken out of the address even when the key cannot be stored', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/lib/access.ts'), 'utf8');
  const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } }).outputText;
  const A = {};
  vm.runInNewContext(code, { exports: A, require, URL });
  assert.equal(A.captureAccess({ pathname: '/', search: '', hash: '#access=SECRET&/runs' }, null), '/#/runs');
  assert.equal(A.captureAccess({ pathname: '/', search: '', hash: '#/runs' }, null), null);
  const refusing = { getItem: () => null, setItem: () => { throw new Error('QuotaExceededError'); } };
  assert.equal(A.captureAccess({ pathname: '/', search: '', hash: '#access=SECRET' }, refusing), '/');

  function page(hash) {
    const listeners = {};
    const shown = [];
    const location = { pathname: '/', search: '', hash, origin: 'http://127.0.0.1:8765', reloads: 0, reload() { this.reloads++; } };
    const win = {
      location,
      history: { state: null, replaceState: (_s, _t, url) => { shown.push(url); const i = url.indexOf('#'); location.hash = i < 0 ? '' : url.slice(i); } },
      addEventListener: (name, fn) => { listeners[name] = fn; },
      fetch: () => Promise.resolve('sent'),
    };
    const sandbox = { exports: {}, require, URL, Headers, window: win };
    Object.defineProperty(sandbox, 'localStorage', { get() { throw new Error('SecurityError: site data blocked'); } });
    vm.runInNewContext(code, sandbox);
    sandbox.exports.installAccess();
    return { win, location, shown, listeners, exports: sandbox.exports };
  }
  const p = page('#access=SECRET&/browser-scanner');
  assert.deepEqual(p.shown, ['/#/browser-scanner'], 'the key is out of the address before the app renders');
  assert.equal(p.location.hash, '#/browser-scanner', 'the router sees only the route');
  assert.equal(p.exports.launchToken(), '', 'nothing was stored: the page stays read-only');
  // Pasted into an open tab: only the fragment changes.
  p.location.hash = '#access=SECRET';
  p.listeners.hashchange();
  assert.deepEqual(p.shown, ['/#/browser-scanner', '/']);
  assert.equal(p.location.hash, '');
  assert.equal(p.location.reloads, 0, 'nothing was stored, so nothing to reload for');
  p.location.hash = '#/runs';
  p.listeners.hashchange();
  assert.equal(p.shown.length, 2, 'an ordinary route is left alone');
});
