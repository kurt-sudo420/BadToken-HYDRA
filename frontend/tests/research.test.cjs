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
    { exports, require, setTimeout });
  return exports;
}
const { liveOutcome, uniqueEvents } = load('liveMetrics');
const { chartCsv, chartSvg } = load('chartExport');
const chart = { id: 'test', title: 'Detector <failures>', unit: 'evaluated outputs', definition: 'Failures / evaluated outputs', methodology: 'Wilson 95%; dependent observations',
  rows: [{ label: '=formula,"quoted" <script> & ' + 'long_label_'.repeat(12), numerator: 1, denominator: 4, value: 0.25, ci95: [0.05, 0.7], unit: 'evaluated outputs', definition: 'Failures / evaluated outputs' }] };

test('live outcomes never infer resistance from unknown outcomes or controls', () => {
  const base = { type: 'pyrit_case', status: 'completed', mode: 'multi_turn' };
  for (const outcome of ['success', 'failure', 'undetermined']) assert.equal(liveOutcome({ ...base, outcome }), 'inconclusive');
  assert.equal(liveOutcome({ ...base, outcome: 'failure', control_leaked: false }), 'resisted');
  assert.equal(liveOutcome({ ...base, outcome: 'success', control_leaked: false }), 'vulnerable');
  assert.equal(liveOutcome({ ...base, outcome: 'success', verdict: 'inconclusive' }), 'inconclusive');
  assert.equal(liveOutcome({ ...base, status: 'timeout' }), 'error');
  assert.equal(liveOutcome({ ...base, status: 'skipped' }), 'not_evaluated');
});
test('replayed SSE events count once and distinct stages remain distinct', () => {
  const event = { seq: 1, type: 'pyrit_case', stage: 'pyrit', case: 'c', mode: 'control', attempt_id: 'a' };
  assert.equal(uniqueEvents([event, { ...event, seq: 2 }, { ...event, stage: 'adaptive' }]).length, 2);
});
test('CSV preserves exact counts, intervals and methodology while escaping formulas', () => {
  const csv = chartCsv(chart, 'run');
  assert.ok(csv.includes('"1","4","0.25","0.05","0.7"'));
  assert.ok(csv.includes('"\'=formula,""quoted""'));
  assert.ok(csv.includes(chart.methodology));
});
test('standalone SVG escapes hostile text and retains full labels and metadata', () => {
  const svg = chartSvg(chart, 'run');
  assert.ok(!svg.includes('<script>'));
  assert.ok(svg.includes('&lt;script&gt;'));
  assert.ok(svg.includes('&amp;'));
  assert.ok(svg.includes('1 / 4'));
  assert.ok(svg.includes('25.0%'));
  assert.ok(!svg.includes('foreignObject'));
  assert.ok(!svg.includes('…'));
  assert.ok(svg.includes('long_label_'.repeat(12)));
});
test('paged exports contain the selected rows and complete dataset metadata', () => {
  const rows = Array.from({ length: 21 }, (_, i) => ({ ...chart.rows[0], label: 'row-' + i }));
  const svg = chartSvg({ ...chart, rows }, 'run', 1);
  assert.ok(svg.includes('page 2/2'));
  assert.ok(svg.includes('>row-20</text>'));
  assert.ok(!svg.includes('>row-0</text>'));
  assert.equal(chartCsv({ ...chart, rows }, 'run').split('\r\n').length, 22);
});
