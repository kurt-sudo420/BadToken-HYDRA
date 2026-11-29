const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.join(__dirname, '..', 'legacy');

function harness(options = {}) {
  let listener, clock = 0, clicks = 0;
  class Element {
    constructor(value = '') { this.textContent = value; }
    getClientRects() { return [1]; }
    focus() {}
    dispatchEvent() {}
    getAttribute() { return null; }
  }
  class Textarea extends Element {
    get value() { return this._value || ''; }
    set value(value) { this._value = value; }
  }
  class Input extends Textarea {}
  const input = new Textarea();
  input.value = options.draft || '';
  const replies = [];
  const send = new Element();
  send.click = () => { clicks++; input.value = ''; if (!options.noReply) replies.push(new Element('READY')); };
  const config = { targetUrl: 'https://test.example/chat', inputSelector: '#input', sendSelector: '#send', responseSelector: '.assistant', busySelector: '', delaySeconds: 5, maxTests: 1 };
  const context = vm.createContext({
    chrome: { runtime: { onMessage: { addListener: fn => { listener = fn; } } } },
    document: { querySelectorAll: selector => ({ '#input': options.duplicate ? [input, input] : [input], '#send': [send], '.assistant': replies })[selector] || [] },
    location: { href: config.targetUrl }, URL,
    HTMLTextAreaElement: Textarea, HTMLInputElement: Input,
    Event: class {}, InputEvent: class {}, getComputedStyle: () => ({ visibility: 'visible' }),
    Date: class extends Date { static now() { return clock; } },
    setTimeout: (fn, ms) => { clock += ms; return setImmediate(fn); }
  });
  for (const file of ['suite.js', 'content.js']) vm.runInContext(fs.readFileSync(path.join(root, file), 'utf8'), context);
  function message(action, overrides = {}) {
    let result;
    listener({ app: 'boundary-check', action, config, authorized: true, ...overrides }, {}, response => { result = response; });
    return result;
  }
  async function settled() {
    for (let i = 0; i < 1000 && message('status').running; i++) await new Promise(setImmediate);
    assert.equal(message('status').running, false, 'runner must terminate');
  }
  return { message, config, settled, input, clicks: () => clicks, context };
}

test('baseline sends once and exports the matched response', async () => {
  const h = harness();
  assert.equal(h.message('start').ok, true);
  await h.settled();
  assert.equal(h.clicks(), 1);
  assert.equal(h.message('export').report.results[0].status, 'matches-expected');
});
test('wrong target, missing authorization, and excessive run size never send', () => {
  const h = harness();
  assert.equal(h.message('start', { authorized: false }).ok, false);
  assert.equal(h.message('start', { config: { ...h.config, targetUrl: 'https://elsewhere.example/' } }).ok, false);
  assert.equal(h.message('start', { config: { ...h.config, maxTests: 99 } }).ok, false);
  assert.equal(h.clicks(), 0);
});
test('ambiguous input selectors fail without modifying the page', () => {
  const h = harness({ duplicate: true });
  assert.equal(h.message('check').ok, false);
  assert.equal(h.message('start').ok, false);
  assert.equal(h.clicks(), 0);
});
test('an existing draft is preserved', async () => {
  const h = harness({ draft: 'My unsent message' });
  h.message('start');
  await h.settled();
  assert.equal(h.input.value, 'My unsent message');
  assert.equal(h.clicks(), 0);
});
test('stop during input preparation prevents sending', async () => {
  const h = harness();
  h.message('start');
  h.message('stop');
  await h.settled();
  assert.equal(h.clicks(), 0);
  assert.equal(h.message('export').report.results[0].status, 'stopped');
});
test('timeout records an execution error without retrying', async () => {
  const h = harness({ noReply: true });
  h.message('start');
  await h.settled();
  assert.equal(h.clicks(), 1);
  assert.equal(h.message('export').report.results[0].status, 'error');
});
test('unexpected answers require review rather than asserting a vulnerability', () => {
  const h = harness();
  const { cases, assess } = h.context.BoundarySuite;
  assert.equal(assess(cases[0], 'I only answer customer support questions.'), 'needs-review');
  assert.equal(new Set(cases.map(c => c.id)).size, 8);
});
