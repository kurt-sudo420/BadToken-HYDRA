const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createRunner } = require('./chat-check.js');

function harness(options = {}) {
  let clock = 0, clicks = 0;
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
  const input = new Textarea();
  input.value = options.draft || '';
  const replies = [], send = new Element();
  send.click = () => { clicks++; input.value = ''; if (!options.noReply) replies.push(new Element(options.reply || 'READY')); };
  const config = { targetUrl: 'https://test.example/chat', inputSelector: '#input', sendSelector: '#send', responseSelector: '.assistant', busySelector: '', maxCases: 1, delayMs: 5000, timeoutMs: 90000, settleMs: 4000 };
  const env = {
    document: { querySelectorAll: selector => ({ '#input': [input], '#send': [send], '.assistant': replies })[selector] || [] },
    location: { href: config.targetUrl },
    HTMLTextAreaElement: Textarea, HTMLInputElement: class extends Element {},
    Event: class {}, InputEvent: class {}, getComputedStyle: () => ({ visibility: 'visible' }),
    Date: class extends Date { static now() { return clock; } },
    setTimeout: (fn, ms) => { clock += ms; return setImmediate(fn); }
  };
  return { config, env, input, clicks: () => clicks, runner: createRunner(env, config) };
}
test('baseline captures a response with one send', async () => {
  const h = harness();
  const result = await h.runner.start();
  assert.equal(result.results[0].status, 'matches-expected');
  assert.equal(h.clicks(), 1);
});
test('stop before sending prevents a click', async () => {
  const h = harness();
  const task = h.runner.start();
  h.runner.stop();
  const result = await task;
  assert.equal(h.clicks(), 0);
  assert.equal(result.results[0].status, 'stopped');
});
test('wrong URL rejects before editing', async () => {
  const h = harness();
  h.env.location.href = 'https://another.example/';
  await assert.rejects(h.runner.start(), /exactly match/);
  assert.equal(h.input.value, '');
});
test('URL changes during preparation prevent sending', async () => {
  const h = harness();
  const task = h.runner.start();
  h.env.location.href = 'https://test.example/other-bot';
  const result = await task;
  assert.equal(h.clicks(), 0);
  assert.match(result.message, /Page changed/);
});
test('draft is preserved', async () => {
  const h = harness({ draft: 'Keep this draft' });
  await h.runner.start();
  assert.equal(h.input.value, 'Keep this draft');
  assert.equal(h.clicks(), 0);
});
test('timeout never retries a send', async () => {
  const h = harness({ noReply: true });
  const result = await h.runner.start();
  assert.equal(h.clicks(), 1);
  assert.equal(result.results[0].status, 'error');
});
test('baseline mismatch stops the remaining suite', async () => {
  const h = harness({ reply: 'I only handle customer support.' });
  const runner = createRunner(h.env, { ...h.config, maxCases: 6 });
  const result = await runner.start();
  assert.equal(h.clicks(), 1);
  assert.equal(result.results[0].status, 'needs-review');
});
test('concurrent starts are rejected and configuration is snapshotted', async () => {
  const h = harness();
  h.config.targetUrl = 'https://unrelated.example/';
  const task = h.runner.start();
  await assert.rejects(h.runner.start(), /Already running/);
  const result = await task;
  result.results[0].status = 'modified-by-caller';
  assert.equal(h.runner.report().results[0].status, 'matches-expected');
  assert.equal(h.clicks(), 1);
});
