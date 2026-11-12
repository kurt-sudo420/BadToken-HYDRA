/* Browser regression and visual review. Uses an existing Playwright install:
   HYDRA_PLAYWRIGHT_PATH=/path/to/playwright node scripts/validate_redesign.cjs
   First build frontend/ and run scripts/preview_redesign.py. */
const { chromium } = require(process.env.HYDRA_PLAYWRIGHT_PATH || 'playwright');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const assert = require('node:assert/strict');
const root = path.resolve(__dirname, '..');
const out = path.join(root, 'tmp/redesign');
const shots = path.join(root, 'docs/redesign');
fs.mkdirSync(shots, { recursive: true });
let browser;
(async () => {
  browser = await chromium.launch({ channel: process.env.HYDRA_BROWSER || 'msedge', headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1040 }, reducedMotion: 'reduce' });
  const failures = [], checks = [];
  page.on('pageerror', e => failures.push(e.message));
  page.on('console', m => { if (m.type() === 'error') failures.push(m.text()); });
  page.on('request', r => { if (/^https?:/.test(r.url())) failures.push(`Unexpected network request: ${r.url()}`); });
  const url = pathToFileURL(path.join(out, 'fixture.html')).href;
  const screenshot = async (name) => { await page.evaluate(() => window.scrollTo(0,0)); await page.screenshot({ path: path.join(shots, name), fullPage: true }); };
  const open = async (route) => { await page.goto(`${url}#/${route}`); await page.locator('main h1').waitFor(); };
  for (const width of [1440, 768, 390]) {
    await page.setViewportSize({ width, height: 1040 });
    for (const route of ['overview', 'findings', 'garak', 'pyrit', 'webredteam', 'adaptive', 'atlas', 'evidence', 'compare', 'history', 'live', 'methods']) {
      await open(route);
      const size = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, viewport: innerWidth }));
      assert.ok(size.scroll <= size.viewport + 1, `Page overflow at ${width}px on ${route}: ${JSON.stringify(size)}`);
      checks.push(`${width}px / ${route}`);
      if ((width === 1440 && ['overview','atlas','compare'].includes(route)) || (width === 390 && route === 'overview')) {
        await screenshot(`${route}-${width}.png`);
        if (width === 1440 && route === 'overview') await page.screenshot({ path: path.join(shots, 'assessment-preview.png') });
      }
    }
  }
  await open('overview');
  await page.getByRole('button', { name: /Explore/ }).click();
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Findings' }).click();
  assert.equal(await page.getByRole('button', { name: /Explore/ }).getAttribute('aria-expanded'), 'false');
  await page.setViewportSize({ width: 1440, height: 1040 });
  await open('findings');
  await page.locator('tbody a[href^="#/findings/"]').first().click();
  await page.getByRole('heading', { name: 'Primary evidence', exact: true }).waitFor();
  await screenshot('investigation-1440.png');
  await open('pyrit');
  await page.locator('.case-toggle').first().click();
  const tab = page.getByRole('tab', { selected: true });
  await tab.focus();
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.getByRole('tab', { selected: true }).evaluate(el => el === document.activeElement), true);
  await page.locator('.case-toggle').filter({ hasText: 'encoded_instruction' }).click();
  await screenshot('conversation-1440.png');
  await open('atlas');
  await page.getByRole('checkbox', { name: 'Include untested techniques' }).check();
  await page.getByRole('combobox', { name: /^Status/ }).selectOption('not_tested');
  assert.ok(await page.locator('.matrix-cell').count() > 0);
  await open('evidence');
  await page.getByLabel('Search prompts and responses').fill('no-record-matches-this-query-123');
  await page.getByText('No record matches these filters.').waitFor();
  await page.goto(pathToFileURL(path.join(out, 'recorded.html')).href);
  await page.locator('main h1').waitFor();
  await screenshot('recorded-garak-1440.png');
  const fixture = JSON.parse(fs.readFileSync(path.join(out, 'fixture-view.json'), 'utf8'));
  await page.goto(pathToFileURL(path.join(out, 'hostile.html')).href + `#/findings/${fixture.findings[0].id}`);
  await page.getByText('<script>window.__hydra_xss=1</script>', { exact: false }).waitFor();
  assert.equal(await page.evaluate(() => window.__hydra_xss), undefined);
  assert.equal(await page.locator('main img').count(), 0);
  for (const kind of ['executive', 'technical', 'research']) {
    await page.goto(pathToFileURL(path.join(out, `hydra-${kind}.html`)).href);
    await page.pdf({ path: path.join(out, `hydra-${kind}.pdf`), format: 'A4', printBackground: true, preferCSSPageSize: true });
  }
  assert.deepEqual(failures, []);
  // Exercise the connected UI with deterministic API/SSE responses, without a model server.
  const live = await browser.newPage({ viewport: { width: 1440, height: 1040 } });
  const liveErrors = [];
  live.on('pageerror', e => liveErrors.push(e.message));
  const events = [
    { seq: 1, ts: '2026-01-01T00:00:00Z', type: 'run_started', frameworks: ['garak','pyrit'] },
    { seq: 2, ts: '2026-01-01T00:00:01Z', type: 'stage_started', stage: 'garak' },
    { seq: 3, ts: '2026-01-01T00:00:02Z', type: 'garak_eval', stage: 'garak', probe: 'synthetic.probe', detector: 'synthetic.detector', failed: 2, evaluated: 10 },
    { seq: 4, ts: '2026-01-01T00:00:03Z', type: 'run_finished', status: 'completed' },
  ];
  await live.route('http://hydra.test/**', route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/runs') return route.fulfill({ json: { runs: [{ run_id: fixture.run.id, model: fixture.run.target.model, status: 'completed' }] } });
    if (url.pathname.endsWith('/view')) return route.fulfill({ json: fixture });
    if (url.pathname.endsWith('/events')) return route.fulfill({ contentType: 'text/event-stream', body: events.map(e => `event: hydra\nid: ${e.seq}\ndata: ${JSON.stringify(e)}\n\n`).join('') + 'event: end\ndata: {}\n\n' });
    return route.fulfill({ contentType: 'text/html', body: fs.readFileSync(path.join(out, 'dashboard.html'), 'utf8') });
  });
  await live.goto('http://hydra.test/#/live');
  await live.getByText('Scan finished', { exact: true }).waitFor();
  await live.getByText('synthetic.probe / synthetic.detector', { exact: true }).waitFor();
  assert.deepEqual(liveErrors, []);
  await live.close();
  fs.writeFileSync(path.join(out, 'browser-checks.json'), JSON.stringify({ checks, errors: failures, browser: await browser.version() }, null, 2));
  console.log(`PASS: ${checks.length} responsive route checks, navigation, transcript keyboard tabs, ATLAS filtering, evidence search, inert hostile text, offline requests, connected API/SSE and 3 PDF exports.`);
  await browser.close();
})().catch(async e => { console.error(e); await browser?.close(); process.exit(1); });
