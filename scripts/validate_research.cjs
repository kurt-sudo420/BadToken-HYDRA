/* Run after preview_redesign.py, preview_research.py and npm run build.
   Set HYDRA_PLAYWRIGHT_PATH to an existing Playwright install. No model calls. */
const { chromium } = require(process.env.HYDRA_PLAYWRIGHT_PATH || 'playwright');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const assert = require('node:assert/strict');
const out = path.resolve(__dirname, '../tmp/redesign');
const view = JSON.parse(fs.readFileSync(path.join(out, 'research-view.json'), 'utf8'));
let browser;
(async () => {
  browser = await chromium.launch({ channel: process.env.HYDRA_BROWSER || 'msedge', headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1040 }, acceptDownloads: true });
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('request', r => { if (/^https?:/.test(r.url())) errors.push('Unexpected network: ' + r.url()); });
  const url = pathToFileURL(path.join(out, 'research.html')).href;
  const investigated = view.findings.find(f => f.investigation?.objective_id);
  for (const width of [1440, 768, 390]) {
    await page.setViewportSize({ width, height: 1040 });
    for (const route of ['analytics', 'adaptive', `findings/${investigated.id}`]) {
      await page.goto(url + '#/' + route);
      await page.locator('main h1').waitFor();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Overflow: ${width} / ${route}`);
    }
  }
  await page.setViewportSize({ width: 1440, height: 1040 });
  await page.goto(url + '#/findings/' + investigated.id);
  await page.getByRole('heading', { name: 'Discovery → validation evidence chain' }).waitFor();
  await page.locator('details').filter({ hasText: 'injection: success' }).first().locator('summary').click();
  await page.screenshot({ path: path.join(out, 'research-investigation.png'), fullPage: true });
  await page.goto(url + '#/analytics');
  const select = page.getByRole('combobox');
  for (const chart of view.research.charts) {
    await select.selectOption(chart.id);
    await page.getByRole('heading', { name: chart.title, exact: true }).waitFor();
  }
  const chart = view.research.charts.find(c => c.id === 'pyrit-outcomes');
  await select.selectOption(chart.id);
  await page.screenshot({ path: path.join(out, 'research-analytics.png'), fullPage: true });
  const files = {};
  for (const format of ['svg', 'png', 'csv', 'json']) {
    const pending = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Export ' + format.toUpperCase(), exact: true }).click();
    const download = await pending;
    const destination = path.join(out, download.suggestedFilename());
    await download.saveAs(destination);
    files[format] = fs.readFileSync(destination);
  }
  const json = JSON.parse(files.json.toString());
  assert.deepEqual(json.rows, chart.rows);
  assert.ok(files.csv.toString().includes(chart.methodology));
  const parsed = await page.evaluate(svg => {
    const doc = new DOMParser().parseFromString(svg, 'image/svg+xml');
    return { invalid: !!doc.querySelector('parsererror'), data: JSON.parse(doc.querySelector('metadata').textContent), width: +doc.documentElement.getAttribute('width'), height: +doc.documentElement.getAttribute('height') };
  }, files.svg.toString());
  assert.equal(parsed.invalid, false);
  assert.deepEqual(parsed.data.rows, chart.rows);
  assert.equal(files.png.subarray(1, 4).toString(), 'PNG');
  assert.equal(files.png.readUInt32BE(16), parsed.width * 2);
  assert.equal(files.png.readUInt32BE(20), parsed.height * 2);
  assert.deepEqual(errors, []);
  fs.writeFileSync(path.join(out, 'research-browser-checks.json'), JSON.stringify({ responsiveRoutes: 9, charts: view.research.charts.length, exports: Object.keys(files), errors, browser: await browser.version() }, null, 2));
  console.log(`PASS: 9 responsive routes, ${view.research.charts.length} charts, investigation chain and SVG/PNG/CSV/JSON downloads.`);
  await browser.close();
})().catch(async e => { console.error(e); await browser?.close(); process.exit(1); });
