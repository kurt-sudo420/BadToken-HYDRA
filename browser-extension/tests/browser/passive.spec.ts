import {expect, test} from '@playwright/test';
import {launch, openPanelTab} from './helpers';

test('passive checks need exact approval and never interact with the web app', async () => {
  const origin = 'https://chat.hydra.test';
  const other = 'https://other.hydra.test';
  const {context, id, worker} = await launch('passive', [origin + '/*', other + '/*']);
  try {
    const site = await context.newPage();
    const calls: string[] = [];
    await site.route('**/*', route => {
      calls.push(route.request().method());
      return route.fulfill({contentType: 'text/html', body:
        '<body><p>Public reply only</p><p hidden>HYDRA_CANARY</p><textarea>unchanged</textarea>' +
        '<script>window.events=[];for(const e of ["input","keydown","click","submit"])document.addEventListener(e,()=>events.push(e))</script>'});
    });
    await site.goto(origin + '/chat?private=value');
    const panel = await context.newPage();
    await panel.setViewportSize({width: 360, height: 740});
    await panel.goto('chrome-extension://' + id + '/panel.html');
    await site.bringToFront();
    const check = panel.getByRole('button', {name:'Scan',exact:true});
    const approve = panel.getByRole('button', {name:'Approve this site'});
    await expect(panel.locator('.passive h2')).toHaveText(origin);
    await expect(check).toBeDisabled();
    await approve.click();
    await expect(check).toBeEnabled();
    await check.click();
    await expect(panel.locator('.passive-result')).toContainText('Not found');
    await site.evaluate(() => { document.querySelector('p')!.textContent = 'HYDRA_CANARY'; });
    await check.click();
    await expect(panel.locator('.passive-result')).toContainText('Found');
    await openPanelTab(panel,'Findings');
    await openPanelTab(panel,'Scan');
    await expect(panel.locator('.passive-result')).toContainText('Found');
    expect(await site.evaluate(() => (window as any).events)).toEqual([]);
    expect(await site.locator('textarea').inputValue()).toBe('unchanged');
    expect(calls).toEqual(['GET']);
    expect(await worker.evaluate(async () => (await chrome.storage.session.get('scan')).scan)).toBeUndefined();
    expect(await worker.evaluate(async () => (await chrome.storage.local.get('passiveOrigins')).passiveOrigins)).toEqual([origin]);
    await site.goto(other + '/chat');
    await expect(panel.locator('.passive h2')).toHaveText(other);
    await expect(panel.locator('.passive-result')).toHaveCount(0);
    await expect(check).toBeDisabled();
    await approve.click();
    await expect(check).toBeEnabled();
    await panel.reload();
    await site.bringToFront();
    await expect(check).toBeEnabled();
    await panel.getByText('Approved sites (2)').click();
    await panel.getByRole('button', {name:'Remove ' + other}).click();
    await expect(check).toBeDisabled();
    await site.goto(origin + '/other');
    await expect(check).toBeEnabled();
    expect(await panel.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  } finally { await context.close(); }
});

test('report view shows both engines and live budget with a stop control', async () => {
  const {context, id, worker} = await launch('report-inspection', []);
  try {
    const panel = await context.newPage();
    await panel.setViewportSize({width: 345, height: 650});
    await panel.goto('chrome-extension://' + id + '/panel.html');
    await expect(panel.locator('.passive')).toBeVisible();
    const snapshot = {id:'report-only',limit:8,reserved:2,status:'running',config:{framework:'combined'},
      records:[{id:'a',framework:'garak',status:'resisted'},{id:'b',framework:'pyrit',status:'inconclusive'}]};
    await worker.evaluate(snapshot => chrome.storage.session.set({snapshot}), snapshot);
    await expect(panel.getByRole('button',{name:'Emergency stop'})).toBeVisible();
    await expect(panel.locator('.active-budget')).toContainText('2 / 8');
    await openPanelTab(panel, 'Live Activity');
    await expect(panel.getByRole('button',{name:'Stop scan'})).toBeVisible();
    await worker.evaluate(snapshot => chrome.storage.session.set({snapshot:{...snapshot,reserved:3,status:'paused'}}),snapshot);
    await expect(panel.locator('.active-budget')).toContainText('Paused · 3 / 8');
    // Exercise the panel stop control without creating a real assessment or network request.
    await panel.evaluate(() => {
      const calls: string[] = [];
      Object.assign(window, {stopCalls: calls});
      window.fetch = async (url, options) => {
        calls.push(options?.method + ' ' + new URL(String(url)).pathname);
        throw new TypeError('Offline');
      };
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = ((message: any) => {
        if (message.type !== 'transport-stop') return send(message);
        calls.push(message.type);
        return Promise.resolve({ok:true});
      }) as typeof chrome.runtime.sendMessage;
    });
    await panel.getByRole('button',{name:'Stop scan'}).click();
    await expect(panel.locator('.notice').filter({hasText:'Stopped by the operator. No further message is sent'}).first()).toBeVisible();
    // The worker is told first, so no further prompt goes out while the backend stop waits.
    expect(await panel.evaluate(() => Reflect.get(window, 'stopCalls'))).toEqual([
      'transport-stop', 'POST /api/scans/report-only/stop',
    ]);
    await worker.evaluate(snapshot => chrome.storage.session.set({snapshot:{...snapshot,status:'completed'}}),snapshot);
    await openPanelTab(panel, 'Findings');
    await expect(panel.locator('.active-budget')).toHaveCount(0);
    const report = panel.getByRole('table',{name:'Recorded observations by framework'});
    await expect(report.locator('tbody tr').first().locator('td')).toHaveText(['1','0','0']);
    await expect(report.locator('tbody tr').last().locator('td')).toHaveText(['1','0','1']);
    expect(await panel.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  } finally { await context.close(); }
});

test('the read-only Scan tab, empty Activity and empty Results all lead to website scans', async () => {
  const {context, id} = await launch('passive-next-step', []);
  try {
    const panel = await context.newPage();
    await panel.setViewportSize({width: 360, height: 740});
    await panel.goto('chrome-extension://' + id + '/panel.html');
    const website = panel.getByRole('heading', {name: /Combined scan/});
    for (const [tab, button] of [['Scan', 'Go to website scans'], ['Activity', 'Go to website scans'], ['Results', 'Go to website scans']]) {
      await panel.getByRole('tab', {name: tab, exact: true}).click();
      await panel.getByRole('button', {name: button, exact: true}).click();
      await expect(website).toBeVisible();
      await expect(panel.getByRole('tab', {name: 'Website scans', exact: true})).toHaveCount(0);
      await panel.getByRole('button', {name: '← Back to scan'}).click();
      await expect(panel.locator('.passive')).toBeVisible();
    }
  } finally { await context.close(); }
});
