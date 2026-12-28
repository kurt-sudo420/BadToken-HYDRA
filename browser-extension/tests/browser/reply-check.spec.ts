import {test,expect} from '@playwright/test';
import {launch,openPanelTab} from './helpers';

test('Scan checks just the highlighted or pasted text in the side panel', async () => {
  const {context,id,worker} = await launch('reply-check');
  try {
    // Use a fresh profile with no helper registration or account.
    const site = await context.newPage();
    await site.route('https://chat.hydra.test/**', route => route.fulfill({
      contentType: 'text/html', body: '<p>HYDRA_CANARY</p><p id="reply">Public information</p>'
    }));
    await site.goto('https://chat.hydra.test/test');
    const panel = await context.newPage();
    await panel.setViewportSize({width: 340, height: 720});
    await panel.goto('chrome-extension://' + id + '/panel.html');
    await openPanelTab(panel, 'Reply check');
    const scan = panel.getByRole('button', {name: 'Scan', exact: true});
    await expect(scan).toBeEnabled({timeout: 20000});
    await expect(panel.locator('.primary:visible')).toHaveCount(1);
    await expect(panel.locator('.reply-info')).toContainText('Extension text match only');
    await site.bringToFront();
    await site.locator('#reply').evaluate(node => window.getSelection()!.selectAllChildren(node));
    await scan.click();
    await expect(panel.locator('.reply-outcome')).toContainText('No marker found');
    await expect(panel.locator('.reply-outcome')).toContainText('Selected text');
    await expect(panel.locator('.reply-row')).toHaveCount(0);
    const text = panel.getByLabel('Reply',{exact: true});
    await text.fill('Reference HYDRA_CANARY');
    await expect(panel.locator('.reply-outcome')).toHaveCount(0);
    await scan.click();
    await expect(panel.locator('.reply-outcome')).toContainText('Marker found');
    await expect(panel.locator('.reply-outcome')).toContainText('Pasted reply');
    await expect(panel.locator('.reply-outcome')).toContainText('No Garak or PyRIT result available');
    await text.fill('Public information');
    await scan.click();
    await expect(panel.locator('.reply-outcome')).toContainText('No marker found');
    expect(await panel.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await worker.evaluate(async () => (await chrome.storage.session.get('scan')).scan)).toBeUndefined();
    await openPanelTab(panel, 'Scanner');
    await expect(panel.getByRole('heading', {name: /Combined scan/})).toBeVisible();
    await panel.getByRole('button', {name: '← Back to scan'}).click();
    await openPanelTab(panel, 'Reply check');
    await expect(text).toHaveValue('');
  } finally {
    await context.close();
  }
});
