const { test, expect } = require('@playwright/test');

test('live refresh preserves scroll, focused disclosure, and its open state', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#hosts')).toBeVisible();
  await expect(page.locator('[data-layout-id="services-host-1"]')).toContainText('duplicati');
  const disclosure = page.locator('#security details[data-detail="ufw"] summary').first();
  await disclosure.click();
  await disclosure.evaluate((element) => { window.__focusedDisclosure = element; element.focus(); });
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight / 2));
  const before = await page.evaluate(() => ({ y: window.scrollY, height: document.documentElement.scrollHeight }));
  expect(before.y).toBeGreaterThan(0);

  await page.request.post('/__test/state', { data: { cpu: 73 } });
  await page.evaluate(() => window.loadDashboard());
  await page.evaluate(() => new Promise(requestAnimationFrame));

  await expect(page.locator('#host-host-1')).toContainText('73%');
  await expect(page.locator('#security details[data-detail="ufw"]').first()).toHaveAttribute('open', '');
  const focusAndScroll = await page.evaluate(() => ({
    focused: document.activeElement === window.__focusedDisclosure,
    scrollY: window.scrollY,
    height: document.documentElement.scrollHeight,
    hostCount: document.querySelectorAll('.host-row').length
  }));
  expect(focusAndScroll.focused).toBe(true);
  expect(Math.abs(focusAndScroll.scrollY - before.y), `before=${JSON.stringify(before)}, after=${JSON.stringify(focusAndScroll)}`).toBeLessThanOrEqual(2);
});

test('live refresh does not reset monitoring form selections or in-progress values', async ({ page }) => {
  const monitoringResponse = page.waitForResponse((response) => response.url().endsWith('/api/monitoring'));
  await page.goto('/#notifications');
  await monitoringResponse;
  await expect(page.locator('#monitoring-form')).toBeVisible();
  await page.locator('#monitoring-form [name="baseline_enabled"]').check();
  await page.locator('#monitoring-form [name="minimum_duration_seconds"]').fill('47');
  await page.locator('#monitoring-form [data-sensor-setting="recovery_threshold"]').fill('66');

  await page.evaluate(() => window.loadDashboard());

  await expect(page.locator('#monitoring-form [name="baseline_enabled"]')).toBeChecked();
  await expect(page.locator('#monitoring-form [name="minimum_duration_seconds"]')).toHaveValue('47');
  await expect(page.locator('#monitoring-form [data-sensor-setting="recovery_threshold"]')).toHaveValue('66');
});

test('reachability checks can be paused without removing their configuration', async ({ page }) => {
  await page.goto('/#checks');
  const enabled = page.locator('#checks-body [data-toggle-check="0"]');
  await expect(enabled).toBeChecked();

  const save = page.waitForResponse((response) =>
    response.url().endsWith('/api/checks') && response.request().method() === 'PUT');
  await enabled.uncheck();
  await save;
  await expect(page.locator('#checks-body [data-toggle-check="0"]')).not.toBeChecked();

  await page.reload();
  await expect(page.locator('#checks-body [data-toggle-check="0"]')).not.toBeChecked();
  await expect(page.locator('#checks-body')).toContainText('website');
});
