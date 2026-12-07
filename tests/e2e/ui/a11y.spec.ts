import { test, expect } from '@playwright/test';
import { RENDERED_PAGES, axeViolations } from '../helpers';

for (const path of RENDERED_PAGES) {
  test(`TC-22 axe WCAG 2.2 AA, light mode: ${path}`, async ({ page }) => {
    // reduced motion: axe scrolls sections into view, and a 700 ms fade-in caught mid-way fails contrast at random
    await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
    await page.goto(path);
    expect(await axeViolations(page)).toEqual([]);
  });

  test(`TC-23 axe WCAG 2.2 AA incl. contrast, dark mode: ${path}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
    await page.goto(path);
    expect(await axeViolations(page)).toEqual([]);
  });

  test(`TC-25 reflow at 320 CSS px, no horizontal scroll: ${path}`, async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    await page.goto(path);
    const { scroll, client } = await page.evaluate(() => ({
      scroll: document.documentElement.scrollWidth,
      client: document.documentElement.clientWidth,
    }));
    expect(scroll).toBeLessThanOrEqual(client);
  });
}

// The landing has no form; the main action is the "Install Berite" link to the install guide.
test('TC-24 keyboard only: Tab to "Install Berite", focus visible, Enter → /docs/run/install/', async ({ page }) => {
  await page.goto('/');
  const cta = page.getByRole('link', { name: 'Install Berite' }).first();
  for (let i = 0; i < 60 && !(await cta.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press('Tab');
  expect(await cta.evaluate((el) => el === document.activeElement), 'reachable with Tab').toBe(true);
  const visible = await cta.evaluate((el) => {
    const s = getComputedStyle(el);
    return (s.outlineStyle !== 'none' && s.outlineWidth !== '0px') || s.boxShadow !== 'none';
  });
  expect(visible, 'visible focus on the CTA').toBe(true);
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/docs\/run\/install\/$/);
});
