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

  // a theme picked with the header switch against the system's: every colour must come from the picked theme
  for (const [stored, system] of [['light', 'dark'], ['dark', 'light']] as const) {
    test(`axe WCAG 2.2 AA, ${stored} theme picked on a ${system} system: ${path}`, async ({ page }) => {
      await page.addInitScript((t) => localStorage.setItem('berite.theme', t), stored);
      await page.emulateMedia({ colorScheme: system, reducedMotion: 'reduce' });
      await page.goto(path);
      await expect(page.locator('html')).toHaveAttribute('data-theme', stored);
      expect(await axeViolations(page)).toEqual([]);
    });
  }

  test(`theme switch by keyboard: Tab, visible focus, Enter and Space cycle it, 24 px target (44 px on a phone): ${path}`, async ({ page }) => {
    await page.goto(path);
    const btn = page.locator('header .theme');
    for (let i = 0; i < 20 && !(await btn.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press('Tab');
    expect(await btn.evaluate((el) => el === document.activeElement), 'reachable with Tab').toBe(true);
    expect(await btn.evaluate((el) => getComputedStyle(el).outlineStyle), 'visible focus').toBe('solid');
    await page.keyboard.press('Enter');
    await expect(btn).toHaveAttribute('aria-label', 'Theme: Light. Switch to dark theme');
    await page.keyboard.press('Space');
    await expect(btn).toHaveAttribute('aria-label', 'Theme: Dark. Switch to system theme');
    await expect(btn, 'focus stays on the button').toBeFocused();
    const box = await btn.boundingBox();
    expect(Math.min(box!.width, box!.height)).toBeGreaterThanOrEqual(24);
    await page.setViewportSize({ width: 390, height: 844 });
    const phone = await btn.boundingBox();
    expect(Math.min(phone!.width, phone!.height)).toBeGreaterThanOrEqual(44);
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
