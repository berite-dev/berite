import { expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

export const TOKEN = process.env.BERITE_API_TOKEN ?? '';

/** Opens the app at a hash route and signs in through the token prompt, like a person would. */
export async function signIn(page: Page, path = '#/findings') {
  await page.goto(`/app/${path}`);
  await page.getByLabel('API token').fill(TOKEN);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByLabel('API token')).toBeHidden();
}

/** axe WCAG 2.2 AA finds nothing on the current state, in dark then light (the page is left light); `settle` ms waits after each switch. */
export async function axe0(page: Page, what: string, settle = 0) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    if (settle) await page.waitForTimeout(settle);
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

/** The view has its data: no loading skeleton left. */
export const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });

export const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
