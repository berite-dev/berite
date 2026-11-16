import { expect, type Page } from '@playwright/test';

export const TOKEN = process.env.BERITE_API_TOKEN ?? '';

/** Opens the app at a hash route and signs in through the token prompt, like a person would. */
export async function signIn(page: Page, path = '#/findings') {
  await page.goto(`/app/${path}`);
  await page.getByLabel('API token').fill(TOKEN);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByLabel('API token')).toBeHidden();
}
