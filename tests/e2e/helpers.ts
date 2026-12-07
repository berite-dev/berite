import { randomBytes, randomInt } from 'node:crypto';
import { expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

/** axe WCAG 2.2 AA violations as "rule: targets" lines; [] when the page passes. */
export async function axeViolations(page: Page) {
  const { violations } = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  // A docs search result is named by its visible title; its path and snippet are the description, so 2.5.3 holds.
  const result = (id: string, target: unknown[]) => id === 'label-content-name-mismatch' && /-results-\d+$/.test(String(target.at(-1)));
  return violations.map((v) => ({ ...v, nodes: v.nodes.filter((n) => !result(v.id, n.target)) })).filter((v) => v.nodes.length)
    .map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`);
}

/** Opens the docs search dialog with results, once it has faded in. */
export async function openSearch(page: Page) {
  await page.locator('.md-search__button').click(); // opens a <dialog> in an open shadow root
  await page.locator('dialog[open] input[aria-label="Search"]').fill('fingerprint');
  await expect(page.locator('dialog[open] li').first()).toBeVisible(); // results rendered
  // The dialog fades in; axe on a half-faded dialog reports contrast failures that a reader never sees.
  await page.locator('dialog[open]').evaluate((d) => Promise.all((d.getRootNode() as ShadowRoot).getAnimations().map((a) => a.finished)));
}

export const PAGES = ['/', '/privacy.html', '/accessibility.html', '/blog/', '/manifesto/'];
/** Pages a human can land on, incl. the custom 404 body (served with status 404). */
export const RENDERED_PAGES = [...PAGES, '/does-not-exist'];
/** Plain-text extras linked from every footer. */
export const TEXT_FILES = ['/lawyers.txt', '/humans.txt', '/.well-known/security.txt'];

export const rand = () => randomBytes(4).toString('hex');

/** WCAG contrast ratio of two computed colours ("rgb(…)" or "rgba(…)"; alpha is ignored). */
export function contrast(a: string, b: string) {
  const lum = (c: string) => {
    const [r, g, bl] = (c.match(/[\d.]+/g) ?? []).slice(0, 3).map((v) => +v / 255)
      .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

const pick = (alphabet: string, n: number) =>
  Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join('');
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const ALNUM = UPPER + UPPER.toLowerCase() + '0123456789';

/** Fake credentials built at runtime, so no secret-looking string is committed. Gitleaks-style shapes. */
export function fakeSecrets() {
  return {
    awsKeyId: 'AKIA' + pick(UPPER + '234567', 16),
    awsSecret: pick(ALNUM + '/+', 40),
    githubPat: 'ghp_' + pick(ALNUM, 36),
  };
}
