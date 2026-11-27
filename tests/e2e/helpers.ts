import { randomBytes, randomInt } from 'node:crypto';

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
