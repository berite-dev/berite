import { randomBytes, randomInt } from 'node:crypto';

export const PAGES = ['/', '/privacy.html', '/accessibility.html'];
/** Pages a human can land on, incl. the custom 404 body (served with status 404). */
export const RENDERED_PAGES = [...PAGES, '/does-not-exist'];
/** Plain-text extras linked from every footer (brief: D24, D26). */
export const TEXT_FILES = ['/lawyers.txt', '/humans.txt', '/.well-known/security.txt'];

export const rand = () => randomBytes(4).toString('hex');

const pick = (alphabet: string, n: number) =>
  Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join('');
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const ALNUM = UPPER + UPPER.toLowerCase() + '0123456789';

/** Fake credentials built at runtime (brief: never commit secret-looking strings). Gitleaks-style shapes. */
export function fakeSecrets() {
  return {
    awsKeyId: 'AKIA' + pick(UPPER + '234567', 16),
    awsSecret: pick(ALNUM + '/+', 40),
    githubPat: 'ghp_' + pick(ALNUM, 36),
  };
}
