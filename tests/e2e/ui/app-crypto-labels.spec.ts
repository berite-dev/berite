import { test, expect } from '@playwright/test';
import { signIn } from './app-helpers';

// A crypto finding's detail names its asset from the rule (format.js CRYPTO_ASSETS); a weak-signature finding is about a
// certificate, so its Asset row says Certificate, not the fallback "Crypto asset".
// Stubbed /v1/findings + /v1/scans. Run: npx playwright test ui/app-crypto-labels --project chromium --no-deps --workers 1
const T0 = '2026-12-05T08:00:00Z';
const F = { id: 1, asset: 'shop:1.0', kind: 'crypto', severity: 'high', status: 'open', scanner: 'berite', rule_id: 'berite.crypto.weak-signature',
  title: 'Certificate signed with md5WithRSA', file: '/etc/app/md5.crt', line: null, resource: 'sha256:0', first_seen: T0, last_seen: T0,
  last_seen_scan_id: 1, fingerprint: 'h1:0000000000000001', reopen_count: 0, references: [], cwe: [],
  description: 'Certificate signed with md5WithRSA: CN=shop', sources: [{ scanner: 'berite', rule_id: 'berite.crypto.weak-signature' }] };

test('CL-01 a weak-signature finding\'s Asset row says Certificate', async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [F] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [] } }));
  await signIn(page, '#/findings?status=all&f=1');
  await expect(page.locator('aside.detail dt:text-is("Asset") + dd')).toHaveText('Certificate');
});
