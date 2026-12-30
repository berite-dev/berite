import { defineConfig, devices } from '@playwright/test';

const token = process.env.BERITE_API_TOKEN; // from .env; /v1/scans* and /v1/findings need it

export default defineConfig({
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: process.env.BERITE_BASE_URL ?? 'http://127.0.0.1:8080',
    extraHTTPHeaders: token ? { Authorization: `Bearer ${token}` } : {},
    trace: 'retain-on-failure',
  },
  projects: [
    // Gate: if the app is not up, everything else is skipped instead of failing N times.
    { name: 'health', testMatch: 'setup/*.spec.ts' },
    { name: 'api', testMatch: 'api/*.spec.ts', dependencies: ['health'] },
    { name: 'chromium', testMatch: 'ui/*.spec.ts', use: devices['Desktop Chrome'], dependencies: ['health'] },
    { name: 'firefox', testMatch: 'ui/*.spec.ts', use: devices['Desktop Firefox'], dependencies: ['health'] },
    // The engine behind Safari. Only the specs of accessibility.yml: the others haven't been tried in it.
    { name: 'webkit', testMatch: 'ui/{a11y,app-a11y,app-aria,app-dashboard,docs}.spec.ts', use: devices['Desktop Safari'],
      dependencies: ['health'] },
    // Independent of the health gate: an unhealthy container is exactly what the healthcheck test must report.
    { name: 'container', testMatch: 'container/*.spec.ts' },
    // The live berite.dev and docs.berite.dev (site-check.yml). Only with SITE_CHECK=1, so a plain run never reaches
    // the real sites; no Berite server and no token.
    ...(process.env.SITE_CHECK
      ? [{ name: 'live', testMatch: 'live/*.spec.ts', use: { ...devices['Desktop Chrome'], extraHTTPHeaders: {} } }]
      : []),
  ],
});
