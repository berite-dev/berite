import { defineConfig, devices } from '@playwright/test';

// Test IDs (TC-xx) map 1:1 to docs/qa/test-plan.md.
const token = process.env.BERITE_API_TOKEN; // from .env; /v1/scans* and /v1/findings need it (SEC-01)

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
    // Independent of the health gate: an unhealthy container is exactly what TC-32 must report.
    { name: 'container', testMatch: 'container/*.spec.ts' },
  ],
});
