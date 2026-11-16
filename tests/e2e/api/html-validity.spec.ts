import { test, expect } from '@playwright/test';
import { RENDERED_PAGES } from '../helpers';

// Validator runs locally (brief: no third-party requests), e.g.
//   docker run --rm -p 127.0.0.1:8888:8888 ghcr.io/validator/validator:<pinned tag>
//   BERITE_VNU_URL=http://127.0.0.1:8888
const vnu = process.env.BERITE_VNU_URL;

for (const path of RENDERED_PAGES) {
  test(`TC-28 W3C Nu HTML checker: ${path} has no errors`, async ({ request }) => {
    test.skip(!vnu, 'set BERITE_VNU_URL to a local Nu validator');
    const html = await (await request.get(path)).text();
    const res = await request.post(`${vnu}/?out=json`, {
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
      data: html,
    });
    expect(res.status()).toBe(200);
    const errors = (await res.json()).messages.filter((m: { type: string }) => m.type !== 'info');
    expect(errors).toEqual([]);
  });
}
