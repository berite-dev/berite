import { test, expect, type Page, type Route } from '@playwright/test';
import { TOKEN, signIn, axe0, noHScroll } from './app-helpers';

// The Network page's Chat panel against a stubbed GET /v1/chat (page.route), so no chat server is ever called: off,
// a failed read, no worker yet, no alert token, alerts on with no alert yet, the last alert sent or failed (every
// error class), commands off, on, and on with nobody allowed to scan. The host and the chat server's message are
// hostile text and must stay text; the panel's only links are Berite's docs and its scan page.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:18432 npx playwright test ui/app-chat --project chromium --project firefox --no-deps
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');
const OUT = process.env.BERITE_E2E_OUT ?? '';

const AT = '2026-12-19T09:40:00Z';
const EVIL = '<img src=x onerror="window.pwned=1"> @channel @**all** [click](https://evil.example/x) https://evil.example/y';
const ON = { server: 'mattermost', host: 'chat.example.org:8065',
  alerts: { on: true, token_set: true, last: null }, commands: { on: true, channels: 2, users: 3 } };
const with_ = (alerts: object, commands: object = ON.commands) => ({ ...ON, alerts: { ...ON.alerts, ...alerts }, commands: { ...ON.commands, ...commands } });
const sent = { scan_id: 41, status: 'sent', error: null, message: null, at: AT };
const failed = (error: string | null, message: string | null = null) => ({ ...sent, status: 'failed', error, message });

/** Stubs GET /v1/chat with `body` (or a status code); returns how many times it was read. */
async function stub(page: Page, body: object | number) {
  const s = { reads: 0, body };
  await page.route(/\/v1\/chat$/, (r: Route) => {
    s.reads++;
    return typeof s.body === 'number' ? r.fulfill({ status: s.body, json: { error: 'internal error' } }) : r.fulfill({ json: s.body });
  });
  return s;
}
async function open(page: Page) {
  await signIn(page, '#/network');
  return read(page);
}
async function read(page: Page) {
  const box = page.getByRole('region', { name: 'Chat' });
  await expect(box).toBeVisible(); // the app asks who is signed in before it shows a page
  await expect(box.locator('.skel')).toHaveCount(0);
  return box;
}
const again = async (page: Page) => { await page.reload(); await read(page); };
/** "Alerts" → its dd's text, for every row of the panel. */
const rows = async (page: Page) => Object.fromEntries(await page.locator('.chat dt').evaluateAll((dts) =>
  dts.map((dt) => [dt.textContent, (dt.nextElementSibling as HTMLElement).innerText.replace(/\s+/g, ' ').trim()])));
/** Every link in the panel: Berite's own docs and scan pages only. */
async function linksAreOurs(page: Page) {
  for (const href of await page.locator('.chat a').evaluateAll((as) => as.map((a) => a.getAttribute('href') ?? '')))
    expect(href, 'a link of the panel').toMatch(/^(\/docs\/use\/chatops\/(matrix\/)?(#[a-z-]+)?|#\/scans\/\d+)$/);
}
const shot = async (page: Page, name: string) => {
  if (!OUT) return;
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    const file = `${OUT}/${name}-${page.viewportSize()!.width}-${colorScheme}-${test.info().project.name}.png`;
    await page.locator('.chat').screenshot({ path: file });
    if (name === 'sent') await page.screenshot({ path: file.replace('/sent-', '/page-sent-'), fullPage: true });
  }
  await page.emulateMedia({ colorScheme: 'light' });
};

test('off: how to turn it on with a docs link; the destinations stay', async ({ page }) => {
  await stub(page, { server: null });
  const box = await open(page);
  await expect(box.locator('p')).toHaveText('Off. Set BERITE_CHAT and BERITE_CHAT_URL to post alerts to Mattermost, Zulip or Matrix and take commands from there. Set up chat');
  await expect(box.getByRole('link')).toHaveAttribute('href', '/docs/use/chatops/#set-it-up');
  await expect(box.locator('dl')).toHaveCount(0);
  await expect(page.locator('table.network')).toBeVisible();
  await expect(page.getByRole('heading', { level: 2 })).toHaveText(['Chat']);
  await axe0(page, 'chat off');
});

test('a failed read: the error in an alert line, Retry reads again', async ({ page }) => {
  const s = await stub(page, 500);
  const box = await open(page);
  await expect(box.getByRole('alert')).toHaveText('Couldn’t load the chat state: internal error. Retry');
  await expect(page.locator('table.network')).toBeVisible(); // the destinations don't depend on it
  s.body = ON;
  await box.getByRole('button', { name: 'Retry' }).click();
  await expect(box.getByRole('alert')).toHaveCount(0);
  await expect(box.locator('dt')).toHaveText(['Server', 'Alerts', 'Last alert', 'Commands']);
  expect(s.reads).toBe(2);
  await axe0(page, 'chat retried');
});

test('no worker yet, commands off: not known, no last alert; every state links to its docs section', async ({ page }) => {
  await stub(page, with_({ on: false, token_set: null }, { on: false, channels: 0, users: 0 }));
  await open(page);
  expect(await rows(page)).toEqual({
    Server: 'Mattermost at chat.example.org:8065',
    Alerts: 'Not known yet No worker has reported yet, so it isn’t known whether BERITE_CHAT_ALERT_TOKEN is set. How alerts work',
    Commands: 'Off The api has no BERITE_CHAT_COMMAND_TOKEN. How commands work',
  });
  await expect(page.locator('.chat .conn')).toHaveClass(['conn', 'conn off']); // grey: not known; caution: off
  expect(await page.locator('.chat a').evaluateAll((as) => as.map((a) => a.getAttribute('href'))))
    .toEqual(['/docs/use/chatops/#alerts', '/docs/use/chatops/#commands']);
  await axe0(page, 'chat no worker');
});

test('no alert token on Zulip, commands on with nobody allowed to scan: what to set', async ({ page }) => {
  await stub(page, { ...with_({ on: false, token_set: false }, { users: 0, channels: 1 }), server: 'zulip', host: 'zulip.example.org' });
  await open(page);
  expect(await rows(page)).toEqual({
    Server: 'Zulip at zulip.example.org',
    Alerts: 'Off The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d. How alerts work',
    Commands: 'On From 1 channel. Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status. How commands work',
  });
  await expect(page.locator('.chat .conn')).toHaveClass(['conn off', 'conn off']);
  await axe0(page, 'chat no token');
});

test('alerts on, none sent yet: "None yet." in a status line; commands on', async ({ page }) => {
  await stub(page, ON);
  await open(page);
  expect(await rows(page)).toEqual({
    Server: 'Mattermost at chat.example.org:8065',
    Alerts: 'On A finished scan with new or reopened critical or high findings posts one alert; pull request scans never do. How alerts work',
    'Last alert': 'None yet.',
    Commands: 'On From 2 channels. 3 users may start scans; anyone there may ask for a status. How commands work',
  });
  await expect(page.locator('.chat [role="status"]')).toHaveText('None yet.');
  await expect(page.locator('.chat .conn')).toHaveClass(['conn on', 'conn on']);
  await axe0(page, 'chat ready');
});

for (const width of [1280, 390]) {
  test(`${width} px: sent and failed, keyboard to the scan link; no horizontal scroll`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const s = await stub(page, ON);
    await open(page);
    await shot(page, 'ready');
    s.body = with_({ last: sent });
    await again(page);
    await expect(page.locator('.chat [role="status"]')).toHaveText(/^Sent for scan 41 at \d{4}-\d\d-\d\d \d\d:\d\d\.$/);
    await linksAreOurs(page);
    await noHScroll(page);
    await axe0(page, `chat sent ${width}`);
    await shot(page, 'sent');
    // a 300-character message without a space, as the API caps it, wraps instead of widening the page
    s.body = with_({ last: failed('chat_rejected', `${EVIL} ${'x'.repeat(200)}`) });
    await again(page);
    const status = page.locator('.chat [role="status"]');
    await expect(status).toContainText('Failed for scan 41');
    await noHScroll(page);
    await axe0(page, `chat failed ${width}`);
    await shot(page, 'failed');
    s.body = with_({ on: false, token_set: false }, { users: 0 });
    await again(page);
    await expect(page.locator('.chat .conn').first()).toHaveText('Off');
    await shot(page, 'notoken');
    s.body = { server: null };
    await again(page);
    await expect(page.locator('.chat p')).toContainText('Off. Set BERITE_CHAT');
    await shot(page, 'off');
    // keyboard: Tab reaches the scan link, Enter opens the scan
    s.body = with_({ last: sent });
    await again(page);
    const link = page.locator('.chat').getByRole('link', { name: 'scan 41' });
    for (let i = 0; i < 60 && !(await link.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press('Tab');
    await expect(link).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#\/scans\/41$/);
  });
}

test('the chat server\'s message and the host stay text: no markup, no mention, no link', async ({ page }) => {
  await stub(page, { ...with_({ last: failed('chat_auth', EVIL) }), host: 'evil<b>x</b>.example.org' });
  await open(page);
  const status = page.locator('.chat [role="status"]');
  await expect(status).toHaveText(/^Failed for scan 41 at .+\. The chat server didn’t accept the alert: the key or the bot is wrong, or the webhook is locked to another channel\. (.+) Troubleshooting$/);
  await expect(status.locator('.op-msg')).toHaveText(EVIL);
  await expect(page.locator('.chat dd').first()).toHaveText('Mattermost at evil<b>x</b>.example.org');
  await expect(page.locator('.chat img, .chat b')).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined();
  await linksAreOurs(page);
  expect(await page.locator('.chat a').allTextContents()).toEqual(['How alerts work', 'scan 41', 'Troubleshooting', 'How commands work']);
  await expect(status.getByRole('link', { name: 'Troubleshooting' })).toHaveAttribute('href', '/docs/use/chatops/#troubleshooting');
  await axe0(page, 'chat hostile');
});

test('every error class reads its text; an unknown class or a missing scan id still reads', async ({ page }) => {
  const want: [string | null, string][] = [
    ['chat_auth', 'The chat server didn’t accept the alert: the key or the bot is wrong, or the webhook is locked to another channel.'],
    ['chat_rejected', 'The chat server refused the alert: the webhook was deleted, or the stream doesn’t exist.'],
    ['chat_cert', 'The chat server’s certificate isn’t trusted.'],
    ['chat_unreachable', 'Berite can’t reach the chat server: check BERITE_CHAT_URL, and that chat is in COMPOSE_PROFILES.'],
    ['chat_error', 'The chat server answered with an error. The next alert tries again.'],
    ['chat_new_class', 'The chat server answered with an error. The next alert tries again.'],
    [null, 'The chat server answered with an error. The next alert tries again.'],
  ];
  const s = await stub(page, ON);
  await open(page);
  for (const [cls, text] of want) {
    s.body = with_({ last: failed(cls, cls === 'chat_cert' ? 'the chat server\'s certificate isn\'t trusted: set BERITE_CHAT_CA_FILE' : null) });
    await again(page);
    const status = page.locator('.chat [role="status"]');
    await expect(status, String(cls)).toContainText(text);
    if (cls === 'chat_cert') await expect(status.locator('.op-msg')).toHaveText('the chat server\'s certificate isn\'t trusted: set BERITE_CHAT_CA_FILE');
    else await expect(status.locator('.op-msg')).toHaveCount(0);
  }
  s.body = with_({ last: { ...sent, scan_id: 'javascript:alert(1)' } });
  await again(page);
  await expect(page.locator('.chat [role="status"]')).toHaveText(/^Sent for a scan at /);
  await linksAreOurs(page);
});

// Matrix: the worker reads commands through a /sync loop, so the panel says whether it is listening (a sync answered
// in the last 2 minutes) and why not; an encrypted or unjoined room is named for alerts and for commands.
const ago = (s: number) => new Date(Date.now() - s * 1000).toISOString();
const MX = { server: 'matrix', host: 'matrix.example.org', alerts: { on: true, token_set: true, last: null },
  commands: { on: true, channels: 2, users: 3 }, sync: { at: ago(10), error: null, message: null } };
const mx = (alerts: object, commands: object = {}, sync: object = {}) => ({ ...MX, alerts: { ...MX.alerts, ...alerts },
  commands: { ...MX.commands, ...commands }, sync: { ...MX.sync, at: ago(10), ...sync } });
const WHO = 'From 2 rooms. 3 users may start scans; anyone there may ask for a status.';
const DATE = '\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d';
const hrefs = (page: Page) => page.locator('.chat a').evaluateAll((as) => as.map((a) => a.getAttribute('href')));

test('Matrix, healthy: listening with the last sync, the alert sent, a link to the Matrix setup', async ({ page }) => {
  await stub(page, mx({ last: sent }));
  await open(page);
  const r = await rows(page);
  expect(r.Server).toBe('Matrix at matrix.example.org Set up Matrix');
  expect(r.Alerts).toBe('On A finished scan with new or reopened critical or high findings posts one alert; pull request scans never do. How alerts work');
  expect(r['Last alert']).toMatch(new RegExp(`^Sent for scan 41 at ${DATE}\\.$`));
  expect(r.Commands).toMatch(new RegExp(`^Listening ${WHO} Last sync at ${DATE}\\. How commands work$`));
  await expect(page.locator('.chat .conn')).toHaveText(['On', 'Listening']);
  await expect(page.locator('.chat .conn')).toHaveClass(['conn on', 'conn on']);
  await expect(page.locator('.chat [role="status"]')).toHaveCount(2);
  expect(await hrefs(page)).toEqual(['/docs/use/chatops/matrix/', '/docs/use/chatops/#alerts', '#/scans/41', '/docs/use/chatops/#commands']);
  await axe0(page, 'matrix listening');
});

test('Matrix, a token but no alert room and no sync yet: alerts off, not listening, what to set', async ({ page }) => {
  await stub(page, mx({ on: false }, { channels: 1, users: 0 }, { at: null }));
  await open(page);
  expect(await rows(page)).toEqual({
    Server: 'Matrix at matrix.example.org Set up Matrix',
    Alerts: 'Off The worker has no BERITE_CHAT_ALERT_CHANNEL, the alert room’s id. Set it, then run docker compose up -d. How alerts work',
    Commands: 'Not listening From 1 room. Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status. No sync has answered yet: is the worker running? Troubleshooting How commands work',
  });
  await expect(page.locator('.chat .conn')).toHaveClass(['conn off', 'conn off']);
  await axe0(page, 'matrix no alert room');
});

test('Matrix, the last sync over 2 minutes ago: not listening, is the worker running', async ({ page }) => {
  await stub(page, mx({}, {}, { at: ago(180) }));
  await open(page);
  expect((await rows(page)).Commands).toMatch(new RegExp(`^Not listening ${WHO} No sync since ${DATE}: is the worker running\\? Troubleshooting How commands work$`));
  await expect(page.locator('.chat .conn').last()).toHaveClass('conn off');
  await axe0(page, 'matrix stale');
});

test('Matrix, encrypted rooms: the alert room and a listed room are named, the loop still listens', async ({ page }) => {
  await stub(page, mx({ last: failed('chat_encrypted') }, {}, { error: 'chat_encrypted', message: null }));
  await open(page);
  const r = await rows(page);
  expect(r['Last alert']).toMatch(new RegExp(`^Failed for scan 41 at ${DATE}\\. The alert room is encrypted: Berite sends nothing there\\. Use an unencrypted room\\. Troubleshooting$`));
  expect(r.Commands).toBe(`Listening ${WHO} A listed room is encrypted: Berite can’t read it. Use an unencrypted room. Troubleshooting How commands work`);
  expect((await hrefs(page)).filter((h) => h!.endsWith('#troubleshooting'))).toEqual(Array(2).fill('/docs/use/chatops/matrix/#troubleshooting'));
  await expect(page.locator('.chat .conn')).toHaveClass(['conn on', 'conn off']); // listening, but not every room
  await axe0(page, 'matrix encrypted');
});

test('Matrix, Berite not in the rooms: invite the bot, for alerts and for commands', async ({ page }) => {
  await stub(page, mx({ last: failed('chat_not_joined', 'M_FORBIDDEN: You are not invited to this room.') }, {},
    { error: 'chat_not_joined', message: null }));
  await open(page);
  const r = await rows(page);
  expect(r['Last alert']).toContain('. Berite isn’t in the alert room and can’t join it: invite the bot. M_FORBIDDEN: You are not invited to this room. Troubleshooting');
  expect(r.Commands).toBe(`Listening ${WHO} Berite isn’t in a listed room: invite the bot. Troubleshooting How commands work`);
  await axe0(page, 'matrix not joined');
});

test('Matrix, commands off: no room listed, no token, no worker yet', async ({ page }) => {
  const s = await stub(page, mx({}, { on: false, channels: 0 }));
  await open(page);
  const cmds = async () => (await rows(page)).Commands;
  expect(await cmds()).toBe('Off BERITE_CHAT_CHANNELS lists no room. How commands work');
  s.body = mx({ on: false, token_set: false }, { on: false });
  await again(page);
  expect(await rows(page)).toEqual({
    Server: 'Matrix at matrix.example.org Set up Matrix',
    Alerts: 'Off The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d. How alerts work',
    Commands: 'Off The worker has no BERITE_CHAT_ALERT_TOKEN, which also reads commands on Matrix. How commands work',
  });
  await expect(page.locator('.chat .conn')).toHaveClass(['conn off', 'conn off']);
  s.body = mx({ on: false, token_set: null }, { on: false }, { at: null });
  await again(page);
  expect(await cmds()).toBe('Not known yet No worker has reported yet. How commands work');
  await expect(page.locator('.chat .conn')).toHaveClass(['conn', 'conn']); // grey: not known
  await axe0(page, 'matrix commands off');
});

test('Matrix, every class reads the homeserver\'s text for alerts and for the sync loop; the message stays text', async ({ page }) => {
  const want: [string | null, string, string][] = [
    ['chat_auth', 'The homeserver didn’t accept the bot’s access token: it is wrong or was logged out.', 'The homeserver didn’t accept the bot’s access token: it is wrong or was logged out.'],
    ['chat_rejected', 'The homeserver refused the request: check the room ids, and that every listed user is on the bot’s server.', 'The homeserver refused the request: check the room ids, and that every listed user is on the bot’s server.'],
    ['chat_cert', 'The chat server’s certificate isn’t trusted.', 'The chat server’s certificate isn’t trusted.'],
    ['chat_unreachable', 'Berite can’t reach the chat server: check BERITE_CHAT_URL, and that chat is in COMPOSE_PROFILES.', 'Berite can’t reach the chat server: check BERITE_CHAT_URL, and that chat is in COMPOSE_PROFILES.'],
    ['chat_error', 'The chat server answered with an error. The next alert tries again.', 'The homeserver answered with an error; Berite keeps trying.'],
    ['chat_new_class', 'The chat server answered with an error. The next alert tries again.', 'The homeserver answered with an error; Berite keeps trying.'],
  ];
  const s = await stub(page, MX);
  await open(page);
  for (const [cls, alert, cmds] of want) {
    s.body = mx({ last: failed(cls, EVIL) }, {}, { error: cls, message: EVIL });
    await again(page);
    const r = await rows(page);
    expect(r['Last alert'], String(cls)).toContain(`. ${alert} ${EVIL} Troubleshooting`);
    expect(r.Commands, String(cls)).toBe(`Not listening ${WHO} ${cmds} ${EVIL} Troubleshooting How commands work`);
  }
  await expect(page.locator('.chat .op-msg')).toHaveText([EVIL, EVIL]);
  await expect(page.locator('.chat img, .chat b')).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined();
  await linksAreOurs(page);
  await axe0(page, 'matrix hostile');
});

for (const width of [1280, 390]) {
  test(`Matrix, ${width} px: every new state fits, passes axe and is shot`, async ({ page }) => {
    test.slow(); // 7 states, each with axe in both themes: 11-14 s alone in Firefox, past 60 s on a busy runner
    await page.setViewportSize({ width, height: 900 });
    const long = `${EVIL} ${'x'.repeat(200)}`;
    const states: [string, object][] = [
      ['listening', mx({ last: sent })],
      ['noroom', mx({ on: false }, { channels: 1, users: 0 }, { at: null })],
      ['stale', mx({}, {}, { at: ago(180) })],
      ['encrypted', mx({ last: failed('chat_encrypted') }, {}, { error: 'chat_encrypted', message: null })],
      ['notjoined', mx({ last: failed('chat_not_joined', 'M_FORBIDDEN: You are not invited to this room.') }, {}, { error: 'chat_not_joined', message: null })],
      ['auth', mx({ last: failed('chat_auth', long) }, {}, { error: 'chat_auth', message: long })],
      ['nocommands', mx({ on: false, token_set: false }, { on: false })],
    ];
    const s = await stub(page, MX);
    await open(page);
    for (const [name, body] of states) {
      s.body = body;
      await again(page);
      await expect(page.locator('.chat a').first()).toHaveAttribute('href', '/docs/use/chatops/matrix/');
      await noHScroll(page);
      await linksAreOurs(page);
      await axe0(page, `matrix ${name} ${width}`);
      await shot(page, `matrix-${name}`);
    }
  });
}
