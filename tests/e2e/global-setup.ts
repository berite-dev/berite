import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import type { FullConfig } from '@playwright/test';

// One account per role for the app's specs, made before them and switched off after them. The first is made with the
// command on the server: BERITE_ADMIN, if the stack isn't this folder's Compose project. The specs read the accounts from
// BERITE_E2E_ACCOUNTS. Set it yourself, {"password": "…", "admin": "<name>", "lead": …, "member": …, "viewer": …}, for a
// server whose command you can't run.
export default async function setup(config: FullConfig) {
  if (!process.env.BERITE_API_TOKEN || process.env.BERITE_E2E_ACCOUNTS) return; // the live site has no server of ours
  const base = config.projects[0].use.baseURL!, password = randomBytes(12).toString('hex'), run = randomBytes(3).toString('hex');
  let cookie = '';
  async function ask(method: string, path: string, body?: object) {
    const res = await fetch(new URL(path, base), { method, body: body && JSON.stringify(body), headers: { 'Content-Type': 'application/json', Origin: new URL(base).origin, Cookie: cookie } });
    if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${await res.text()}`);
    return res;
  }
  const choose = (link: string) => ask('POST', '/v1/link', { secret: link.split('#/link/')[1], password });
  async function signIn(name: string) {
    const set = (await ask('POST', '/v1/session', { name, password })).headers.getSetCookie();
    cookie = set.map((c) => c.split(';')[0]).filter((c) => !c.endsWith('=')).join('; '); // the empty ones delete the cookie of the other name
  }

  const names = Object.fromEntries(['admin', 'lead', 'member', 'viewer'].map((role) => [role, `e2e-${role}-${run}`]));
  const [command, ...args] = (process.env.BERITE_ADMIN ?? 'docker compose exec -T api /berite admin').split(' ');
  let out: string;
  try { out = execFileSync(command, [...args, names.admin], { encoding: 'utf8', stdio: 'pipe' }); } catch (e) {
    throw new Error(`No test account: "${command} ${args.join(' ')}" failed. Set BERITE_ADMIN to the command that makes an Admin on this stack.`, { cause: e });
  }
  await choose(/\S+#\/link\/\S+/.exec(out)![0]);

  async function end() {
    await signIn(names.admin); // a spec may have ended every session
    const { accounts } = await (await ask('GET', '/v1/accounts')).json();
    const mine = accounts.filter((x: { name: string; active: boolean }) => x.active && x.name.startsWith('e2e-') && x.name.endsWith(run));
    // first a password nobody knows: the one of this run is in the traces of failed tests, and the last Admin can't be switched off
    await ask('PUT', '/v1/me/password', { old: password, password: randomBytes(32).toString('hex') });
    const left: string[] = [];
    for (const a of mine.sort((x: { name: string }) => (x.name === names.admin ? 1 : -1))) { // the Admin last
      await ask('PATCH', `/v1/accounts/${a.id}`, { active: false }).catch((e) => left.push(`${a.name}: ${e.message}`));
    }
    await ask('DELETE', '/v1/sessions').catch(() => {}); // none is left once the Admin is switched off
    if (left.length) console.warn(`Test accounts that are still on. Switch them off under Users:\n${left.join('\n')}`);
  }
  try {
    await signIn(names.admin);
    for (const role of ['lead', 'member', 'viewer']) {
      const { link } = await (await ask('POST', '/v1/accounts', { name: names[role], role, confirm: password })).json();
      await choose(link);
    }
  } catch (e) {
    await end().catch((x) => console.warn(`The test account ${names.admin} may still be on: ${x.message}`)); // Playwright runs the end only after a good start
    throw e;
  }
  process.env.BERITE_E2E_ACCOUNTS = JSON.stringify({ password, ...names });
  return end;
}
