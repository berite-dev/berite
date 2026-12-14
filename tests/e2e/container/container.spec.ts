import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';

// BERITE_CONTAINER: app container name (e.g. from `docker compose ps`). BERITE_DB_CONTAINER, BERITE_WORKER_CONTAINER: optional.
const app = process.env.BERITE_CONTAINER;
const worker = process.env.BERITE_WORKER_CONTAINER;
const containers = [app, process.env.BERITE_DB_CONTAINER, worker].filter((c): c is string => !!c);

test.skip(!app, 'set BERITE_CONTAINER to the running app container name');

/** `docker <args>`. Callers check every arg, because without access to the socket it goes through a `sg docker` shell. */
function docker(...args: string[]) {
  try {
    return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    if (!String((e as { stderr?: string }).stderr).includes('permission denied')) throw e;
    return execFileSync('sg', ['docker', '-c', ['docker', ...args].join(' ')], { encoding: 'utf8' });
  }
}

function inspect(name: string) {
  if (!/^[\w.-]+$/.test(name)) throw new Error(`bad container name: ${name}`);
  return JSON.parse(docker('inspect', name))[0];
}

/** Every running container of the app's compose project (incl. docker-guard, docker-proxy and the egress proxies),
 * or the named containers when the app runs outside compose. */
function running(): string[] {
  const project: string | undefined = inspect(app!).Config.Labels?.['com.docker.compose.project'];
  if (!project) return containers;
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(project)) throw new Error(`bad compose project: ${project}`);
  return docker('ps', '-q', '--filter', `label=com.docker.compose.project=${project}`).split('\n').filter(Boolean);
}

const db = process.env.BERITE_DB_CONTAINER;
/** One SQL query as the bootstrap superuser inside the db container (unix socket), rows as "a|b" lines. */
const psql = (sql: string) =>
  execFileSync('docker', ['exec', db!, 'psql', '-U', 'berite', '-d', 'berite', '-AtXqc', sql], { encoding: 'utf8' }).trim();

// api and worker log in as non-superuser DML roles; migration 0016 dropped the waitlist table.
test('TC-49 api/worker DB sessions use non-superuser roles; no waitlist table', async ({ request }) => {
  test.skip(!db, 'set BERITE_DB_CONTAINER');
  expect((await request.get('/readyz')).status()).toBe(200); // makes sure the api pool holds a connection
  const sessions = psql(`SELECT DISTINCT a.usename, r.rolsuper FROM pg_stat_activity a JOIN pg_roles r ON r.rolname = a.usename
    WHERE a.datname = 'berite' AND a.usename <> 'berite' ORDER BY 1`);
  expect(sessions.split('\n')).toEqual(['berite_api|f', 'berite_worker|f']);
  expect(psql(`SELECT to_regclass('public.waitlist') IS NULL`)).toBe('t');
  expect(psql(`SELECT rolsuper OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = 'berite_app'`)).toBe('f');
});

// Every stored fingerprint is the keyed form (HMAC, "h1:" prefix), incl. rekeyed legacy rows.
test('TC-50 every stored finding key is a keyed fingerprint', () => {
  test.skip(!db, 'set BERITE_DB_CONTAINER');
  expect(psql(`SELECT count(*) FROM finding WHERE key NOT LIKE 'h1:%'`)).toBe('0');
});

// The worker starts our own scanner build, not the upstream image with known CVEs.
test('TC-51 worker is configured for the berite-gitleaks image, and that image exists', () => {
  test.skip(!worker, 'set BERITE_WORKER_CONTAINER');
  const env: string[] = inspect(worker!).Config.Env;
  const image = env.find((e) => e.startsWith('BERITE_GITLEAKS_IMAGE='))?.split('=')[1];
  expect(image).toMatch(/^berite-gitleaks:/);
  expect(execFileSync('docker', ['image', 'inspect', '--format', '{{.Id}}', image!], { encoding: 'utf8' })).toMatch(/^sha256:/);
});

test('TC-30 published ports bind 127.0.0.1 only', () => {
  for (const id of running()) {
    const c = inspect(id), name = c.Name;
    const ports = c.NetworkSettings.Ports ?? {};
    for (const [port, bindings] of Object.entries(ports)) {
      for (const b of (bindings as { HostIp: string }[] | null) ?? []) {
        expect(b.HostIp, `${name} ${port}`).toBe('127.0.0.1');
      }
    }
  }
});

test('TC-31 app container runs as non-root and unprivileged', () => {
  const c = inspect(app!);
  expect(c.Config.User, 'USER set in image or compose').toMatch(/^(?!0(:|$))(?!root(:|$)).+/);
  expect(c.HostConfig.Privileged).toBe(false);
});

test('TC-32 app container healthcheck is green', async () => {
  test.setTimeout(120_000);
  expect(inspect(app!).Config.Healthcheck?.Test, 'HEALTHCHECK defined').toBeTruthy();
  await expect.poll(() => inspect(app!).State.Health?.Status, { timeout: 90_000 }).toBe('healthy');
});

// Hardening: read-only root fs, no capabilities, no privilege gain.
test('TC-33 every container: read-only rootfs, cap_drop ALL, no-new-privileges; worker non-root', () => {
  for (const id of running()) {
    const c = inspect(id), name = c.Name, h = c.HostConfig;
    expect(h.ReadonlyRootfs, `${name} ReadonlyRootfs`).toBe(true);
    expect(h.CapDrop ?? [], `${name} CapDrop`).toContain('ALL');
    expect(h.CapAdd ?? [], `${name} CapAdd`).toEqual([]);
    expect(h.SecurityOpt ?? [], `${name} SecurityOpt`).toContain('no-new-privileges:true');
    expect(h.Privileged, `${name} Privileged`).toBe(false);
  }
  if (worker) expect(inspect(worker).Config.User, 'worker user').toMatch(/^(?!0(:|$))(?!root(:|$)).+/);
});
