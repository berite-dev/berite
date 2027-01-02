import { test, expect, type Page } from '@playwright/test';
import { TOKEN, signIn } from './app-helpers';

// What a screen reader is told on the app's key screens: names, roles, states and the order of key controls.
// Partial snapshots (extra nodes are allowed, order is not) with regexes for counts, times, ids and hashes,
// so only a real name, role, state or order change fails. Data: one import of fixtures/a11y-demo.sarif at "demo",
// as the Accessibility workflow sets it up.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8090 npx playwright test ui/app-aria --project chromium --no-deps
test.use({ viewport: { width: 1600, height: 900 } }); // wide: beside the open menu and the detail, the list has room for every column
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

/** The demo import's scan id, or undefined on a stack without it. */
async function demoScan(page: Page) {
  const res = await page.request.get('/v1/scans?limit=100', { headers: { Authorization: `Bearer ${TOKEN}` } });
  const scans: { id: number; type?: string; path: string | null; status: string }[] = (await res.json()).scans;
  return scans.find((s) => s.type === 'import' && s.path === 'demo' && s.status === 'done')?.id;
}

test.beforeEach(async ({ page }) => {
  test.skip(!(await demoScan(page)), 'needs the demo SARIF import at "demo" (see the Accessibility workflow)');
});

test('sign-in: a heading, the labelled fields and the Sign in button; the menu only links home', async ({ page }) => {
  await page.goto('/app/');
  await expect(page.getByRole('navigation', { name: 'Main' })).toMatchAriaSnapshot(`
    - navigation "Main":
      - /children: equal
      - link "Berite"
  `);
  await expect(page.getByRole('main')).toMatchAriaSnapshot(`
    - main:
      - heading "Sign in to Berite" [level=1]
      - textbox "Name"
      - textbox "Password"
      - button "Sign in"
  `);
});

test('app shell: the main navigation, in order, and the menu toggle’s expanded state', async ({ page }) => {
  await signIn(page, '#/findings');
  const nav = page.getByRole('navigation', { name: 'Main' });
  await expect(nav).toMatchAriaSnapshot(`
    - navigation "Main":
      - /children: equal
      - link "Berite"
      - list:
        - listitem:
          - link "Dashboard"
        - listitem:
          - link /^Findings/
        - listitem:
          - link /^Scans/
        - listitem:
          - link /^Repositories/
        - listitem:
          - link "VMs"
        - listitem:
          - link "Network"
      - paragraph: Findings by kind
      - list "Findings by kind"
      - paragraph: Settings
      - list "Settings":
        - listitem:
          - link /^Integrations/
        - listitem:
          - link "Users"
        - listitem:
          - link "Log"
      - list:
        - listitem:
          - link "Docs"
        - listitem:
          - 'button /^Theme: \\w+\\. Switch to \\w+ theme$/'
        - listitem:
          - link "My account"
        - listitem:
          - button "Sign out"
        - listitem:
          - button "Fold menu" [expanded]
  `);
  await nav.getByRole('button', { name: 'Fold menu' }).click();
  await expect(nav).toMatchAriaSnapshot(`
    - navigation "Main":
      - list:
        - listitem:
          - button "Open menu" [expanded=false]
  `);
});

test('Scans list: the mode switch with its pressed state, the scan form and the scans table', async ({ page }) => {
  await signIn(page, '#/scans');
  await expect(page.getByRole('main')).toMatchAriaSnapshot(`
    - main:
      - heading "Scans" [level=1]
      - group "What to scan":
        - /children: equal
        - button "Directory" [pressed]
        - button "Web app URL" [pressed=false]
        - button "Container image" [pressed=false]
        - button "Repository" [pressed=false]
        - button "Cloud account" [pressed=false]
        - button "Kubernetes cluster" [pressed=false]
        - button "Import SARIF" [pressed=false]
        - button "Import SBOM" [pressed=false]
      - combobox "Directory"
      - button "Start scan"
      - table "Scans, newest first.":
        - rowgroup:
          - row:
            - columnheader "Scan"
            - columnheader "What was scanned"
            - columnheader "Status"
            - columnheader "Open findings"
            - columnheader "New"
            - columnheader "Fixed"
            - columnheader "Dup ratio"
            - columnheader "Finished"
            - columnheader "Took"
        - rowgroup:
          - row:
            - cell:
              - link /^Scan \\d+$/
  `);
});

test('Scan page: the heading, the counts, the exports, details and the findings it last saw', async ({ page }) => {
  await signIn(page, `#/scans/${await demoScan(page)}`);
  await expect(page.getByRole('main')).toMatchAriaSnapshot(`
    - main:
      - paragraph:
        - link "Scans"
      - heading /^Scan \\d+ of demo$/ [level=1]
      - term: Open findings
      - term: New in this scan
      - term: Fixed by this scan
      - term: Scanner reports
      - term: Dup ratio
      - region "Exports":
        - heading "Exports" [level=2]
        - heading "Findings" [level=3]
        - list "Findings":
          - listitem:
            - button "Download JSON"
          - listitem:
            - button "Download CSV"
      - region "Details":
        - heading "Details" [level=2]
      - region /^Findings last seen in this scan \\d+$/:
        - heading /^Findings last seen in this scan \\d+$/ [level=2]
        - link "View all in Findings"
        - table "Up to 8 of the findings this scan was the last to report, most severe first.":
          - rowgroup:
            - row:
              - columnheader "Severity"
              - columnheader "Finding"
              - columnheader "Location"
              - columnheader "Reported by"
          - rowgroup:
            - row:
              - cell "critical"
              - cell:
                - link "SQL built from user input"
  `);
});

test('VEX upload panel on the scan page: heading, the labelled file field and the Upload button', async ({ page }) => {
  await signIn(page, `#/scans/${await demoScan(page)}`);
  await expect(page.getByRole('region', { name: /^VEX documents/ })).toMatchAriaSnapshot(`
    - region /^VEX documents( \\d+)?$/:
      - heading /^VEX documents( \\d+)?$/ [level=2]
      - form "Upload VEX":
        - /children: equal
        - text: VEX file
        - button "VEX file"
        - button "Upload VEX"
        - paragraph: /^OpenVEX or CycloneDX VEX JSON, up to 5 MiB\\./
      - status
  `);
});

test('Findings list: the severity filter with its pressed state, the filters in order and the table', async ({ page }) => {
  await signIn(page, '#/findings?repo=demo');
  const main = page.getByRole('main');
  await expect(main).toMatchAriaSnapshot(`
    - main:
      - heading "Findings" [level=1]
      - button /^Download CSV, \\d+ rows$/
      - group "Filter by severity":
        - /children: equal
        - button /^All \\d+$/ [pressed]
        - button /^Critical \\d+$/ [pressed=false]
        - button /^High \\d+$/ [pressed=false]
        - button /^Medium \\d+$/ [pressed=false]
        - button /^Low \\d+$/ [pressed=false]
        - button /^Info \\d+$/ [pressed=false]
      - combobox "Repository":
        - option /^demo \\(\\d+\\)$/ [selected]
      - combobox "Kind"
      - combobox "Reachability"
      - combobox "Exploits"
      - combobox "Status":
        - option "Open" [selected]
      - combobox "Triage"
      - combobox "Order":
        - option "Most severe first" [selected]
      - table "Findings, most severe first. Choose one to see its details.":
        - rowgroup:
          - row:
            - columnheader "Severity"
            - columnheader "Finding"
            - columnheader "Location"
            - columnheader "Reported by"
            - columnheader "Last seen"
        - rowgroup:
          - row:
            - cell "critical"
            - cell:
              - button "SQL built from user input, DEMO001, src/users.py:12, demo-checker"
          - row:
            - cell "high"
            - cell:
              - button "MD5 used for passwords, DEMO002, src/auth.py:30, demo-checker"
  `);
  await main.getByRole('group', { name: 'Filter by severity' }).getByRole('button', { name: /^Critical/ }).click();
  await expect(main.getByRole('group', { name: 'Filter by severity' })).toMatchAriaSnapshot(`
    - group "Filter by severity":
      - button /^All \\d+$/ [pressed=false]
      - button /^Critical \\d+$/ [pressed]
      - button /^High \\d+$/ [pressed=false]
  `);
});

test('finding detail: the facts, the Ignore… button and the AI actions while AI is off', async ({ page }) => {
  await page.route(/\/v1\/meta$/, (r) => r.fulfill({ json: { ai: { enabled: false, model: null } } })); // off, whatever this stack runs
  await signIn(page, '#/findings?repo=demo');
  await page.getByRole('button', { name: /^SQL built from user input,/ }).click();
  await expect(page.getByRole('complementary')).toMatchAriaSnapshot(`
    - complementary "SQL built from user input":
      - text: critical
      - heading "SQL built from user input" [level=2]
      - term: Rule
      - definition: DEMO001
      - term: Location
      - definition: src/users.py:12
      - term: CWE
      - definition:
        - link "CWE-89"
      - term: Status
      - definition: open
      - term: Last seen
      - definition:
        - link /^scan \\d+$/
      - term: Fingerprint
      - definition:
        - text: /^[0-9a-f]{8}…$/
        - button "Copy fingerprint"
      - button "Ignore…"
      - heading "Source" [level=3]
      - region "AI assist":
        - heading "AI assist" [level=3]
        - paragraph:
          - link "AI assist settings"
        - button "Explain" [disabled]
        - button "Suggest a fix" [disabled]
        - button "Triage hint" [disabled]
  `);
});

test('Ignore… open: the reason radios in a named group, the labelled note, then Ignore finding and Cancel', async ({ page }) => {
  await signIn(page, '#/findings?repo=demo');
  await page.getByRole('button', { name: /^SQL built from user input,/ }).click();
  const detail = page.getByRole('complementary');
  await detail.getByRole('button', { name: 'Ignore…' }).click();
  await expect(detail).toMatchAriaSnapshot(`
    - complementary "SQL built from user input":
      - heading "SQL built from user input" [level=2]
      - form "Ignore this finding":
        - group "Why ignore it?":
          - radio "False positive" [checked=false]
          - radio "Accepted risk" [checked=false]
        - textbox "Note (optional)"
        - paragraph: Up to 500 characters. Later scans keep it ignored.
        - button "Ignore finding"
        - button "Cancel"
  `);
  // nothing is saved: Cancel brings the button back, so reruns see the same open finding
  await detail.getByRole('button', { name: 'Cancel' }).click();
  await expect(detail.getByRole('button', { name: 'Ignore…' })).toBeVisible();
});
