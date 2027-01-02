import { test, expect } from '@playwright/test';
import { TOKEN, signIn, axe0, noHScroll } from './app-helpers';

// The VMs page: adding one shows its token once, in commands that work as they are; its report shows; removing it ends
// the token. It makes one VM and removes it.
// Run: npx playwright test ui/app-vms --project chromium --no-deps
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

test('a VM is added, reports with the token from its commands, and is removed', async ({ page, playwright, baseURL }) => {
  const name = `e2e-vm-${Date.now()}`;
  await signIn(page, '#/vms');
  await page.getByLabel('Name of the VM').fill('no/slash');
  await page.getByRole('button', { name: 'Add VM' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Couldn’t add the VM' }).or(page.locator('#vm-add-error'))).toContainText('name must be');
  await page.getByLabel('Name of the VM').fill(name);
  await page.getByRole('button', { name: 'Add VM' }).click();

  const setup = page.getByRole('region', { name: `Set up ${name}` });
  await expect(setup.getByRole('heading')).toBeFocused();
  await expect(setup.locator('pre')).toHaveCount(4);
  const first = await setup.locator('pre').first().innerText();
  expect(first).toContain(`" ${new URL(baseURL!).origin} brt_`);
  await axe0(page, 'a VM being set up');
  const row = page.getByRole('row', { name: new RegExp(name) });
  await expect(row).toContainText('None yet');

  const vm = await playwright.request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer ${/brt_[\w-]+/.exec(first)![0]}` } });
  const report = () => vm.post('/v1/vms/report', { headers: { 'Content-Type': 'text/plain' }, data: 'os\tdebian\t12\nkernel\t6.1.0-9-amd64\nreboot\ndeb\tbash\tii \t5.2\tamd64\tbash\t5.2\n' });
  expect((await report()).status()).toBe(202);
  expect((await vm.get('/v1/vms')).status(), 'the token reads nothing').toBe(401);
  await page.reload();
  await expect(page.getByText(/brt_/), 'the token shows once').toHaveCount(0);
  await expect(row).toContainText('debian 12, kernel 6.1.0-9-amd64, 1 package');
  await expect(row).toContainText('Restart this VM: a newer kernel is installed but not running.');
  await page.setViewportSize({ width: 375, height: 800 });
  await noHScroll(page);
  await expect(row).toContainText('Last report 20');

  await row.getByRole('button', { name: `Remove ${name}` }).click();
  const confirm = page.getByRole('group', { name: `Remove ${name} from Berite?` });
  await expect(confirm.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await confirm.getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText(`Removed ${name}.`)).toBeVisible();
  await expect(row).toHaveCount(0);
  expect((await report()).status(), 'a removed VM’s token').toBe(401);
  await vm.dispose();
});
