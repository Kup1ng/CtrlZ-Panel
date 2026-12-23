import {LIMIT_KEYS, PLAN_FREE, PLAN_PLUS, TENANT_A, TENANT_B} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, createTrigger, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {dialogOf, p7World, pickReason} from "./p7-support.ts";

// p7-admin-ops 13.7 `plans.spec`: the Plans page on the mock of `p7Mock.ts`. A new plan, an edit that lowers a limit (says that nothing is deleted),
// a limit of zero (says what it closes), make-default, the delete that is refused for the default and for a plan with accounts, and the
// two-tenant rule: a plan write moves the count of the plan and no account row (13.1).

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`plans, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);

    test("the list shows the default and the number of accounts, and the default cannot be deleted", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/plans", P("plans.title"));
      await expect(page.getByTestId("plans-list").getByRole("listitem")).toHaveCount(2);
      await expect(page.getByTestId(`plan-${PLAN_FREE}`).getByTestId("plan-default")).toBeVisible();
      await expect(page.getByTestId(`plan-delete-${PLAN_FREE}`)).toBeDisabled();
      await expect(page.getByTestId(`plan-make-default-${PLAN_FREE}`)).toHaveCount(0);
    });

    test("a new plan is sent with its name and limits, and a limit of zero names what it closes", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/plans", P("plans.title"));
      await createTrigger(page, P("plans.create")).click();
      const dialog = dialogOf(page, P("plans.editor.createTitle"));
      await expect(dialog.getByTestId("plan-save")).toBeDisabled();
      await dialog.getByTestId("plan-name").fill("Family");
      // A new plan starts with every limit empty and Save stays off until all eleven hold a number (7.1), so the others get one first.
      for (const key of LIMIT_KEYS.filter((k) => k !== "max_profiles")) await dialog.locator(`input[name="${key}"]`).fill("5");
      await expect(dialog.getByTestId("plan-save")).toBeDisabled();
      await dialog.locator('input[name="max_profiles"]').fill("0");
      await expect(dialog.getByTestId("plan-zero")).toBeVisible();
      await dialog.locator('input[name="max_profiles"]').fill("30");
      await expect(dialog.getByTestId("plan-zero")).toHaveCount(0);
      await dialog.getByTestId("plan-save").click();
      await expect(page.getByTestId("plans-list").getByRole("listitem")).toHaveCount(3);
      expect(JSON.stringify(w.p7.state.bodies["POST /plans"])).toContain("Family");
    });

    test("an edit that lowers a limit says that nothing is deleted", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/plans", P("plans.title"));
      await page.getByTestId(`plan-edit-${PLAN_FREE}`).click();
      const dialog = dialogOf(page, P("plans.editor.editTitle"));
      await dialog.locator('input[name="max_profiles"]').fill("1");
      await expect(dialog.getByTestId("plan-lowered")).toBeVisible();
      await dialog.getByTestId("plan-save").click();
      await expect.poll(() => w.p7.state.writes).toContain("PUT /plans/{id}");
    });

    test("make default moves the chip, and a plan with accounts is refused its delete", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/plans", P("plans.title"));
      await page.getByTestId(`plan-make-default-${PLAN_PLUS}`).click();
      await dialogOf(page, P("plans.defaultDialog.title")).getByTestId("plan-default-confirm").click();
      await expect(page.getByTestId(`plan-${PLAN_PLUS}`)).toHaveAttribute("data-default", "true");
      // Basic still has an account, so its delete stays off and says why.
      await expect(page.getByTestId(`plan-delete-${PLAN_FREE}`)).toBeDisabled();
      await expect(page.getByTestId(`plan-${PLAN_FREE}`)).toContainText(P("plans.deleteBlock.in_use"));
    });

    test("a plan write moves no account row", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      const before = JSON.stringify(w.p7.state.tenants);
      await gotoShell(page, lang as Lang, "/plans", P("plans.title"));
      await page.getByTestId(`plan-edit-${PLAN_PLUS}`).click();
      const dialog = dialogOf(page, P("plans.editor.editTitle"));
      await dialog.getByTestId("plan-description").fill("More room");
      await dialog.getByTestId("plan-save").click();
      await expect.poll(() => w.p7.state.writes).toContain("PUT /plans/{id}");
      expect(JSON.stringify(w.p7.state.tenants)).toBe(before);
    });

    // p7-admin-ops 7.2 to 7.4 (T-336): the caps editor of the user's Plan and limits tab. The whole row is sent, an unticked limit is null, a limit
    // below the use is marked, a zero warns, an empty box cannot be saved, and the other account is not touched.
    test("the caps editor sends the whole row, marks a limit below the use, warns of a zero, and an unticked limit is null", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, `/users/${TENANT_A}?tab=plan`, "+989120001001");
      const otherBefore = JSON.stringify(w.p7.state.tenants.find((t) => t.tenant_id === TENANT_B));
      const tick = (key: string) => page.getByTestId(`cap-${key}`).getByRole("checkbox").locator("xpath=ancestor::label").click();
      const box = (key: string) => page.getByTestId(`cap-${key}`).locator(`input[name="${key}"]`);
      const save = page.getByTestId("caps-save");
      const sent = () => w.p7.state.bodies["PUT /tenants/{tenant_id}/entitlements"] as Record<string, unknown>[] | undefined;

      await page.getByTestId("caps-edit").click();
      await expect(page.getByTestId("caps-editor")).toBeVisible();
      // Nothing is changed yet: every limit follows the plan, no warning shows, Save is off.
      for (const key of LIMIT_KEYS) await expect(page.getByTestId(`cap-${key}`)).toContainText(P("tenant.caps.followsPlan"));
      await expect(save).toBeDisabled();
      await expect(page.getByTestId("caps-below")).toHaveCount(0);
      await expect(page.getByTestId("caps-zero")).toHaveCount(0);

      // A limit below what the account uses (Tenant A has 2 profiles) is marked, and equal to the use is not.
      await tick("max_profiles");
      await box("max_profiles").fill("1");
      await expect(page.getByTestId("caps-below")).toBeVisible();
      await expect(save).toBeEnabled();
      await box("max_profiles").fill("2");
      await expect(page.getByTestId("caps-below")).toHaveCount(0);
      await box("max_profiles").fill("1");
      await expect(page.getByTestId("caps-below")).toBeVisible();

      // A zero warns that the feature closes, and a value above the use takes the warning away.
      await tick("max_endpoints");
      await box("max_endpoints").fill("0");
      await expect(page.getByTestId("caps-zero")).toBeVisible();
      await box("max_endpoints").fill("4");
      await expect(page.getByTestId("caps-zero")).toHaveCount(0);
      // An empty box is no number: it cannot be saved, and nothing is sent.
      await box("max_endpoints").fill("");
      await expect(save).toBeDisabled();
      await box("max_endpoints").fill("4");
      await expect(save).toBeEnabled();
      expect(sent()).toBeUndefined();

      await save.click();
      const dialog = dialogOf(page, P("tenant.caps.dialog.title"));
      await expect(dialog).toBeVisible();
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByTestId("caps-confirm").click();
      await expect.poll(() => sent()?.length ?? 0).toBe(1);
      // The whole row: the two own limits as numbers and the other nine as null, never left out (a missing key is a 400).
      const row = sent()![0]!;
      for (const key of LIMIT_KEYS) expect(row, key).toHaveProperty(key);
      expect(row).toMatchObject({max_profiles: 1, max_endpoints: 4});
      for (const key of LIMIT_KEYS.filter((k) => k !== "max_profiles" && k !== "max_endpoints")) expect(row[key], key).toBeNull();
      expect(row).toHaveProperty("reason", "support");
      await expect(page.getByTestId("caps-editor")).toHaveCount(0);
      await expect(page.getByTestId("limit-max_profiles")).toHaveAttribute("data-custom", "true");
      await expect(page.getByTestId("limit-max_profiles")).toHaveAttribute("data-level", "over");
      await expect(page.getByTestId("limit-max_clients_per_endpoint")).toHaveAttribute("data-custom", "false");

      // Unticking a limit sends null for it and keeps the other own limit in the row.
      await page.getByTestId("caps-edit").click();
      await tick("max_profiles");
      await expect(page.getByTestId("cap-max_profiles")).toContainText(P("tenant.caps.followsPlan"));
      await save.click();
      const again = dialogOf(page, P("tenant.caps.dialog.title"));
      await pickReason(page, lang as Lang, again, "support");
      await again.getByTestId("caps-confirm").click();
      await expect.poll(() => sent()?.length ?? 0).toBe(2);
      expect(sent()![1]).toMatchObject({max_profiles: null, max_endpoints: 4});
      await expect(page.getByTestId("limit-max_profiles")).toHaveAttribute("data-custom", "false");
      // Two tenants: both writes were for A, and the account of B is as it was.
      expect(JSON.stringify(w.p7.state.tenants.find((t) => t.tenant_id === TENANT_B))).toBe(otherBefore);
    });
  });
}
