import {LIMIT_KEYS, PLAN_FREE, PLAN_PLUS} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, createTrigger, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {dialogOf, p7World} from "./p7-support.ts";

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
  });
}
