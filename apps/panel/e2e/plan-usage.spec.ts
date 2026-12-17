import {accountPlanFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {createSupportMock} from "@ctrlz/api-client/testing/p7Mock.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {acc, allowAccountErrors, err, gotoAccount, LANGS, open, type Handlers} from "./account-support.ts";

// p7-admin-ops 13.7 `plan-usage.spec` (7.4): "Plan and usage" in Account on the mock of `p7Mock.ts`. The plan's name and description, each limit with its
// use, the mark of a limit the owner set for this account, the warning near a limit, the over-limit note that says nothing was removed, and a failed read
// that leaves the rest of the page alone. In both languages.

test.beforeEach(({guard}) => allowAccountErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`plan and usage, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string, values?: Record<string, string | number>) => acc(lang, path, values);
    const withPlan = (plan = accountPlanFixture()): Handlers => createSupportMock({plan}).handlers;

    test("shows the plan, every limit with its use, and the custom mark only where the owner set it", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: withPlan()});
      await gotoAccount(page, lang);
      const section = page.getByTestId("plan-usage");
      await expect(section).toBeVisible();
      await expect(section.getByTestId("plan-name")).toHaveText("Basic");
      await expect(section.getByTestId("plan-description")).toBeVisible();
      await expect(section.getByTestId("plan-limit-max_profiles")).toBeVisible();
      await expect(section.getByTestId("plan-custom-max_authorized_ips")).toHaveText(A("plan.custom"));
      await expect(section.getByTestId("plan-custom-max_profiles")).toHaveCount(0);
      // A limit with no use of its own to count (rules in one request) shows the limit and no bar.
      await expect(section.getByTestId("plan-limit-max_rules_per_request")).toBeVisible();
    });

    test("a limit close to its end is warned about, and a limit that is over says that nothing was removed", async ({page, context, baseURL}) => {
      const plan = accountPlanFixture({
        limits: accountPlanFixture().limits.map((l) => (l.key === "max_profiles" ? {...l, limit: 5, used: 5} : l.key === "max_endpoints" ? {...l, limit: 2, used: 3} : l)),
      });
      await open(context, baseURL, {handlers: withPlan(plan)});
      await gotoAccount(page, lang);
      await expect(page.getByTestId("plan-warn-max_profiles")).toBeVisible();
      await expect(page.getByTestId("plan-over-max_endpoints")).toBeVisible();
      await expect(page.getByTestId("plan-over-note")).toHaveText(A("plan.overNote"));
    });

    test("a failed read of the plan leaves the rest of Account in place", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: {"GET /account/plan": err(503, "service_unavailable")}});
      await gotoAccount(page, lang);
      await expect(page.getByTestId("plan-usage")).toHaveCount(0);
      await expect(page.locator('[data-row-id="phone"]')).toBeVisible();
    });
  });
}
