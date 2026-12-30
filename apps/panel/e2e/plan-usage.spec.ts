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

    // T-564: the number beside each cap, in the digits of the language, and the name of the parent that holds the most. The values are those of
    // accountPlanFixture (5, 2 / 50, 12 in "Home router" / 500 / 120); the Persian row is spelled out so that a format that fell back to Latin digits fails.
    test("each limit shows its use of its limit, the parent that holds the most, and no bar where nothing is counted", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: withPlan()});
      await gotoAccount(page, lang);
      const section = page.getByTestId("plan-usage");
      const digits = lang === "fa" ? {2: "۲", 5: "۵", 12: "۱۲", 50: "۵۰", 500: "۵۰۰", 120: "۱۲۰"} : {2: "2", 5: "5", 12: "12", 50: "50", 500: "500", 120: "120"};
      const usedOf = (used: 2 | 12, limit: 5 | 50) => A("plan.usedOf", {used: digits[used], limit: digits[limit]});
      // "2 of 5" / "۲ از ۵": the profiles' own use of its own limit.
      expect(usedOf(2, 5)).toBe(lang === "fa" ? "۲ از ۵" : "2 of 5");
      const profiles = section.getByTestId("plan-limit-max_profiles");
      await expect(profiles).toContainText(usedOf(2, 5));
      await expect(profiles.getByRole("meter")).toHaveAttribute("aria-valuenow", "2");
      await expect(profiles.getByRole("meter")).toHaveAttribute("aria-valuemax", "5");
      // The per-parent limit shows the largest count and names the parent that holds it.
      const clients = section.getByTestId("plan-limit-max_clients_per_endpoint");
      await expect(clients).toContainText(usedOf(12, 50));
      await expect(clients).toContainText(A("plan.per", {name: "Home router"}));
      await expect(clients.getByRole("meter")).toHaveAttribute("aria-valuenow", "12");
      await expect(clients.getByRole("meter")).toHaveAttribute("aria-valuemax", "50");
      // A limit with nothing to count shows its limit alone: no "of", no bar, no parent. The word is read from the message so that the check follows the language.
      const of = A("plan.usedOf", {used: "", limit: ""}).trim();
      for (const [key, limit] of [
        ["max_rules_per_request", digits[500]],
        ["max_publishes_per_hour", digits[120]],
      ] as const) {
        const row = section.getByTestId(`plan-limit-${key}`);
        await expect(row).toContainText(limit);
        await expect(row).not.toContainText(of);
        await expect(row.getByRole("meter")).toHaveCount(0);
        await expect(row).not.toContainText(A("plan.per", {name: ""}).trim());
      }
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
