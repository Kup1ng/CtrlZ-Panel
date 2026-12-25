import {accountPlanFixture, tenantFeedbackFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {createSupportMock} from "@ctrlz/api-client/testing/p7Mock.ts";
import type {Page} from "@playwright/test";
import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {allowAccountErrors, err, type Handlers, type Lang, open} from "./account-support.ts";

// The smoke case of the P7 tenant screens (p7-admin-ops 13.7, spec 17.1, 19.1) on all 12 projects: "Plan and usage" in Account with a limit near its end
// and one over it, and `/support` with its list, its empty state, a failed read and the new-message dialog.

test.beforeEach(({guard}) => allowAccountErrors(guard));

type Screen = {name: string; path: string; handlers?: Handlers; ready: (page: Page) => Promise<void>; after?: (page: Page, lang: Lang) => Promise<void>};

const support = (items: ReturnType<typeof tenantFeedbackFixture>[], plan = accountPlanFixture()): Handlers => createSupportMock({items, plan}).handlers as Handlers;
const crowded = accountPlanFixture({
  limits: accountPlanFixture().limits.map((l) => (l.key === "max_profiles" ? {...l, used: 5} : l.key === "max_endpoints" ? {...l, limit: 2, used: 3} : l)),
});
const listed = [
  tenantFeedbackFixture(),
  tenantFeedbackFixture({status: "replied", admin_reply: "Restart the router.", replied_at: "2026-12-10T08:00:00Z"}),
  tenantFeedbackFixture({kind: "feature", status: "closed"}),
];

const SCREENS: Screen[] = [
  {name: "plan-usage", path: "/preferences/account", handlers: support([]), ready: (page) => expect(page.getByTestId("plan-usage")).toBeVisible()},
  {name: "plan-usage-limits", path: "/preferences/account", handlers: support([], crowded), ready: (page) => expect(page.getByTestId("plan-over-note")).toBeVisible()},
  {name: "plan-usage-failed", path: "/preferences/account", handlers: {"GET /account/plan": err(503, "service_unavailable")}, ready: (page) => expect(page.locator('[data-row-id="phone"]')).toBeVisible()},
  {name: "support", path: "/support", handlers: support(listed), ready: (page) => expect(page.getByTestId("support-list")).toBeVisible()},
  {name: "support-empty", path: "/support", handlers: support([]), ready: (page) => expect(page.getByTestId("support-actions")).toBeVisible()},
  {name: "support-failed", path: "/support", handlers: {"GET /feedback": err(503, "service_unavailable")}, ready: (page) => expect(page.getByTestId("support-actions")).toBeVisible()},
  {
    name: "support-dialog",
    path: "/support",
    handlers: support(listed),
    ready: (page) => expect(page.getByTestId("support-list")).toBeVisible(),
    after: async (page) => {
      await page.getByTestId("support-new-feature").click();
      await expect(page.getByTestId("feedback-body")).toBeVisible();
    },
  },
];

for (const screen of SCREENS) {
  test(`p7 ${screen.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    const lang = matrix!.lang;
    // The theme controller writes the signed-in user's saved theme back to the cookie, so the mocked /me carries the project's theme (as
    // account.matrix.spec.ts does): with the fixture's "system" the cookie the guard set is replaced by "system" once the page reads /me.
    await open(context, baseURL, {me: {user: {theme: matrix!.theme}}, handlers: screen.handlers});
    const response = await page.goto(`/${lang}${screen.path}`);
    await screen.ready(page);
    await screen.after?.(page, lang);
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `panel-p7-${screen.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}
