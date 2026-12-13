import {feedbackFixture, TENANT_A, TENANT_B} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, commonText, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {p7World} from "./p7-support.ts";

// p7-admin-ops 13.7 `feedback.spec` (admin side): the Feedback page on the mock of `p7Mock.ts`. A message opens with its context and a link to the
// user, a reply is sent once and shown, the status moves, the filter by account is cleared by a link, and a message of B is never read for A (13.1).

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`admin feedback, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);
    const mine = feedbackFixture({body: "My router shows the wrong address."});
    const theirs = feedbackFixture({tenant_id: TENANT_B, body: "Another account's message."});

    test("a message opens with a link to its user, and a reply is sent and shown", async ({page, context, baseURL}) => {
      const w = p7World({feedback: [mine, theirs]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/feedback", P("feedback.title"));
      await page.getByTestId(`feedback-open-${mine.id}`).click();
      await expect(page.getByTestId("feedback-body")).toContainText("wrong address");
      await expect(page.getByTestId("feedback-user-link")).toHaveAttribute("href", new RegExp(`/users/${TENANT_A}$`));
      await page.getByTestId("feedback-reply").fill("Restart the router and tell us.");
      await page.getByTestId("feedback-send").click();
      await expect(page.getByTestId("feedback-sent")).toBeVisible();
      expect(JSON.stringify(w.p7.state.bodies[`POST /tenants/{tenant_id}/feedback/{feedback_id}:reply`])).toContain("Restart the router");
    });

    test("a reply over the limit is not sent", async ({page, context, baseURL}) => {
      const w = p7World({feedback: [mine]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/feedback", P("feedback.title"));
      await page.getByTestId(`feedback-open-${mine.id}`).click();
      await page.getByTestId("feedback-reply").fill("x".repeat(4001));
      await expect(page.getByTestId("feedback-send")).toBeDisabled();
    });

    test("the status moves, and the filter by account is cleared by its link", async ({page, context, baseURL}) => {
      const w = p7World({feedback: [mine, theirs]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, `/feedback?tenant=${TENANT_A}`, P("feedback.title"));
      await expect(page.getByTestId(`feedback-open-${theirs.id}`)).toHaveCount(0);
      await page.getByTestId(`feedback-open-${mine.id}`).click();
      await page.getByTestId("feedback-move-closed").click();
      await expect.poll(() => w.p7.state.feedback.find((f) => f.id === mine.id)!.status).toBe("closed");
      // The dialog is locked while the write is in flight and has no close trigger then; Escape counts only once the trigger is back, and the focus must be in the dialog.
      // The trigger is named by its slot: the status button "Close" of a new message has the same accessible name and is on screen (disabled) during the write, so a
      // lookup by name was satisfied while the dialog was still locked and Escape was refused.
      await expect(page.getByRole("dialog").locator('[data-slot="modal-close-trigger"]')).toHaveAccessibleName(commonText(lang as Lang, "close"));
      await expect(page.locator('[role="dialog"]:focus-within')).toHaveCount(1);
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await page.getByTestId("feedback-clear-tenant").click();
      await expect(page.getByTestId(`feedback-open-${theirs.id}`)).toBeVisible();
    });
  });
}
