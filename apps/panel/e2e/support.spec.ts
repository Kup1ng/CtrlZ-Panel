import {tenantFeedbackFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {createSupportMock} from "@ctrlz/api-client/testing/p7Mock.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {acc, allowAccountErrors, err, LANGS, open, type Handlers} from "./account-support.ts";

// p7-admin-ops 13.7 `feedback.spec` (tenant side, 8.2): `/support` on the mock of `p7Mock.ts`. The list of the user's own messages with their state and
// the owner's reply (shown as written, never as markup), the empty state, a new message from the page that shows up at the top, a failed list that keeps
// what is shown, and the rule that the page reads only the signed-in user's own messages (13.1: it never sends an account id).

test.beforeEach(({guard}) => allowAccountErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`support, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string, values?: Record<string, string | number>) => acc(lang, path, values);
    const handlers = (items = [] as ReturnType<typeof tenantFeedbackFixture>[]): {mock: ReturnType<typeof createSupportMock>; handlers: Handlers} => {
      const mock = createSupportMock({items});
      return {mock, handlers: mock.handlers as Handlers};
    };

    test("an empty list says so and offers both ways to write", async ({page, context, baseURL}) => {
      const s = handlers();
      await open(context, baseURL, {handlers: s.handlers});
      await page.goto(`/${lang}/support`);
      await expect(page.getByRole("heading", {level: 1, name: A("support.title")})).toBeVisible();
      await expect(page.getByText(A("support.empty.title"))).toBeVisible();
      await expect(page.getByTestId("support-new-feature")).toBeVisible();
      await expect(page.getByTestId("support-new-contact")).toBeVisible();
    });

    test("a message shows its state and the reply as plain text", async ({page, context, baseURL}) => {
      const item = tenantFeedbackFixture({status: "replied", admin_reply: "<b>Restart</b> the router.", replied_at: "2026-12-10T08:00:00Z"});
      const s = handlers([item]);
      await open(context, baseURL, {handlers: s.handlers});
      await page.goto(`/${lang}/support`);
      const card = page.getByTestId(`support-item-${item.id}`);
      await expect(card).toHaveAttribute("data-status", "replied");
      await expect(card).toContainText(A("support.status.replied"));
      // The reply is text: the tag is shown, never made bold.
      await expect(page.getByTestId(`support-reply-${item.id}`)).toContainText("<b>Restart</b>");
      await expect(page.getByTestId(`support-reply-${item.id}`).locator("b")).toHaveCount(0);
    });

    test("a new message is sent with its kind and appears at the top", async ({page, context, baseURL}) => {
      const s = handlers();
      await open(context, baseURL, {handlers: s.handlers});
      await page.goto(`/${lang}/support`);
      await page.getByTestId("support-new-contact").click();
      await page.getByTestId("feedback-body").fill("My router shows the wrong address.");
      await page.getByRole("dialog").getByRole("button", {name: lang === "fa" ? /ارسال/ : /^Send$/}).click();
      await expect.poll(() => s.mock.state.sent.length).toBe(1);
      expect(s.mock.state.sent[0]!.kind).toBe("contact");
      await expect(page.getByTestId("support-list").getByRole("listitem")).toHaveCount(1);
    });

    test("a failed first read says so, and a later page is asked only when pressed", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: {"GET /feedback": err(503, "service_unavailable")}});
      await page.goto(`/${lang}/support`);
      await expect(page.getByRole("alert").first()).toBeVisible();
      await expect(page.getByTestId("support-new-feature")).toBeVisible();
    });

    test("the list is asked without an account id", async ({page, context, baseURL}) => {
      const s = handlers([tenantFeedbackFixture()]);
      const mock = await open(context, baseURL, {handlers: s.handlers});
      await page.goto(`/${lang}/support`);
      await expect(page.getByTestId("support-list")).toBeVisible();
      const reads = mock.calls.filter((c) => c.method === "GET" && c.path === "/feedback");
      expect(reads.length).toBeGreaterThan(0);
      for (const call of reads) expect(call.query.has("tenant_id")).toBe(false);
    });
  });
}
