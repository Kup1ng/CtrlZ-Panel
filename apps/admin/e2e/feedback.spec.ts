import {feedbackFixture, TENANT_A, TENANT_B} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, commonText, err, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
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

    // p7-admin-ops 8.2 (T-351): the kinds and the context, the filters of the inbox, a reply in every state, and the failed read.
    test("the kind and status filters ask the server, and each kind shows its own context: line, Copy domain and the catalog link", async ({page, context, baseURL}) => {
      const withContext = (domain: string, action: "block" | "bypass" | "redirect", stage: number) => ({reported_domain: domain, action, stage});
      const falsePositive = feedbackFixture({kind: "false_positive", body: "A site I need is blocked.", context: withContext("blocked.example.test", "block", 3)});
      const falseNegative = feedbackFixture({kind: "false_negative", status: "read", body: "An ad still loads.", context: withContext("ads.example.test", "bypass", 2)});
      const feature = feedbackFixture({kind: "feature", status: "closed", body: "Please add a schedule per device."});
      const contact = feedbackFixture({tenant_id: TENANT_B, kind: "contact", body: "Another account's message."});
      const w = p7World({feedback: [falsePositive, falseNegative, feature, contact]});
      const asked: string[] = [];
      const list = w.p7.handlers["GET /feedback"]!;
      await openAdmin(context, baseURL, {
        handlers: {
          ...w.handlers,
          "GET /feedback": (call, state) => {
            asked.push(`${call.query.get("kind") ?? ""}|${call.query.get("status") ?? ""}`);
            return list(call, state);
          },
        },
      });
      await gotoShell(page, lang as Lang, "/feedback", P("feedback.title"));
      const open = (f: {id: string}) => page.getByTestId(`feedback-open-${f.id}`);
      for (const f of [falsePositive, falseNegative, feature, contact]) await expect(open(f)).toBeVisible();
      const pick = async (label: string, option: string) => {
        await page.getByTestId("feedback-filters").getByRole("button", {name: new RegExp(`${label}$`)}).click();
        await page.getByRole("option", {name: option}).click();
      };

      // Kind: the false negative alone, and the request alone; the filter reaches the server.
      await pick(P("feedback.filters.kind"), P("feedback.kind.false_negative"));
      await expect.poll(() => asked).toContain("false_negative|");
      await expect(open(falseNegative)).toBeVisible();
      for (const f of [falsePositive, feature, contact]) await expect(open(f)).toHaveCount(0);
      await pick(P("feedback.filters.kind"), P("feedback.kind.feature"));
      await expect.poll(() => asked).toContain("feature|");
      await expect(open(feature)).toBeVisible();
      for (const f of [falsePositive, falseNegative, contact]) await expect(open(f)).toHaveCount(0);
      // Status joins the kind: a closed request is the one row, a read one is none, and the empty page has its words.
      await pick(P("feedback.filters.status"), P("feedback.status.closed"));
      await expect.poll(() => asked).toContain("feature|closed");
      await expect(open(feature)).toBeVisible();
      await pick(P("feedback.filters.status"), P("feedback.status.read"));
      await expect.poll(() => asked).toContain("feature|read");
      await expect(page.getByText(P("feedback.empty.title"))).toBeVisible();
      await pick(P("feedback.filters.kind"), P("feedback.filters.any"));
      await expect(open(falseNegative)).toBeVisible();
      await expect(open(feature)).toHaveCount(0);
      await pick(P("feedback.filters.status"), P("feedback.filters.any"));
      for (const f of [falsePositive, falseNegative, feature, contact]) await expect(open(f)).toBeVisible();

      // A false positive shows its context: the reported domain, what was done to it and the stage, Copy domain, and the link to the catalog.
      await context.grantPermissions(["clipboard-read", "clipboard-write"]);
      await open(falsePositive).click();
      const ctx = page.getByTestId("feedback-context");
      await expect(ctx).toContainText("blocked.example.test");
      await expect(ctx).toContainText(P("feedback.action.block"));
      await expect(ctx).toContainText(new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US").format(3));
      await expect(page.getByTestId("feedback-catalog-link")).toHaveAttribute("href", /\/catalog$/);
      await page.getByRole("button", {name: P("feedback.item.copyDomain")}).click();
      await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("blocked.example.test");
      await page.getByRole("dialog").locator('[data-slot="modal-close-trigger"]').click();
      await expect(page.getByRole("dialog")).toHaveCount(0);

      // A false negative reads through the same route with its own action; a request has no context, so no context line, no Copy and no catalog link.
      await open(falseNegative).click();
      await expect(page.getByTestId("feedback-context")).toContainText("ads.example.test");
      await expect(page.getByTestId("feedback-context")).toContainText(P("feedback.action.bypass"));
      await page.getByRole("dialog").locator('[data-slot="modal-close-trigger"]').click();
      await expect(page.getByRole("dialog")).toHaveCount(0);
      await open(feature).click();
      await expect(page.getByTestId("feedback-body")).toContainText("schedule per device");
      await expect(page.getByTestId("feedback-context")).toHaveCount(0);
      await expect(page.getByTestId("feedback-catalog-link")).toHaveCount(0);
      await expect(page.getByRole("button", {name: P("feedback.item.copyDomain")})).toHaveCount(0);
      await expect(page.getByTestId("feedback-user-link")).toHaveAttribute("href", new RegExp(`/users/${TENANT_A}$`));
    });

    test("a reply is allowed to a new, a replied and a closed message", async ({page, context, baseURL}) => {
      const fresh = feedbackFixture({kind: "false_positive", body: "New one."});
      const answered = feedbackFixture({kind: "contact", status: "replied", body: "Answered one.", admin_reply: "First answer.", replied_at: "2026-12-10T08:00:00Z", updated_at: "2026-12-10T08:00:00Z"});
      const closed = feedbackFixture({kind: "feature", status: "closed", body: "Closed one."});
      const w = p7World({feedback: [fresh, answered, closed]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/feedback", P("feedback.title"));
      const route = "POST /tenants/{tenant_id}/feedback/{feedback_id}:reply";
      for (const [i, item] of [fresh, answered, closed].entries()) {
        await page.getByTestId(`feedback-open-${item.id}`).click();
        await expect(page.getByTestId("feedback-item")).toHaveAttribute("data-status", item.status);
        await page.getByTestId("feedback-reply").fill(`Answer number ${i + 1}.`);
        await page.getByTestId("feedback-send").click();
        await expect(page.getByTestId("feedback-sent")).toBeVisible();
        await expect.poll(() => w.p7.state.feedback.find((f) => f.id === item.id)!.status).toBe("replied");
        await expect(page.getByTestId("feedback-item")).toHaveAttribute("data-status", "replied");
        await expect(page.getByTestId("feedback-reply-shown")).toContainText(`Answer number ${i + 1}.`);
        await page.getByRole("dialog").locator('[data-slot="modal-close-trigger"]').click();
        await expect(page.getByRole("dialog")).toHaveCount(0);
      }
      expect(w.p7.state.writes.filter((x) => x === route)).toHaveLength(3);
      expect(w.p7.state.feedback.find((f) => f.id === answered.id)!.admin_reply).toBe("Answer number 2.");
    });

    test("a list that fails to load says so with Retry, and a message that fails to load has its own Retry", async ({page, context, baseURL}) => {
      const item = feedbackFixture({body: "Readable once the server is back."});
      const w = p7World({feedback: [item]});
      let down = true;
      const list = w.p7.handlers["GET /feedback"]!;
      const read = w.p7.handlers["GET /tenants/{tenant_id}/feedback/{feedback_id}"]!;
      let readDown = true;
      await openAdmin(context, baseURL, {
        handlers: {
          ...w.handlers,
          "GET /feedback": (call, state) => (down ? err(503, "service_unavailable") : list(call, state)),
          "GET /tenants/{tenant_id}/feedback/{feedback_id}": (call, state) => (readDown ? err(503, "service_unavailable") : read(call, state)),
        },
      });
      await gotoShell(page, lang as Lang, "/feedback", P("feedback.title"));
      await expect(page.getByTestId(`feedback-open-${item.id}`)).toHaveCount(0);
      await expect(page.getByRole("button", {name: commonText(lang as Lang, "retry")})).toBeVisible({timeout: 30_000});
      down = false;
      await page.getByRole("button", {name: commonText(lang as Lang, "retry")}).click();
      await expect(page.getByTestId(`feedback-open-${item.id}`)).toBeVisible();
      // The message opens on its error with a Retry of its own; no reply field is offered over a message nobody could read.
      await page.getByTestId(`feedback-open-${item.id}`).click();
      const dialog = page.getByRole("dialog");
      await expect(dialog.getByRole("button", {name: commonText(lang as Lang, "retry")})).toBeVisible({timeout: 30_000});
      await expect(page.getByTestId("feedback-reply")).toHaveCount(0);
      readDown = false;
      await dialog.getByRole("button", {name: commonText(lang as Lang, "retry")}).click();
      await expect(page.getByTestId("feedback-body")).toContainText("Readable once the server is back.");
    });
  });
}
