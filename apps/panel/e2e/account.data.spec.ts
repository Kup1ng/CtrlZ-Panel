import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import type {Page} from "@playwright/test";

import enAnalytics from "../../../packages/i18n/messages/en/analytics.json";
import faAnalytics from "../../../packages/i18n/messages/fa/analytics.json";
import {acc, allowAccountErrors, bodies, err, gotoAccount, LANGS, open, row} from "./account-support.ts";
import {errorText} from "./auth-support.ts";

// P5 8.8 (T-312 to T-314), mock mode: the retention row, Clear Analytics and Delete Account on the Account page. The Endpoint edit's Clear
// analytics is in endpoint-dialogs.spec.ts. What needs the real API (the floor, the purge, the account job) is in the Go tests.

test.beforeEach(({guard}) => allowAccountErrors(guard));

const STORED = {raw_days: 7, aggregate_months: 6};
const PASSWORD = "Correct-Horse-9";

for (const {lang, dir} of LANGS) {
  test.describe(`account data rows, ${lang} (${dir})`, () => {
    const A = (path: string) => acc(lang, path);
    const analytics = lang === "fa" ? faAnalytics : enAnalytics;
    const dialog = (page: Page, title: string) => page.getByRole("dialog", {name: title});

    for (const width of [375, 768, 1280]) {
      test(`the section and its three rows are in the page and fit a ${width}px screen`, async ({page, context, baseURL}) => {
        await page.setViewportSize({width, height: 900});
        await open(context, baseURL);
        await gotoAccount(page, lang);
        await expect(page.getByRole("heading", {level: 2, name: A("sections.data")})).toBeVisible();
        for (const id of ["retention", "clear-analytics", "delete-account"]) await expect(row(page, id)).toBeVisible();
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
        await expect(page.locator("html")).toHaveAttribute("dir", dir);
      });
    }

    test.describe("retention", () => {
      test.use({viewport: {width: 1280, height: 800}});
      const handlers = {
        "GET /analytics/status": {body: {retention: STORED}},
        "PUT /account/retention": (call: {body?: unknown}) => ({body: {raw_days: (call.body as {raw_days: number}).raw_days, aggregate_months: (call.body as {aggregate_months: number}).aggregate_months}}),
      } as const;
      const openEditor = async (page: Page) => {
        await row(page, "retention").getByRole("button", {name: A("retention.editAria")}).click();
        await expect(page.getByRole("button", {name: A("retention.rawLabel")})).toBeVisible();
      };
      const pick = async (page: Page, label: string, index: number) => {
        await page.getByRole("button", {name: label}).click();
        await page.getByRole("option").nth(index).click();
      };

      test("a shorter time asks for the tick first, and the save sends confirm: true", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL, {handlers});
        await gotoAccount(page, lang);
        await openEditor(page);
        const save = row(page, "retention").getByRole("button", {name: A("retention.save")});
        await expect(save).toBeDisabled();
        await pick(page, A("retention.rawLabel"), 1);
        await expect(row(page, "retention").getByText(A("retention.decrease"))).toBeVisible();
        await save.click();
        await expect(row(page, "retention").getByText(A("retention.confirmRequired"))).toBeVisible();
        expect(mock.count("PUT /account/retention")).toBe(0);
        await row(page, "retention").getByRole("checkbox", {name: analytics.retention_confirm}).check({force: true});
        await save.click();
        await expect(page.getByText(A("retention.done"))).toBeVisible();
        expect(bodies(mock, "PUT", "/account/retention")).toEqual([{raw_days: 3, aggregate_months: 6, confirm: true}]);
        await expect(row(page, "retention").getByRole("button", {name: A("retention.editAria")})).toBeVisible();
      });

      test("a longer time needs no tick, says it applies to new data, and sends confirm: false", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL, {handlers});
        await gotoAccount(page, lang);
        await openEditor(page);
        await pick(page, A("retention.monthsLabel"), 3);
        await expect(row(page, "retention").getByText(A("retention.increase"))).toBeVisible();
        await expect(row(page, "retention").getByRole("checkbox")).toHaveCount(0);
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        await expect(page.getByText(A("retention.done"))).toBeVisible();
        expect(bodies(mock, "PUT", "/account/retention")).toEqual([{raw_days: 7, aggregate_months: 12, confirm: false}]);
      });

      test("a window that ended opens the reauth dialog and the save is repeated once", async ({page, context, baseURL}) => {
        let tries = 0;
        const mock = await open(context, baseURL, {
          handlers: {...handlers, "PUT /account/retention": () => (++tries === 1 ? err(403, "reauth_required") : {body: {raw_days: 7, aggregate_months: 12}})},
        });
        await gotoAccount(page, lang);
        await openEditor(page);
        await pick(page, A("retention.monthsLabel"), 3);
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        const reauth = dialog(page, A("reauth.title"));
        await reauth.locator('input[name="password"]').fill(PASSWORD);
        await reauth.getByRole("button", {name: A("reauth.confirm")}).click();
        await expect(page.getByText(A("retention.done"))).toBeVisible();
        expect(mock.count("PUT /account/retention")).toBe(2);
      });

      test("a server that wants the tick anyway (confirm_required) is shown in the form", async ({page, context, baseURL}) => {
        await open(context, baseURL, {handlers: {...handlers, "PUT /account/retention": err(422, "confirm_required")}});
        await gotoAccount(page, lang);
        await openEditor(page);
        await pick(page, A("retention.monthsLabel"), 3);
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        await expect(row(page, "retention").getByText(errorText(lang, "confirm_required"))).toBeVisible();
      });

      test("a stored value that moved after the editor opened brings the warning and the tick on a confirm_required", async ({page, context, baseURL}) => {
        // The editor read 1 day; another tab has since set 30. Seven days looks like a rise here and is a decrease for the server, which
        // answers confirm_required: the status is read again and the tick the person must give appears.
        let reads = 0;
        const mock = await open(context, baseURL, {
          handlers: {
            ...handlers,
            "GET /analytics/status": () => ({body: {retention: ++reads === 1 ? {raw_days: 1, aggregate_months: 6} : {raw_days: 30, aggregate_months: 6}}}),
            "PUT /account/retention": (call: {body?: unknown}) =>
              (call.body as {confirm: boolean}).confirm ? {body: {raw_days: 7, aggregate_months: 6}} : err(422, "confirm_required"),
          },
        });
        await gotoAccount(page, lang);
        await openEditor(page);
        await pick(page, A("retention.rawLabel"), 2);
        await expect(row(page, "retention").getByRole("checkbox")).toHaveCount(0);
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        await expect(row(page, "retention").getByText(A("retention.decrease"))).toBeVisible();
        await row(page, "retention").getByRole("checkbox", {name: analytics.retention_confirm}).check({force: true});
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        await expect(page.getByText(A("retention.done"))).toBeVisible();
        expect(bodies(mock, "PUT", "/account/retention")).toEqual([
          {raw_days: 7, aggregate_months: 6, confirm: false},
          {raw_days: 7, aggregate_months: 6, confirm: true},
        ]);
      });

      test("a select the person never touched follows the stored pair that the re-read brings (C3-r2-2)", async ({page, context, baseURL}) => {
        // The editor read {1 day, 6 months}; another tab has since set {30, 3}. The person changes only the days, so the months they
        // never chose must be the stored 3 after the re-read, not the 6 of the first read.
        let reads = 0;
        const mock = await open(context, baseURL, {
          handlers: {
            ...handlers,
            "GET /analytics/status": () => ({body: {retention: ++reads === 1 ? {raw_days: 1, aggregate_months: 6} : {raw_days: 30, aggregate_months: 3}}}),
            "PUT /account/retention": (call: {body?: unknown}) =>
              (call.body as {confirm: boolean}).confirm ? {body: {raw_days: 7, aggregate_months: 3}} : err(422, "confirm_required"),
          },
        });
        await gotoAccount(page, lang);
        await openEditor(page);
        await pick(page, A("retention.rawLabel"), 2);
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        await expect(row(page, "retention").getByText(A("retention.decrease"))).toBeVisible();
        await row(page, "retention").getByRole("checkbox", {name: analytics.retention_confirm}).check({force: true});
        await row(page, "retention").getByRole("button", {name: A("retention.save")}).click();
        await expect(page.getByText(A("retention.done"))).toBeVisible();
        expect(bodies(mock, "PUT", "/account/retention")).toEqual([
          {raw_days: 7, aggregate_months: 6, confirm: false},
          {raw_days: 7, aggregate_months: 3, confirm: true},
        ]);
      });

      test("a status that cannot be read is said in the row, with no form to save", async ({page, context, baseURL}) => {
        await open(context, baseURL, {handlers: {"GET /analytics/status": err(500, "internal")}});
        await gotoAccount(page, lang);
        await row(page, "retention").getByRole("button", {name: A("retention.editAria")}).click();
        await expect(row(page, "retention").getByText(errorText(lang, "internal"))).toBeVisible();
        await expect(row(page, "retention").getByRole("button", {name: A("retention.save")})).toHaveCount(0);
      });
    });

    test.describe("Clear Analytics", () => {
      test.use({viewport: {width: 1280, height: 800}});

      test("a tick enables the button, the call is made once, and the text says when the data is gone", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL, {handlers: {"POST /account/analytics/clear": {status: 204}}});
        await gotoAccount(page, lang);
        await row(page, "clear-analytics").getByRole("button", {name: A("clear.openAria")}).click();
        const confirm = dialog(page, A("clear.title"));
        await expect(confirm).toContainText(A("clear.text"));
        const submit = confirm.getByRole("button", {name: A("clear.submit")});
        await expect(submit).toBeDisabled();
        await confirm.getByRole("checkbox").check({force: true});
        await submit.click();
        await expect(confirm).toBeHidden();
        await expect(page.getByText(analytics.cleared)).toBeVisible();
        expect(bodies(mock, "POST", "/account/analytics/clear")).toEqual([{confirm: true}]);
      });

      test("a window that ended opens the reauth dialog and the clear is repeated once", async ({page, context, baseURL}) => {
        let tries = 0;
        const mock = await open(context, baseURL, {handlers: {"POST /account/analytics/clear": () => (++tries === 1 ? err(403, "reauth_required") : {status: 204})}});
        await gotoAccount(page, lang);
        await row(page, "clear-analytics").getByRole("button", {name: A("clear.openAria")}).click();
        const confirm = dialog(page, A("clear.title"));
        await confirm.getByRole("checkbox").check({force: true});
        await confirm.getByRole("button", {name: A("clear.submit")}).click();
        const reauth = dialog(page, A("reauth.title"));
        await reauth.locator('input[name="password"]').fill(PASSWORD);
        await reauth.getByRole("button", {name: A("reauth.confirm")}).click();
        await expect(page.getByText(analytics.cleared)).toBeVisible();
        expect(mock.count("POST /account/analytics/clear")).toBe(2);
      });

      test("Cancel leaves everything as it was", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL);
        await gotoAccount(page, lang);
        await row(page, "clear-analytics").getByRole("button", {name: A("clear.openAria")}).click();
        await dialog(page, A("clear.title")).getByRole("button", {name: lang === "fa" ? "انصراف" : "Cancel"}).click();
        await expect(dialog(page, A("clear.title"))).toHaveCount(0);
        expect(mock.count("POST /account/analytics/clear")).toBe(0);
      });
    });

    test.describe("Delete Account", () => {
      test.use({viewport: {width: 1280, height: 800}});
      const openDelete = async (page: Page) => {
        await row(page, "delete-account").getByRole("button", {name: A("delete.openAria")}).click();
        const confirm = dialog(page, A("delete.title"));
        await expect(confirm).toBeVisible();
        return confirm;
      };

      test("the dialog names the day the server counted, in this calendar, whatever the clock of the device says", async ({page, context, baseURL}) => {
        // Catches: a date worked out from Date.now() in the browser, a fixed "7 days" instead of the day, and a dialog that does not ask /me again.
        const until = "2026-12-30T12:34:00Z";
        await page.clock.setFixedTime(new Date("2027-01-31T12:00:00Z"));
        const mock = await open(context, baseURL, {me: {tenant: {delete_undo_until: until}}});
        await gotoAccount(page, lang);
        await expect(row(page, "delete-account")).toBeVisible();
        const before = mock.count("GET /me");
        const confirm = await openDelete(page);
        await expect.poll(() => mock.count("GET /me")).toBeGreaterThan(before);
        // Formatted in the browser, which is the one whose ICU data the page uses.
        const date = await page.evaluate(
          ([tag, timeZone, iso]) => new Intl.DateTimeFormat(tag, {dateStyle: "medium", timeStyle: "short", timeZone}).format(new Date(iso!)),
          // The tag and the zone of packages/i18n/src/locale.ts: Jalali with Persian digits, or Gregorian, both in Tehran.
          [lang === "fa" ? "fa-IR-u-ca-persian-nu-arabext" : "en-US-u-ca-gregory-nu-latn", "Asia/Tehran", until] as const,
        );
        await expect(confirm).toContainText(date);
      });

      test("the number and the password are asked, the button waits for them, and the call leaves for the login page", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL, {handlers: {"POST /account:delete": {status: 204}}});
        await gotoAccount(page, lang);
        const confirm = await openDelete(page);
        await expect(confirm.locator('input[name="totp_code"]')).toHaveCount(0);
        const submit = confirm.getByRole("button", {name: A("delete.submit")});
        await expect(submit).toBeDisabled();
        await confirm.locator('input[name="phone"]').fill("09121234567");
        await confirm.locator('input[name="password"]').fill(PASSWORD);
        await confirm.getByRole("radio", {name: A("delete.choice.keep.title")}).check({force: true});
        await submit.click();
        await page.waitForURL(`**/${lang}/login**`);
        expect(bodies(mock, "POST", "/account:delete")).toEqual([{phone: "09121234567", password: PASSWORD, keep_analytics: true}]);
      });

      test("an account with no password and no authenticator is asked for the number alone; the default deletes the statistics too", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL, {me: {user: {has_password: false}}, handlers: {"POST /account:delete": {status: 204}}});
        await gotoAccount(page, lang);
        const confirm = await openDelete(page);
        await expect(confirm.locator('input[name="password"]')).toHaveCount(0);
        await confirm.locator('input[name="phone"]').fill("09121234567");
        await confirm.getByRole("button", {name: A("delete.submit")}).click();
        await page.waitForURL(`**/${lang}/login**`);
        expect(bodies(mock, "POST", "/account:delete")).toEqual([{phone: "09121234567", keep_analytics: false}]);
      });

      test("with an authenticator the code is asked too, and it is sent as ASCII digits", async ({page, context, baseURL}) => {
        const mock = await open(context, baseURL, {me: {security: {totp_enabled: true}}, handlers: {"POST /account:delete": {status: 204}}});
        await gotoAccount(page, lang);
        const confirm = await openDelete(page);
        await confirm.locator('input[name="phone"]').fill("09121234567");
        await confirm.locator('input[name="password"]').fill(PASSWORD);
        await confirm.locator('input[name="totp_code"]').focus();
        await page.keyboard.type("123456");
        // The sixth digit does not send: the choice below is still to be made.
        expect(mock.count("POST /account:delete")).toBe(0);
        await confirm.getByRole("button", {name: A("delete.submit")}).click();
        await page.waitForURL(`**/${lang}/login**`);
        expect(bodies(mock, "POST", "/account:delete")).toEqual([{phone: "09121234567", password: PASSWORD, totp_code: "123456", keep_analytics: false}]);
      });

      test("a wrong detail is one message, the password field is emptied and the dialog stays", async ({page, context, baseURL}) => {
        await open(context, baseURL, {handlers: {"POST /account:delete": err(401, "invalid_credentials")}});
        await gotoAccount(page, lang);
        const confirm = await openDelete(page);
        await confirm.locator('input[name="phone"]').fill("09121234567");
        await confirm.locator('input[name="password"]').fill("wrong-password-1");
        await confirm.getByRole("button", {name: A("delete.submit")}).click();
        await expect(confirm.getByText(errorText(lang, "invalid_credentials"))).toBeVisible();
        await expect(confirm.locator('input[name="password"]')).toHaveValue("");
        expect(page.url()).toContain("/account");
      });

      test("an account an administrator holds is told to contact support", async ({page, context, baseURL}) => {
        await open(context, baseURL, {handlers: {"POST /account:delete": err(409, "account_held")}});
        await gotoAccount(page, lang);
        const confirm = await openDelete(page);
        await confirm.locator('input[name="phone"]').fill("09121234567");
        await confirm.locator('input[name="password"]').fill(PASSWORD);
        await confirm.getByRole("button", {name: A("delete.submit")}).click();
        await expect(confirm.getByText(errorText(lang, "account_held"))).toBeVisible();
        expect(page.url()).toContain("/account");
      });

      test("a window that ended opens the reauth dialog and the delete is repeated once", async ({page, context, baseURL}) => {
        let tries = 0;
        const mock = await open(context, baseURL, {handlers: {"POST /account:delete": () => (++tries === 1 ? err(403, "reauth_required") : {status: 204})}});
        await gotoAccount(page, lang);
        const confirm = await openDelete(page);
        await confirm.locator('input[name="phone"]').fill("09121234567");
        await confirm.locator('input[name="password"]').fill(PASSWORD);
        await confirm.getByRole("button", {name: A("delete.submit")}).click();
        const reauth = dialog(page, A("reauth.title"));
        await reauth.locator('input[name="password"]').fill(PASSWORD);
        await reauth.getByRole("button", {name: A("reauth.confirm")}).click();
        await page.waitForURL(`**/${lang}/login**`);
        expect(mock.count("POST /account:delete")).toBe(2);
      });
    });
  });
}
