import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enCommon from "../../../packages/i18n/messages/en/common.json";
import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faCommon from "../../../packages/i18n/messages/fa/common.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import {openAnonymous} from "./auth-support.ts";
import {LANGS} from "./profiles-support.ts";

// p7 11.7 and 13.7 (T-558): /free-dns has no shell and no session, reads GET /public/free-dns and nothing else, and has one answer for each state of the
// table. Written, not run here (D69): the web job on GitHub runs it.

const PAIR = {enabled: true, primary_free_ip: "203.0.113.53", fallback_free_ip: "203.0.113.54"};
const words = (lang: "fa" | "en") => ({docs: lang === "fa" ? faDocs : enDocs, common: lang === "fa" ? faCommon : enCommon});

for (const {lang, dir} of LANGS) {
  test.describe(`free DNS page, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}, allowConsole: [/status of (429|5\d\d)/]});
    const {docs, common} = words(lang);

    test("on: the main address is DNS 1, the fallback DNS 2, each with Copy, and the page asks for nothing but the free DNS route and has no shell", async ({page, context}) => {
      const mock = await openAnonymous(context, {"GET /public/free-dns": {body: PAIR}});
      await page.goto(`/${lang}/free-dns`);
      await expect(page.getByRole("heading", {level: 1})).toHaveText(docs.freeDns.title);
      const addresses = page.getByTestId("free-dns-addresses");
      await expect(addresses).toContainText("203.0.113.53");
      await expect(addresses).toContainText("203.0.113.54");
      const text = await addresses.innerText();
      expect(text.indexOf("203.0.113.53")).toBeLessThan(text.indexOf("203.0.113.54"));
      await expect(addresses.getByRole("button", {name: common.copyNamed.replace("{name}", docs.freeDns.addresses.dns1)})).toBeVisible();
      await expect(addresses.getByRole("button", {name: common.copyNamed.replace("{name}", docs.freeDns.addresses.dns2)})).toBeVisible();
      await expect(page.locator("aside.sidebar")).toHaveCount(0);
      await expect(page.locator("header.page-header")).toHaveCount(0);
      // No session: no cookie of the panel was ever set, and no call but the public route was made (no /me, no notifications, no preferences).
      const cookies = (await context.cookies()).map((c) => c.name).filter((n) => n.startsWith("__Host-"));
      expect(cookies).toEqual([]);
      expect([...new Set(mock.calls.map((c) => `${c.method} ${c.path}`))].filter((c) => c !== "GET /public/free-dns")).toEqual([]);
      expect(mock.unhandled).toEqual([]);
    });

    test("on: the platform steps are short lists, and the text says the free pair is never an Endpoint's", async ({page, context}) => {
      await openAnonymous(context, {"GET /public/free-dns": {body: PAIR}});
      await page.goto(`/${lang}/free-dns`);
      await page.getByRole("button", {name: docs.freeDns.steps.windows.name}).click();
      await expect(page.locator('[data-platform="windows"] li')).toHaveCount(4);
      await expect(page.getByText(docs.freeDns.difference.text)).toBeVisible();
    });

    test("on with one address: DNS 1 only, and the sentence that says so", async ({page, context}) => {
      await openAnonymous(context, {"GET /public/free-dns": {body: {enabled: true, primary_free_ip: "203.0.113.53"}}});
      await page.goto(`/${lang}/free-dns`);
      const addresses = page.getByTestId("free-dns-addresses");
      await expect(addresses).toContainText("203.0.113.53");
      await expect(addresses).toContainText(docs.freeDns.addresses.onlyOne);
      await expect(addresses.getByRole("button", {name: common.copyNamed.replace("{name}", docs.freeDns.addresses.dns2)})).toHaveCount(0);
    });

    test("on with no address: not ready yet, and no address anywhere", async ({page, context}) => {
      await openAnonymous(context, {"GET /public/free-dns": {body: {enabled: true}}});
      await page.goto(`/${lang}/free-dns`);
      await expect(page.getByTestId("free-dns-not-ready")).toContainText(docs.freeDns.states.notReady.title);
      await expect(page.getByTestId("free-dns-addresses")).toHaveCount(0);
    });

    test("off: says it is off and shows no address, even if the answer carried one", async ({page, context}) => {
      await openAnonymous(context, {"GET /public/free-dns": {body: {enabled: false, primary_free_ip: "203.0.113.53"}}});
      await page.goto(`/${lang}/free-dns`);
      await expect(page.getByTestId("free-dns-off")).toContainText(docs.freeDns.states.off.title);
      await expect(page.locator("body")).not.toContainText("203.0.113.53");
    });

    // Each way the route can refuse (T-558: 429 and 5xx), once with no earlier answer and once after a good one. The pair of an earlier answer is
    // the tab's own memory and is kept; with none the page says it could not read, with Retry, and shows no address.
    const REFUSALS = [
      {status: 429, code: "rate_limited"},
      {status: 503, code: "service_unavailable"},
      {status: 500, code: "internal"},
    ] as const;

    for (const refusal of REFUSALS) {
      test(`route ${refusal.status} with no earlier answer: the state could not be read, with Retry, and neither on nor off is said; Retry reads again`, async ({page, context}) => {
        let failing = true;
        const mock = await openAnonymous(context, {
          "GET /public/free-dns": () => (failing ? {status: refusal.status, body: errorBody(refusal.code)} : {body: PAIR}),
        });
        await page.goto(`/${lang}/free-dns`);
        const failed = page.getByTestId("free-dns-failed");
        await expect(failed).toContainText(docs.freeDns.states.failed.title);
        await expect(page.locator("body")).not.toContainText("203.0.113");
        await expect(page.getByTestId("free-dns-off")).toHaveCount(0);
        failing = false;
        await failed.getByRole("button", {name: docs.freeDns.states.failed.retry}).click();
        await expect(page.getByTestId("free-dns-addresses")).toContainText("203.0.113.53");
        expect(mock.count("GET /public/free-dns")).toBeGreaterThanOrEqual(2);
      });

      test(`route ${refusal.status} after a good answer keeps the addresses of this tab, and a return to the tab reads again`, async ({page, context}) => {
        let answer: {status?: number; body: unknown} = {body: PAIR};
        const mock = await openAnonymous(context, {"GET /public/free-dns": () => answer});
        await page.goto(`/${lang}/free-dns`);
        await expect(page.getByTestId("free-dns-addresses")).toContainText("203.0.113.53");
        answer = {status: refusal.status, body: errorBody(refusal.code)};
        // TanStack Query v5 reads a return to the tab from visibilitychange, not from the window focus event.
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange", {bubbles: true})));
        await expect.poll(() => mock.count("GET /public/free-dns")).toBeGreaterThanOrEqual(2);
        // Inside the five minutes of the tab's own memory the page still shows what it had.
        await expect(page.getByTestId("free-dns-addresses")).toContainText("203.0.113.53");
        await expect(page.getByTestId("free-dns-failed")).toHaveCount(0);
      });
    }

    // The live read (T-558): the global pair changes in the panel, and the next read of a tab that is open shows the new addresses and not the old.
    test("a changed global pair shows the new addresses after a return to the tab, and the old ones are gone", async ({page, context}) => {
      let answer = PAIR;
      const mock = await openAnonymous(context, {"GET /public/free-dns": () => ({body: answer})});
      await page.goto(`/${lang}/free-dns`);
      const addresses = page.getByTestId("free-dns-addresses");
      await expect(addresses).toContainText("203.0.113.53");
      answer = {enabled: true, primary_free_ip: "203.0.113.55", fallback_free_ip: "203.0.113.56"};
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange", {bubbles: true})));
      await expect.poll(() => mock.count("GET /public/free-dns")).toBeGreaterThanOrEqual(2);
      await expect(addresses).toContainText("203.0.113.55");
      await expect(addresses).toContainText("203.0.113.56");
      await expect(page.locator("body")).not.toContainText("203.0.113.53");
      await expect(page.locator("body")).not.toContainText("203.0.113.54");
    });
  });
}
