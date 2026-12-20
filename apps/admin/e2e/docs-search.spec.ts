import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import {LANGS, openAdmin} from "./admin-support.ts";

// p7 11.4 and 13.7 (T-456), the technical set: the search runs in the browser over an index that is part of the build, finds a page of the set by
// the title of the page, and asks nobody outside the origin. Written, not run here (D69): the web job on GitHub runs it.

// A word of a heading of the install page that is in no title of the nav, in each language: "The seven steps" and its Persian.
const STEPS_WORD = {fa: "هفت", en: "seven"} as const;

for (const {lang, dir} of LANGS) {
  const docs = lang === "fa" ? faDocs : enDocs;
  test.describe(`technical docs search, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});

    test("finds a section of the install page in the result list, opens it at its heading, and asks nobody outside the origin", async ({page, context, baseURL}) => {
      const origin = new URL(baseURL!).origin;
      const seen: string[] = [];
      const outside: string[] = [];
      page.on("request", (request) => {
        const url = new URL(request.url());
        if (["data:", "blob:", "about:"].includes(url.protocol)) return;
        if (url.origin !== origin) outside.push(request.url());
        else seen.push(request.url());
      });
      await openAdmin(context, baseURL, {});
      await page.goto(`/${lang}/docs/tech/overview`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await expect(box).toBeVisible();
      await page.waitForLoadState("networkidle");
      // The nav of the page links every title of the set, so the result is looked for in the result list and nowhere else.
      await expect(page.locator("[data-docs-results]")).toHaveCount(0);
      const before = seen.length;
      await box.focus();
      // The index is one more request of our own origin, made at the focus and not before.
      await expect.poll(() => seen.length).toBeGreaterThan(before);
      await box.fill(STEPS_WORD[lang]);
      const result = page.locator('[data-docs-results] a[href$="/docs/tech/install#steps"]');
      await expect(result.first()).toBeVisible();
      expect(await result.first().getAttribute("href")).toContain("#");
      await result.first().click();
      await expect(page).toHaveURL(/\/docs\/tech\/install#steps$/);
      await expect(page.locator("#steps")).toBeInViewport();
      expect(outside, "requests that left the origin").toEqual([]);
    });

    test("says that nothing was found, with a tip, for a word that is not in the index", async ({page, context, baseURL}) => {
      await openAdmin(context, baseURL, {});
      await page.goto(`/${lang}/docs/tech/overview`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await box.focus();
      await box.fill("zzzzqqqq");
      await expect(page.getByText(docs.search.tips)).toBeVisible();
    });
  });
}
