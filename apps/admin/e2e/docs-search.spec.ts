import {controlIndexChunk, declareDocsSearchStates} from "@ctrlz/ui/testing/docsSearchSpec.ts";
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
      const outside: string[] = [];
      page.on("request", (request) => {
        const url = new URL(request.url());
        if (["data:", "blob:", "about:"].includes(url.protocol)) return;
        if (url.origin !== origin) outside.push(request.url());
      });
      const chunk = await controlIndexChunk(page);
      await openAdmin(context, baseURL, {});
      await page.goto(`/${lang}/docs/tech/overview`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await expect(box).toBeVisible();
      await page.waitForLoadState("networkidle");
      // The nav of the page links every title of the set, so the result is looked for in the result list and nowhere else.
      await expect(page.locator("[data-docs-results]")).toHaveCount(0);
      // The index chunk is asked for at the focus and not before, and once. The empty check runs before the focus (the focus itself starts the fetch), and
      // the count is read again after the typing and the first result. Mutation caught: an index fetched when the page loads, or a second fetch (on a keystroke, on a re-render).
      expect(chunk.asked, "the index chunk before the first focus").toEqual([]);
      await box.focus();
      await expect.poll(() => chunk.asked.length).toBe(1);
      await box.fill(STEPS_WORD[lang]);
      const result = page.locator('[data-docs-results] a[href$="/docs/tech/install#steps"]');
      await expect(result.first()).toBeVisible();
      expect(chunk.asked.length, "the index chunk after the typing and the first result").toBe(1);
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

declareDocsSearchStates({
  suite: "technical docs search states",
  langs: LANGS,
  messages: {fa: faDocs, en: enDocs},
  open: (context, baseURL) => openAdmin(context, baseURL, {}),
  path: "/docs/tech/overview",
  word: STEPS_WORD,
  // Seven pages of the technical set speak of the certificate, so the list has many results.
  many: {fa: "گواهی", en: "certificate"},
});
