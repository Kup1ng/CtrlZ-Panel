import {controlIndexChunk, declareDocsSearchStates} from "@ctrlz/ui/testing/docsSearchSpec.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import {LANGS, openProfiles} from "./profiles-support.ts";

// p7 11.4 and 13.1: the search runs in the browser over an index that is part of the build. The index is fetched from our own origin the first
// time the box is focused and never before, and no request goes anywhere else. The states of the box (idle, loading, failed with Retry) and its
// keyboard and axe cases are the shared body of packages/ui/src/testing/docsSearchSpec.ts, declared at the end of this file.

for (const {lang, dir} of LANGS) {
  const docs = lang === "fa" ? faDocs : enDocs;
  test.describe(`docs search, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});

    test("loads at the first focus, finds a page in the result list, and asks nobody outside the origin", async ({page, context, baseURL}) => {
      const origin = new URL(baseURL!).origin;
      const outside: string[] = [];
      page.on("request", (request) => {
        const url = new URL(request.url());
        if (["data:", "blob:", "about:"].includes(url.protocol)) return;
        if (url.origin !== origin) outside.push(request.url());
      });
      const chunk = await controlIndexChunk(page);
      await openProfiles(context, baseURL);
      await page.goto(`/${lang}/docs/guide/welcome`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await expect(box).toBeVisible();
      await page.waitForLoadState("networkidle");
      // The list of pages in the page's own nav links every title, so a result is looked for in the result list and nowhere else.
      const results = page.locator("[data-docs-results]");
      await expect(results).toHaveCount(0);
      const title = (await page.getByRole("heading", {level: 1}).first().textContent())!.trim();
      const word = title.split(/\s+/)[0]!;
      // The index chunk is asked for at the focus and not before, and once. The empty check runs before the focus (the focus itself starts the fetch), and
      // the count is read again after the typing and the first result. Mutation caught: an index fetched when the page loads, or a second fetch (on a keystroke, on a re-render).
      expect(chunk.asked, "the index chunk before the first focus").toEqual([]);
      await box.focus();
      await expect.poll(() => chunk.asked.length).toBe(1);
      await box.fill(word);
      await expect(results.getByRole("option", {name: new RegExp(word)}).first()).toBeVisible();
      expect(chunk.asked.length, "the index chunk after the typing and the first result").toBe(1);
      expect(outside, "requests that left the origin").toEqual([]);
    });

    test("finds the Free DNS page by a word of its title, and the result leads to it", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(`/${lang}/docs/guide/welcome`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await box.focus();
      await box.fill(lang === "fa" ? "رایگان" : "Free DNS");
      await expect(page.locator('[data-docs-results] a[href$="/docs/guide/free-dns"]').first()).toBeVisible();
    });

    // A word that is in a heading of the page and in no title of the nav: the result carries the heading's anchor, and the click lands on it.
    test("finds a section by a word of its heading, and the result opens the page at that heading", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(`/${lang}/docs/guide/welcome`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await box.focus();
      await box.fill(lang === "fa" ? "فرقی" : "differs");
      const result = page.locator('[data-docs-results] a[href$="/docs/guide/free-dns#difference"]');
      await expect(result.first()).toBeVisible();
      await result.first().click();
      await expect(page).toHaveURL(/\/docs\/guide\/free-dns#difference$/);
      await expect(page.locator("#difference")).toBeInViewport();
    });

    // The index and the box fold Arabic Kaf and Yeh to the Persian letters, so a person on an Arabic keyboard finds the same section.
    test("finds the same section when the word is typed with Arabic Yeh and Kaf", async ({page, context, baseURL}) => {
      test.skip(lang !== "fa", "the folding is Persian");
      await openProfiles(context, baseURL);
      await page.goto(`/${lang}/docs/guide/welcome`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await box.focus();
      await box.fill("\u0641\u0631\u0642\u064a");
      await expect(page.locator('[data-docs-results] a[href$="/docs/guide/free-dns#difference"]').first()).toBeVisible();
      await box.fill("\u0643\u064a \u0628\u0647 \u0643\u0627\u0631");
      await expect(page.locator('[data-docs-results] a[href$="/docs/guide/free-dns#when"]').first()).toBeVisible();
    });

    test("says that nothing was found, with a tip, for a word that is not in the index", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(`/${lang}/docs/guide/welcome`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await box.focus();
      await box.fill("zzzzqqqq");
      await expect(page.getByText(docs.search.tips)).toBeVisible();
    });
  });
}

declareDocsSearchStates({
  suite: "docs search states",
  langs: LANGS,
  messages: {fa: faDocs, en: enDocs},
  open: (context, baseURL) => openProfiles(context, baseURL),
  path: "/docs/guide/welcome",
  word: {fa: "فرقی", en: "differs"},
  // Fourteen pages of the guide speak of the browser, so the list has many results.
  many: {fa: "مرورگر", en: "browser"},
});
