import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import {LANGS, openProfiles} from "./profiles-support.ts";

// p7 11.4 and 13.1: the search runs in the browser over an index that is part of the build. The index is fetched from our own origin the first
// time the box is focused and never before, and no request goes anywhere else.

for (const {lang, dir} of LANGS) {
  const docs = lang === "fa" ? faDocs : enDocs;
  test.describe(`docs search, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});

    test("loads at the first focus, finds a page, and asks nobody outside the origin", async ({page, context, baseURL}) => {
      const outside: string[] = [];
      page.on("request", (request) => {
        const url = new URL(request.url());
        if (!["data:", "blob:", "about:"].includes(url.protocol) && url.origin !== new URL(baseURL!).origin) outside.push(request.url());
      });
      await openProfiles(context, baseURL);
      await page.goto(`/${lang}/docs/guide/welcome`);
      const box = page.getByRole("searchbox", {name: docs.search.label});
      await expect(box).toBeVisible();
      // The title of the fixture page is in the index in both languages, so the word of its heading finds it.
      const title = (await page.getByRole("heading", {level: 1}).first().textContent())!.trim();
      await box.focus();
      await box.fill(title.split(/\s+/)[0]!);
      await expect(page.getByRole("link", {name: new RegExp(title.split(/\s+/)[0]!)}).first()).toBeVisible();
      expect(outside, "requests that left the origin").toEqual([]);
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
