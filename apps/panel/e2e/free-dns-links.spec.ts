import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import {allowAuthErrors, gotoForm, openAnonymous, text} from "./auth-support.ts";
import {LANGS, openProfiles} from "./profiles-support.ts";
import {apiText, docsPath} from "./s8-support.ts";

// p7 11.7 (T-558): the Free DNS page has a door from the sign-in page, from the index of /docs, and from the guide pages that speak of it, in both
// languages, and each one leads to the page. Written, not run here (D69): the web job on GitHub runs it.

const PAIR = {enabled: true, primary_free_ip: "203.0.113.53", fallback_free_ip: "203.0.113.54"};

// A link to the page of the site, not to the guide page of the same name (`/docs/guide/free-dns`).
const FREE_DNS_LINK = 'a[href$="/free-dns"]:not([href*="/docs/"])';
// The guide pages that carry the link, with how many each one has.
const GUIDE_PAGES = ["free-dns", "protocols", "choose-a-setup", "quick-start"] as const;

test.beforeEach(({guard}) => allowAuthErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`links to the Free DNS page, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const docs = lang === "fa" ? faDocs : enDocs;

    test("the sign-in page links to it with no session, and the link opens the page", async ({page, context}) => {
      await openAnonymous(context, {"GET /public/free-dns": {body: PAIR}});
      await gotoForm(page, `/${lang}/login`);
      const link = page.getByRole("link", {name: text(lang, "login.freeDns"), exact: true});
      await expect(link).toBeVisible();
      await link.click();
      await expect(page).toHaveURL(new RegExp(`/${lang}/free-dns$`));
      await expect(page.getByRole("heading", {level: 1})).toHaveText(docs.freeDns.title);
      await expect(page.getByTestId("free-dns-addresses")).toBeVisible();
    });

    test("the index of /docs has an entry for it, and the entry opens the page", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL, {handlers: {"GET /public/free-dns": {body: PAIR}}});
      await page.goto(docsPath(lang));
      const entry = page.locator(FREE_DNS_LINK).filter({hasText: apiText(lang, "docsPage.entries.freeDns.title")}).first();
      await expect(entry).toBeVisible();
      // The link carries only the title: the description is the muted line beside it in the same row (ListRow), so the row is what holds both.
      const row = entry.locator("xpath=ancestor::*[@role='listitem'][1]");
      await expect(row).toContainText(apiText(lang, "docsPage.entries.freeDns.text"));
      await entry.click();
      await expect(page).toHaveURL(new RegExp(`/${lang}/free-dns$`));
      await expect(page.getByRole("heading", {level: 1})).toHaveText(docs.freeDns.title);
    });

    for (const id of GUIDE_PAGES) {
      test(`the guide page ${id} links to it, and the link opens the page`, async ({page, context, baseURL}) => {
        await openProfiles(context, baseURL, {handlers: {"GET /public/free-dns": {body: PAIR}}});
        await page.goto(`/${lang}/docs/guide/${id}`);
        const link = page.locator(`[data-screen="docs-page"] ${FREE_DNS_LINK}`).first();
        await expect(link).toBeVisible();
        await link.click();
        await expect(page).toHaveURL(new RegExp(`/${lang}/free-dns$`));
        await expect(page.getByRole("heading", {level: 1})).toHaveText(docs.freeDns.title);
      });
    }

    test("the guide pages carry the same number of links to it in both languages", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      const counts: number[] = [];
      for (const id of GUIDE_PAGES) {
        await page.goto(`/${lang}/docs/guide/${id}`);
        await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
        counts.push(await page.locator(`[data-screen="docs-page"] ${FREE_DNS_LINK}`).count());
      }
      // The same list in fa and en: each page has one link (free-dns, choose-a-setup, quick-start) or one in its note (protocols).
      expect(counts).toEqual([1, 1, 1, 1]);
    });
  });
}
