import {dataSourcesFixture} from "@ctrlz/api-client/testing/dataSourcesFixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {LOGO_CREDITS} from "../../../packages/icons/src/logoCredits.generated.ts";

import {acc, err, LANGS, open, row} from "./account-support.ts";

// p6-catalog 16.3 (package A0): the data sources page, linked from the account page, with its three states. The page carries the DB-IP credit that
// the licence asks for, so the link and its words are asserted too. Every case runs in both languages.

test.beforeEach(({guard}) => guard.allowConsole(/status of 503/));

for (const {lang, dir} of LANGS) {
  test.describe(`data sources, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string) => acc(lang, path);
    const path = `/${lang}/preferences/account/data-sources`;

    test("the account page links to it, and the page lists each source with its licence, notice and version", async ({page, context, baseURL}) => {
      await open(context, baseURL);
      await page.goto(`/${lang}/preferences/account`);
      await expect(row(page, "phone")).toBeVisible();
      await page.getByTestId("data-sources-link").click();
      await expect(page).toHaveURL(new RegExp("/preferences/account/data-sources$"));
      await expect(page.getByRole("heading", {level: 1, name: A("dataSources.title")})).toBeVisible();
      const sources = dataSourcesFixture().sources;
      await expect(page.getByTestId("data-source")).toHaveCount(sources.length);
      for (const s of sources) {
        const line = page.getByTestId("data-source").filter({hasText: s.name});
        await expect(line).toContainText(s.licence);
        await expect(line).toContainText(s.version);
        // The address is text, never a link.
        await expect(line).toContainText(s.address_text);
        await expect(line.getByRole("link")).toHaveCount(0);
      }
    });

    test("the DB-IP credit is text with one link that opens in a new tab and carries no referrer", async ({page, context, baseURL}) => {
      await open(context, baseURL);
      await page.goto(path);
      const credit = page.getByTestId("data-sources-dbip");
      await expect(credit).toBeVisible();
      const link = credit.getByRole("link", {name: "DB-IP.com"});
      await expect(link).toHaveAttribute("href", "https://db-ip.com");
      await expect(link).toHaveAttribute("rel", /noopener/);
      await expect(link).toHaveAttribute("rel", /noreferrer/);
    });

    // D167. Catches: the logo credits dropped from the page, one of their addresses made a link, and the section tied to a release.
    test("the service logos are credited as text, with a release or without one", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: {"GET /catalog/data-sources": {body: {sources: []}}}});
      await page.goto(path);
      const logos = page.getByTestId("data-sources-logos");
      await expect(logos.getByRole("heading", {name: A("dataSources.logos.title")})).toBeVisible();
      await expect(logos).toContainText(A("dataSources.logos.text"));
      await expect(logos.getByRole("listitem")).toHaveCount(LOGO_CREDITS.length);
      for (const c of LOGO_CREDITS) await expect(logos).toContainText(c.address);
      await expect(logos.getByRole("link")).toHaveCount(0);
    });

    test("before the first release it says there is nothing yet", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: {"GET /catalog/data-sources": {body: {sources: []}}}});
      await page.goto(path);
      await expect(page.getByTestId("data-sources-empty")).toContainText(A("dataSources.empty.title"));
      await expect(page.getByTestId("data-sources-table")).toHaveCount(0);
    });

    test("a failed read is an error with Retry, and Retry reads again", async ({page, context, baseURL}) => {
      let failing = true;
      await open(context, baseURL, {handlers: {"GET /catalog/data-sources": () => (failing ? err(503, "service_unavailable") : {body: dataSourcesFixture()})}});
      await page.goto(path);
      // Not the route announcer (a second, empty role=alert): the read is retried twice on a 503 before the page draws its error, and a Retry
      // clicked on the announcer, or a handler flipped before the error stood, lets the retry succeed and no error ever appears.
      const alert = page.locator("[role=alert]:not(#__next-route-announcer__)");
      await expect(alert).toBeVisible();
      failing = false;
      await alert.getByRole("button").click();
      await expect(page.getByTestId("data-sources-table")).toBeVisible();
    });
  });
}
