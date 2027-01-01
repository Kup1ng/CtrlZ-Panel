import type {Page} from "@playwright/test";
import {authorizedFixture, clientFixture, clientsFixture} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {openList} from "./endpoint-screens-support.ts";
import {ENDPOINT, endpointPath} from "./endpoints-support.ts";
import {LANGS} from "./profiles-support.ts";
import {analyticsText, openStatistics, statisticsPath, topFixture} from "./statistics-support.ts";

// p6-catalog 16.2 and 10.3 (package A2): a page that shows a result of the DB-IP data carries the credit its licence asks for, with one link that opens
// in a new tab and sends no referrer, and a page that shows none makes no claim. The places are the API's answer (`city`, `isp`, the name of a network),
// so the cases drive the mock to give some and to give none. Every case runs in both languages.

test.use({viewport: {width: 1280, height: 900}, allowConsole: [/status of 4\d\d/]});

const CREDIT = "dbip-credit";

async function expectCredit(scope: ReturnType<Page["getByTestId"]>) {
  const credit = scope.getByTestId(CREDIT);
  await expect(credit).toBeVisible();
  const link = credit.getByRole("link", {name: "DB-IP"});
  await expect(link).toHaveAttribute("href", "https://db-ip.com");
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", /noopener/);
  await expect(link).toHaveAttribute("rel", /noreferrer/);
}

for (const {lang, dir} of LANGS) {
  test.describe(`DB-IP credit, ${lang} (${dir})`, () => {
    test("Authorized IPs and the claimed addresses show the city and the ISP, and each list carries the credit", async ({page, context, baseURL}) => {
      await openList(context, baseURL);
      await page.goto(endpointPath(lang, ENDPOINT.home, "ips"));
      const authorized = page.getByTestId("authorized-section");
      await expect(authorized).toContainText("Tehran");
      await expect(authorized).toContainText("Example ISP");
      await expectCredit(authorized);
      // The names are the file's own English text in a line of either language: they are isolated from it.
      await expect(authorized.locator("bdi", {hasText: "Tehran"}).first()).toBeVisible();
      await expectCredit(page.getByTestId("claims-section"));
    });

    test("Authorized IPs with no city and no ISP make no claim to DB-IP", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.authorized.set(
        ENDPOINT.home,
        authorizedFixture().map((r) => ({...r, city: undefined, isp: undefined})),
      );
      mock.screens.claims.set(
        ENDPOINT.home,
        (mock.screens.claims.get(ENDPOINT.home) ?? []).map((r) => ({...r, city: undefined, isp: undefined})),
      );
      await page.goto(endpointPath(lang, ENDPOINT.home, "ips"));
      await expect(page.getByTestId("authorized-section").getByRole("listitem").first()).toBeVisible();
      await expect(page.getByTestId("authorized-section")).not.toContainText("Tehran");
      await expect(page.getByTestId(CREDIT)).toHaveCount(0);
    });

    test("Clients show the place of an address and carry the credit", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      // The search is a substring match and the list draws a window of grouped rows, so "device-2" would also find device-201 and the row of device-2
      // itself sits in the ungrouped part, outside the window. One client with a label of its own at a public address is found alone.
      mock.screens.clients.set(ENDPOINT.home, [clientFixture(1, {label: "geo-laptop", ip: "203.0.113.20", city: "Tehran", isp: "Example ISP"})]);
      await page.goto(endpointPath(lang, ENDPOINT.home, "clients"));
      await page.getByRole("searchbox").fill("geo-laptop");
      const row = page.locator(".client-list").getByRole("listitem").filter({hasText: "geo-laptop"}).first();
      await expect(row).toContainText("Tehran");
      await expect(row).toContainText("Example ISP");
      await expectCredit(page.locator("[data-screen=endpoint-clients]"));
    });

    test("Clients with no known place make no claim to DB-IP", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.clients.set(
        ENDPOINT.home,
        clientsFixture(30).map((c) => ({...c, city: undefined, isp: undefined})),
      );
      await page.goto(endpointPath(lang, ENDPOINT.home, "clients"));
      await expect(page.locator(".client-list").getByRole("listitem").first()).toBeVisible();
      await expect(page.getByTestId(CREDIT)).toHaveCount(0);
    });

    test("Statistics: a network the file names is shown by its name with the credit, and a bare number makes no claim", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {
        scenario: {
          top: (by) => {
            const top = topFixture(by);
            return by === "destination_network" ? {...top, items: top.items.map((item, i) => (i === 0 ? {...item, label: "Example Network"} : item))} : top;
          },
        },
      });
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-geography");
      // The country tabs show no result of the data: no credit.
      await expect(card.getByTestId(CREDIT)).toHaveCount(0);
      await card.getByRole("tab", {name: analyticsText(lang, "stats.geo.networkDestinations")}).click();
      await expect(card.getByText("Example Network")).toBeVisible();
      await expectCredit(card);
      // The row the file does not name keeps its number.
      await expect(card.getByText(analyticsText(lang, "stats.chips.network", {number: new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US").format(15169)}))).toBeVisible();
    });

    test("Statistics: when no network has a name there is no credit", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-geography");
      await card.getByRole("tab", {name: analyticsText(lang, "stats.geo.networkDestinations")}).click();
      await expect(card.getByText(analyticsText(lang, "stats.chips.network", {number: new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US").format(13335)}))).toBeVisible();
      await expect(card.getByTestId(CREDIT)).toHaveCount(0);
    });

    test("the credit fits a 375 px screen", async ({page, context, baseURL}) => {
      await page.setViewportSize({width: 375, height: 800});
      await openList(context, baseURL);
      await page.goto(endpointPath(lang, ENDPOINT.home, "ips"));
      const credit = page.getByTestId("authorized-section").getByTestId(CREDIT);
      await credit.scrollIntoViewIfNeeded();
      await expect(credit).toBeVisible();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow).toBeLessThanOrEqual(0);
    });
  });
}
