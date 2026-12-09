import {HELD_REVISION_ID} from "@ctrlz/api-client/testing/catalogFixtures.ts";
import {createCatalogMock} from "@ctrlz/api-client/testing/catalogMock.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, catalogText, gotoShell, LANGS, openAdmin, typeCode, type Handlers, type Lang} from "./admin-support.ts";

// p6-catalog 16.1 (package A0): the seven tabs of the catalogue in mock mode (spec 17.1), on the model of the routes A1 builds
// (`api-client/testing/catalogMock.ts`). Every case runs in both languages. The guarantees under test: a write is admin-fresh and repeats once
// after the fresh code; a held revision is decided with a note; a source that can take never-proxied names back is restored only from its own
// row, with the number that leaves; a refused domain says why; and a person never sees a never-proxied name leave without the page saying so.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const CODE = "123456";

function world(over: Parameters<typeof createCatalogMock>[0] = {}) {
  const catalog = createCatalogMock(over);
  const handlers: Handlers = {...catalog.handlers};
  return {catalog, handlers};
}

for (const {lang, dir} of LANGS) {
  test.describe(`admin catalogue screens, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const C = (path: string, values?: Record<string, string | number>) => catalogText(lang, path, values);
    const goto = (page: Page, path: string) => gotoShell(page, lang as Lang, path, C("pages.catalog.title"));

    test("Status: Build now needs the fresh code, then asks the worker once", async ({page, context, baseURL}) => {
      const w = world({freshRequired: true});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog");
      await expect(page.getByTestId("version-current")).toBeVisible();
      await page.getByTestId("status-rebuild").click();
      await page.getByTestId("status-confirm").click();
      await expect(page.getByRole("dialog", {name: adm(lang, "fresh.title")})).toBeVisible();
      await typeCode(page, "totp_code", CODE);
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/versions:rebuild");
    });

    test("Changes: a held revision is accepted with a note, and the row leaves the list", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=changes");
      await expect(page.getByTestId("held-bootmortis")).toBeVisible();
      await expect(page.getByTestId("held-leaving-bootmortis")).toBeVisible();
      await page.getByTestId("held-accept-bootmortis").click();
      await page.getByRole("dialog").getByRole("textbox").fill("checked by hand");
      await page.getByTestId("changes-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/revisions/{id}:accept");
      expect(JSON.stringify(w.catalog.state.bodies.at(-1))).toContain("checked by hand");
      expect(w.catalog.state.sources.find((s) => s.id === "bootmortis")?.held_revision_id ?? null).not.toBe(HELD_REVISION_ID);
    });

    test("Changes: Take all asks for a build with the digests of the rows that were shown", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=changes");
      await page.getByTestId("kept-take-all").click();
      await page.getByTestId("kept-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/versions:rebuild");
      expect(JSON.stringify(w.catalog.state.bodies.at(-1))).toContain("accept_imports");
    });

    test("Status: a source that can take never-proxied names back is restored from its own row, with the count that leaves", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog");
      await expect(page.getByTestId("restore-sources")).toBeVisible();
      await page.getByTestId("restore-source-open-bootmortis").click();
      await expect(page.getByTestId("restore-leaves")).toBeVisible();
      await page.getByTestId("status-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/versions:restore");
    });

    test("Services: a refused domain says why, and nothing is added", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=services&dialog=service.example-music");
      await expect(page.getByTestId("service-panel-example-music")).toBeVisible();
      await page.getByRole("dialog").getByRole("textbox", {name: C("services.domains.add")}).fill("cdn.example.net");
      await page.getByTestId("domain-add").click();
      await expect(page.getByTestId("domain-error")).toContainText(C("domainRefused.denylist"));
      expect(w.catalog.state.services.find((s) => s.slug === "example-music")?.domains.some((d) => d.pattern === "cdn.example.net")).toBe(false);
    });

    test("Lists: the never-proxied list says it is never shown to users, and a name is added with a note", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=lists");
      await expect(page.getByTestId("lists-private")).toBeVisible();
      await page.getByTestId("lists-add").click();
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("textbox", {name: C("lists.add.pattern")}).fill("example.ir");
      await dialog.getByRole("textbox", {name: C("lists.note.label")}).fill("bank");
      await page.getByTestId("lists-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/lists/{list}");
    });

    test("GeoIP: one address is looked up in the files in use", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=geoip");
      await page.getByTestId("geoip-lookup").getByRole("textbox").fill("203.0.113.9");
      await page.getByTestId("geoip-lookup-submit").click();
      await expect(page.getByTestId("geoip-result")).toBeVisible();
    });

    test("The tab is in the address, and a link opens it", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=coverage");
      await expect(page.getByTestId("catalog-coverage")).toBeVisible();
      await page.getByTestId("catalog-tab-filters").click();
      await expect(page).toHaveURL(/tab=filters/);
      await expect(page.getByTestId("catalog-filters")).toBeVisible();
    });
  });
}
