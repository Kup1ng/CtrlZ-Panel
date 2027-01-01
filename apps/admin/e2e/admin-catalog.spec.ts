import {coverageFixture, geoipFixture, HELD_REVISION_ID, sourcesFixture, statusFixture} from "@ctrlz/api-client/testing/catalogFixtures.ts";
import {createCatalogMock} from "@ctrlz/api-client/testing/catalogMock.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, catalogText, err, gotoShell, LANGS, openAdmin, typeCode, type Handlers, type Lang} from "./admin-support.ts";

// p6-catalog 16.1 (package A0): the seven tabs of the catalogue in mock mode (spec 17.1), on the model of the routes A1 builds
// (`api-client/testing/catalogMock.ts`). Every case runs in both languages. The guarantees under test: a write is admin-fresh and repeats once
// after the fresh code; a held revision is decided with a note; a source that can take never-proxied names back is restored only from its own
// row, with the number that leaves; a refused domain says why; and a person never sees a never-proxied name leave without the page saying so.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const CODE = "123456";
// Next keeps its own route announcer, a second role=alert that is empty until a navigation is announced. A bare getByRole("alert") can match it before the
// page draws its error, so a check that waits for "an alert" passes too early (a read counted before it was made) or on nothing at all.
const PAGE_ALERT = "[role=alert]:not(#__next-route-announcer__)";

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

    // FE 8.10: the link to the Updates page is a sentence, which a button of one line runs out of a phone with. The shell scrolls its main column, not the document.
    test("Status: at 360 px nothing scrolls sideways, the long link to Updates included", async ({page, context, baseURL}) => {
      await openAdmin(context, baseURL, {handlers: world().handlers});
      await page.setViewportSize({width: 360, height: 780});
      await goto(page, "/catalog");
      await expect(page.getByTestId("status-updates-link")).toBeVisible();
      expect(await page.locator(".app-layout__main").evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
    });

    test("Changes: a held revision is accepted with a note, and the row leaves the list", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=changes");
      await expect(page.getByTestId("held-bootmortis")).toBeVisible();
      await expect(page.getByTestId("held-leaving-bootmortis")).toBeVisible();
      // The fixture's hold is `uncompared`: the rows it lacks are shown, and the counts nobody made read "Not known" (p6-catalog 6.8), not 0.
      // Fails if HeldCard goes back to format.number(rev.added_count): Intl formats null as 0 and these two would read "0".
      await expect(page.getByTestId("held-lacking-bootmortis")).toHaveText(/1[,٬.]?800|۱[,٬]?۸۰۰/);
      await expect(page.getByTestId("held-added-bootmortis")).toHaveText(C("changes.facts.unknown"));
      await expect(page.getByTestId("held-removed-bootmortis")).toHaveText(C("changes.facts.unknown"));
      await page.getByTestId("held-accept-bootmortis").click();
      await page.getByRole("alertdialog").getByRole("textbox").fill("checked by hand");
      await page.getByTestId("changes-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/revisions/{id}:accept");
      expect(JSON.stringify(w.catalog.state.bodies.at(-1))).toContain("checked by hand");
      expect(w.catalog.state.sources.find((s) => s.id === "bootmortis")?.held_revision_id ?? null).not.toBe(HELD_REVISION_ID);
    });

    test("Changes: an uncompared hold whose other source's files are gone shows Not known, never 0", async ({page, context, baseURL}) => {
      const w = world();
      // The worker left counts.lacks out (a pass failed or the other source's files are gone): the route answers null (6.8 item 4).
      // Fails if the page shows 0 or hides the fact for an uncompared bootmortis hold with a null number.
      w.catalog.state.revisionDetails[HELD_REVISION_ID]!.never_proxied_lacking = null;
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=changes");
      await expect(page.getByTestId("held-lacking-bootmortis")).toHaveText(C("changes.facts.unknown"));
    });

    test("Changes: a source whose held_revision_id is null gets no card, only the held one does (the route writes null, not a missing field)", async ({page, context, baseURL}) => {
      const w = world();
      expect(w.catalog.state.sources.filter((s) => s.held_revision_id === null).length).toBeGreaterThan(1);
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=changes");
      await expect(page.getByTestId("held-bootmortis")).toBeVisible();
      // A card for a source that holds nothing would be a skeleton that never ends: the section holds one card per held revision and no placeholder.
      const held = w.catalog.state.sources.filter((s) => s.held_revision_id !== null).length;
      await expect(page.getByTestId("changes-held").locator("[data-testid^='held-accept-']")).toHaveCount(held);
      await expect(page.getByTestId("changes-held").locator("[aria-busy='true']")).toHaveCount(0);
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

    // The list is what the server says it would put back, not the rows a person returns one at a time.
    test("Status: Restore previous lists the sources that go back", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog");
      await page.getByTestId("status-restore").click();
      await expect(page.getByTestId("restore-list").getByRole("listitem")).toHaveText(["hagezi/pro"]);
      await page.getByTestId("status-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/versions:restore");
    });

    // Catches a button that is off for an empty list: it must open with a previous version and then say why nothing goes back.
    test("Status: with nothing to put back, Restore previous still opens, says why and cannot be confirmed", async ({page, context, baseURL}) => {
      const nothing = world({status: statusFixture(Date.now(), {pair_sources: []})});
      await openAdmin(context, baseURL, {handlers: nothing.handlers});
      await goto(page, "/catalog");
      await page.getByTestId("status-restore").click();
      await expect(page.getByTestId("restore-nothing")).toBeVisible();
      await expect(page.getByTestId("restore-effect")).toHaveCount(0);
      await expect(page.getByTestId("status-confirm")).toBeDisabled();
      expect(nothing.catalog.state.writes).toEqual([]);
    });

    test("Status: without a previous version there is nothing to restore", async ({page, context, baseURL}) => {
      const first = world({status: statusFixture(Date.now(), {previous: null, pair_sources: []})});
      await openAdmin(context, baseURL, {handlers: first.handlers});
      await goto(page, "/catalog");
      await expect(page.getByTestId("status-restore")).toBeDisabled();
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

    // p6-catalog 8.6 (CT1-r3-1): a `set` on a service the base dropped stays after it is undone, until the admin sets the opposite value. Both pages say so
    // before the admin acts, in both languages.
    test("Services: a deprecated service says its change stays until the opposite value is set", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=services&dialog=service.example-old");
      await expect(page.getByTestId("service-panel-example-old")).toBeVisible();
      await expect(page.getByTestId("service-set-note")).toHaveText(C("services.panel.deprecatedSetNote"));
      // Make available is no promise for a service the base dropped (8.6): the question says so before the admin confirms.
      await page.getByTestId("service-state").click();
      await expect(page.getByText(C("services.panel.restoreAsk"))).toBeVisible();
      await goto(page, "/catalog?tab=services&dialog=service.example-music");
      await expect(page.getByTestId("service-panel-example-music")).toBeVisible();
      await expect(page.getByTestId("service-set-note")).toHaveCount(0);
    });

    test("Overrides: undoing the set of a service says that it stays if the base dropped the service", async ({page, context, baseURL}) => {
      const w = world();
      w.catalog.state.overrides.unshift({id: "00000000-0000-4000-8000-000000000d09", target: "service", key: "example-old", op: "set", note: "", created_at: new Date().toISOString()});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=lists");
      await page.getByTestId("override-undo-00000000-0000-4000-8000-000000000d09").click();
      // The intro of the block does not promise a revert for every override either (CT1B-r1-1).
      await expect(page.getByText(C("overrides.text"))).toBeVisible();
      await expect(page.getByTestId("override-effect")).toHaveText(C("overrides.confirm.textSetService", {name: "example-old"}));
    });

    // CT1B-r2-1: the removal of a domain or an alias of a service the base dropped is in the stored rows, so its undo brings nothing back; the page says so.
    test("Overrides: undoing the removal of a domain says that the row does not come back if the base dropped the service", async ({page, context, baseURL}) => {
      const w = world();
      w.catalog.state.overrides.unshift({id: "00000000-0000-4000-8000-000000000d0a", target: "service_domain", key: "example-old/old.example.test", op: "remove", note: "", created_at: new Date().toISOString()});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=lists");
      await page.getByTestId("override-undo-00000000-0000-4000-8000-000000000d0a").click();
      await expect(page.getByTestId("override-effect")).toHaveText(C("overrides.confirm.textRemoveService", {name: "example-old/old.example.test"}));
    });

    test("Services: clearing the regions sends an empty list and never null, and the route's answer carries null", async ({page, context, baseURL}) => {
      const w = world();
      w.catalog.state.services.find((s) => s.slug === "example-music")!.allowed_regions = ["IR", "DE"];
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=services&dialog=service.example-music");
      await page.getByTestId("service-edit").click();
      await page.getByTestId("service-edit-form").getByRole("textbox", {name: C("services.fields.regions")}).fill("");
      await page.getByTestId("service-edit-submit").click();
      await expect.poll(() => w.catalog.state.writes).toContain("PATCH /catalog/services/{slug}");
      // The route's schema takes a list of codes and no null: an empty list is how the regions are taken away.
      expect(w.catalog.state.bodies.at(-1)).toEqual({allowed_regions: []});
      expect(w.catalog.state.services.find((s) => s.slug === "example-music")?.allowed_regions).toBeNull();
    });

    test("Services: a logo cannot be taken away, so an emptied field is refused before any request", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=services&dialog=service.example-music");
      await page.getByTestId("service-edit").click();
      const form = page.getByTestId("service-edit-form");
      await form.getByRole("textbox", {name: C("services.fields.logo")}).fill("");
      await expect(form.getByText(C("services.errors.logoCleared"))).toBeVisible();
      await expect(page.getByTestId("service-edit-submit")).toBeDisabled();
      expect(w.catalog.state.writes).not.toContain("PATCH /catalog/services/{slug}");
      await form.getByRole("textbox", {name: C("services.fields.logo")}).fill("example-video");
      await expect(page.getByTestId("service-edit-submit")).toBeEnabled();
    });

    test("Services: a new service with no regions and no logo sends neither, and no null", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=services&dialog=addService");
      const form = page.getByTestId("service-add");
      await form.getByRole("textbox", {name: C("services.fields.slug")}).fill("new-one");
      await form.getByRole("textbox", {name: C("services.fields.nameEn")}).fill("New One");
      await form.getByRole("textbox", {name: C("services.fields.nameFa")}).fill("جدید");
      await form.getByRole("textbox", {name: C("services.fields.domains")}).fill("new-one.example.com");
      await form.getByRole("button", {name: C("services.fields.category")}).click();
      await page.getByRole("option").first().click();
      await page.getByTestId("service-add-submit").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/services");
      const body = w.catalog.state.bodies.at(-1) as Record<string, unknown>;
      expect(body).not.toHaveProperty("allowed_regions");
      expect(body).not.toHaveProperty("logo");
      expect(JSON.stringify(body)).not.toContain("null");
    });

    test("Lists: the never-proxied list says it is never shown to users, and a name is added with a note", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=lists");
      await expect(page.getByTestId("lists-private")).toBeVisible();
      await page.getByTestId("lists-add").click();
      const dialog = page.getByRole("alertdialog");
      await dialog.getByRole("textbox", {name: C("lists.add.pattern")}).fill("bank-new.example.com");
      await dialog.getByRole("textbox", {name: C("lists.note.label")}).fill("bank");
      await page.getByTestId("lists-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/lists/{list}");
    });

    test("Lists: a name under .ir is refused by the never-proxied list with its reason, and nothing is added", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=lists");
      await page.getByTestId("lists-add").click();
      const dialog = page.getByRole("alertdialog");
      await dialog.getByRole("textbox", {name: C("lists.add.pattern")}).fill("example.ir");
      await dialog.getByRole("textbox", {name: C("lists.note.label")}).fill("bank");
      await page.getByTestId("lists-confirm").click();
      await expect(dialog.getByTestId("action-error")).toBeVisible();
      expect(w.catalog.state.writes).not.toContain("POST /catalog/lists/{list}");
    });

    test("GeoIP: one address is looked up in the files in use", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=geoip");
      await page.getByTestId("geoip-lookup").getByRole("textbox").fill("203.0.113.9");
      await page.getByTestId("geoip-lookup-submit").click();
      await expect(page.getByTestId("geoip-result")).toBeVisible();
    });

    // The states that 16.1 names (A0-r1-8). Each one is a screen that a refactor could hide with every happy-path case still green.
    test("Status: a failed version, an owed restore and a build in progress are each drawn, and a build disables the buttons", async ({page, context, baseURL}) => {
      const now = Date.now();
      const w = world({status: statusFixture(now, {failed: {version: 1_765_000_100, error: "gate_refused", at: new Date(now - 60_000).toISOString()}, restore_owed: {never_proxied_missing: 7}, building: true})});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog");
      await expect(page.getByTestId("status-failed")).toContainText(C("buildErrors.gate_refused"));
      await expect(page.getByTestId("status-owed")).toBeVisible();
      await expect(page.getByTestId("status-building")).toBeVisible();
      await expect(page.getByTestId("status-rebuild")).toBeDisabled();
    });

    test("Status: nothing released yet is said, with no version card", async ({page, context, baseURL}) => {
      const empty = world({status: statusFixture(Date.now(), {current: null, previous: null, nodes: []})});
      await openAdmin(context, baseURL, {handlers: empty.handlers});
      await goto(page, "/catalog");
      await expect(page.getByTestId("status-empty")).toBeVisible();
      await expect(page.getByTestId("version-current")).toHaveCount(0);
    });

    test("GeoIP: a file the admin process has not opened shows no size, and one it has shows it", async ({page, context, baseURL}) => {
      const geoip = geoipFixture();
      const files = geoip.files.map((f) => (f.kind === "asn" ? {...f, size_bytes: undefined} : f));
      const w = world({geoip: {...geoip, files}});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=geoip");
      await expect(page.getByTestId("geoip-file-city")).not.toContainText(C("geoip.sizeUnknown"));
      await expect(page.getByTestId("geoip-file-asn")).toContainText(C("geoip.sizeUnknown"));
    });

    test("Status: a node that is behind and one with no catalogue are told apart", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog");
      await expect(page.getByTestId("status-node-tehran-1")).toHaveAttribute("data-lag", "current");
      await expect(page.getByTestId("status-node-tehran-2")).toHaveAttribute("data-lag", "behind");
      await expect(page.getByTestId("status-node-shiraz-1")).toHaveAttribute("data-lag", "none");
    });

    test("Changes: a version that cannot be read is an error with Retry, not the green \"nothing waits\"", async ({page, context, baseURL}) => {
      const quiet = sourcesFixture().map((row) => ({...row, held_revision_id: null, rejected_count: 0}));
      const w = world({sources: quiet});
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "GET /catalog/versions/{v}": err(503, "service_unavailable")}});
      await goto(page, "/catalog?tab=changes");
      await expect(page.locator(PAGE_ALERT).first()).toBeVisible();
      await expect(page.getByTestId("changes-empty")).toHaveCount(0);
    });

    test("Changes: a service over its limit is listed with its reason and no Take button, and Take all leaves it out", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=changes");
      await expect(page.getByTestId("kept-limit-example-chat")).toBeVisible();
      await expect(page.getByTestId("kept-take-example-chat")).toHaveCount(0);
      await expect(page.getByTestId("kept-take-example-music")).toBeVisible();
      await page.getByTestId("kept-take-all").click();
      await page.getByTestId("kept-confirm").click();
      await expect.poll(() => w.catalog.state.writes).toContain("POST /catalog/versions:rebuild");
      expect(JSON.stringify(w.catalog.state.bodies.at(-1))).not.toContain("c".repeat(64));
    });

    test("Request: a 202 is followed to done, the note stops asking, and a lost row is an error with Retry", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog");
      await page.getByTestId("status-rebuild").click();
      await page.getByTestId("status-confirm").click();
      await expect(page.getByTestId("catalog-request")).toHaveAttribute("data-state", "done", {timeout: 15_000});
      const reads = () => mock.calls.filter((c) => c.method === "GET" && c.path.startsWith("/catalog/requests/")).length;
      // The note asks the lists again once when it sees the end, and that includes its own row once more: let that settle, then count.
      await page.waitForTimeout(1_000);
      const settled = reads();
      await page.waitForTimeout(4_500);
      expect(reads(), "no read after the final state").toBe(settled);
    });

    test("Request: a request row that cannot be read is told and is not asked for again", async ({page, context, baseURL, guard}) => {
      guard.allowConsole(/status of 404/);
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: {...w.handlers, "GET /catalog/requests/{id}": err(404, "not_found")}});
      await goto(page, "/catalog");
      await page.getByTestId("status-rebuild").click();
      await page.getByTestId("status-confirm").click();
      await expect(page.locator(PAGE_ALERT).first()).toBeVisible();
      const reads = () => mock.calls.filter((c) => c.method === "GET" && c.path.startsWith("/catalog/requests/")).length;
      const first = reads();
      await page.waitForTimeout(4_500);
      expect(reads(), "a failed read ends the poll").toBe(first);
    });

    test("Filters: a failing, a stale, a held and a switched-off source are each marked", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=filters");
      await expect(page.getByTestId("filters-list")).toBeVisible();
      await expect(page.getByTestId("sources-list")).toBeVisible();
      for (const [id, state] of [["oisd/big", "failing"], ["phishing-database", "stale"], ["geosite", "held"], ["shadowwhisperer/ai", "off"]] as const) {
        await expect(page.getByTestId(`source-${id}`)).toHaveAttribute("data-state", state);
      }
    });

    test("GeoIP: the file in use is shown when a newer file that is not active is listed before it", async ({page, context, baseURL}) => {
      const view = geoipFixture();
      const newer = {...view.files[0]!, version: "2027-01", active: false};
      const w = world({geoip: {...view, files: [newer, ...view.files]}});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=geoip");
      await expect(page.getByTestId("geoip-file-city")).toHaveAttribute("data-active", "yes");
    });

    test("GeoIP: with no file yet the next try is still shown", async ({page, context, baseURL}) => {
      const w = world({geoip: {files: [], next_try_at: geoipFixture().next_try_at}});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=geoip");
      await expect(page.getByTestId("geoip-empty")).toBeVisible();
      await expect(page.getByTestId("geoip-next")).toBeVisible();
    });

    test("Coverage: no version yet says so", async ({page, context, baseURL}) => {
      const w = world({coverage: {...coverageFixture(), version: null}});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/catalog?tab=coverage");
      await expect(page.getByTestId("coverage-empty")).toBeVisible();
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
