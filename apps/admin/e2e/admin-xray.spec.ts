import {nodeFixture, pairFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import {xrayConfigFixture, xrayLocationRowFixture, xrayReleasesFixture} from "@ctrlz/api-client/testing/xrayFixtures.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, bodies, err, gotoShell, LANGS, nodesText, openAdmin, typeCode, type Handlers, type Lang} from "./admin-support.ts";

// p4b-proxy 14.1 and 15.9 (package B8): the Locations tab of a node, the import, the editor, the Locations and Xray pages and the proxy
// settings, in mock mode (spec 17.1). The writes need the fresh TOTP window, as on the real routes: a handler answers `totp_fresh_required`
// until the code was typed. Every case runs in both languages. The mock holds no fragment in a list, and the reveal and the parse answer
// with invented text.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const CODE = "123456";
const FRAGMENT = '{"outbounds": [{"protocol": "vless", "settings": {"address": "203.0.113.77", "port": 443}}]}';

function world() {
  const a = nodeFixture({slot: 1, name: "tehran-1"});
  const b = nodeFixture({slot: 2, name: "tehran-2"});
  const mock = createNodeMock({nodes: [a, b], pairs: [pairFixture(a, b)]});
  return {a, b, ...mock};
}

/** A handler that refuses with `totp_fresh_required` until `POST /auth/totp/fresh` was called, then answers `reply`. */
function fresh(handlers: Handlers, key: `${"GET" | "POST" | "PUT" | "DELETE"} /${string}`, reply: {status?: number; body?: unknown}): Handlers {
  const state = {open: false};
  return {
    ...handlers,
    "POST /auth/totp/fresh": () => {
      state.open = true;
      return {body: {fresh_until: "2099-01-01T00:00:00Z"}};
    },
    [key]: () => (state.open ? reply : err(403, "totp_fresh_required")),
  };
}

for (const {lang, dir} of LANGS) {
  test.describe(`admin Xray screens, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const N = (path: string, values?: Record<string, string | number>) => nodesText(lang, path, values);
    const goto = (page: Page, path: string, title: string) => gotoShell(page, lang as Lang, path, title);
    const typeFresh = async (page: Page) => {
      await expect(page.getByRole("dialog", {name: adm(lang, "fresh.title")})).toBeVisible();
      await typeCode(page, "totp_code", CODE);
    };

    test("the tab lists the exits by country with the state of each, and the switch sends no fragment", async ({page, context, baseURL}) => {
      const w = world();
      const rows = [
        xrayConfigFixture(w.a.id, {tag: "de-one"}),
        xrayConfigFixture(w.a.id, {tag: "de-two", priority: 1, state: {state: "refused", error: "dial tcp: i/o timeout"}}),
        xrayConfigFixture(w.a.id, {tag: "lab", enabled: false, location: {id: "00000000-0000-4000-8000-000000000b01", wire_id: 9, label: "Lab exit"}}),
      ];
      const handlers = fresh({...w.handlers, "GET /nodes/{id}/xray-configs": {body: {items: rows}}}, "PUT /xray-configs/{id}", {body: {config: rows[0], location_removed: false, resolver_uses_location: false}});
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations`, "tehran-1");
      await expect(page.getByTestId("xray-country-DE")).toBeVisible();
      await expect(page.getByTestId("xray-config-de-one")).toHaveAttribute("data-state", "applied");
      await expect(page.getByTestId("xray-config-de-two")).toHaveAttribute("data-state", "refused");
      await expect(page.getByTestId("xray-error-de-two")).toContainText("i/o timeout");
      await expect(page.getByTestId("xray-config-lab")).toHaveAttribute("data-state", "disabled");
      // No list holds a fragment, and the page never asks for one to show a row.
      expect(bodies(mock, "POST", "/xray-configs/{id}:reveal")).toHaveLength(0);

      await page.getByRole("switch", {name: N("xray.locations.actions.switchLabel", {tag: "de-one"})}).locator("xpath=ancestor::label").click();
      await typeFresh(page);
      await expect.poll(() => bodies(mock, "PUT", `/xray-configs/${rows[0]!.id}`).length).toBe(1);
      const sent = bodies(mock, "PUT", `/xray-configs/${rows[0]!.id}`)[0] as Record<string, unknown>;
      expect(sent).toMatchObject({tag: "de-one", enabled: false, priority: 0});
      expect(sent).not.toHaveProperty("fragment");
    });

    test("turning off the last exit of a location the pair uses asks first, with the number of profiles", async ({page, context, baseURL}) => {
      const w = world();
      const row = xrayConfigFixture(w.a.id, {tag: "de-one"});
      const locations = xrayLocationRowFixture([w.a.id, w.b.id], {
        location: row.location,
        profiles: 7,
        nodes: [
          {node_id: w.a.id, configs: 1, enabled_configs: 1, available: true, pair_peer_has: true, resolver_uses_location: false},
          {node_id: w.b.id, configs: 1, enabled_configs: 1, available: true, pair_peer_has: true, resolver_uses_location: false},
        ],
      });
      const handlers = fresh({...w.handlers, "GET /locations": {body: {items: [locations]}}, "GET /nodes/{id}/xray-configs": {body: {items: [row]}}}, "PUT /xray-configs/{id}", {
        body: {config: row, location_removed: true, resolver_uses_location: false},
      });
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations`, "tehran-1");
      await page.getByRole("switch", {name: N("xray.locations.actions.switchLabel", {tag: "de-one"})}).locator("xpath=ancestor::label").click();
      // Nothing is sent before the answer: the dialog holds the number of profiles.
      const confirm = page.getByTestId("xray-switch-off-confirm");
      await expect(page.getByTestId("xray-removal-warning")).toContainText(lang === "fa" ? "۷" : "7");
      expect(bodies(mock, "PUT", `/xray-configs/${row.id}`)).toHaveLength(0);
      await confirm.click();
      await typeFresh(page);
      await expect.poll(() => bodies(mock, "PUT", `/xray-configs/${row.id}`).length).toBe(1);
    });

    // Mutants: an exit the node's resolver goes out through is switched off or deleted with no warning (the pair lacks the location, so nothing
    // else asks); the answer's `resolver_uses_location` is not said after.
    test("p4b 6.5: an exit the node's resolver goes out through is warned of before a delete or a switch off, and said after", async ({page, context, baseURL}) => {
      const w = world();
      const row = xrayConfigFixture(w.a.id, {tag: "de-one"});
      const locations = xrayLocationRowFixture([w.a.id], {
        location: row.location,
        nodes: [{node_id: w.a.id, configs: 1, enabled_configs: 1, available: true, pair_peer_has: false, resolver_uses_location: true}],
      });
      const handlers = fresh({...w.handlers, "GET /locations": {body: {items: [locations]}}, "GET /nodes/{id}/xray-configs": {body: {items: [row]}}}, "PUT /xray-configs/{id}", {
        body: {config: row, location_removed: false, resolver_uses_location: true},
      });
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations`, "tehran-1");
      const card = page.getByTestId("xray-config-de-one");

      await card.getByRole("button", {name: N("xray.locations.actions.delete"), exact: true}).click();
      await expect(page.getByTestId("xray-resolver-warning")).toHaveText(N("xray.removal.resolver"));
      await expect(page.getByTestId("xray-removal-warning")).toHaveCount(0);
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("xray-resolver-warning")).toHaveCount(0);

      await page.getByRole("switch", {name: N("xray.locations.actions.switchLabel", {tag: "de-one"})}).locator("xpath=ancestor::label").click();
      await expect(page.getByTestId("xray-resolver-warning")).toBeVisible();
      expect(bodies(mock, "PUT", `/xray-configs/${row.id}`)).toHaveLength(0);
      await page.getByTestId("xray-switch-off-confirm").click();
      await typeFresh(page);
      await expect(page.getByText(N("xray.locations.toast.resolverUsesLocation"))).toBeVisible();
    });

    test("p4b 6.5: the editor warns of the node's resolver before the save that takes its location away, and goes on with the second press", async ({page, context, baseURL}) => {
      const w = world();
      const row = xrayConfigFixture(w.a.id, {tag: "de-one"});
      const locations = xrayLocationRowFixture([w.a.id], {
        location: row.location,
        nodes: [{node_id: w.a.id, configs: 1, enabled_configs: 1, available: true, pair_peer_has: false, resolver_uses_location: true}],
      });
      const handlers = fresh(
        {...w.handlers, "GET /locations": {body: {items: [locations]}}, "GET /nodes/{id}/xray-configs": {body: {items: [row]}}, "PUT /xray-configs/{id}": {body: {config: row, location_removed: false, resolver_uses_location: true}}},
        "POST /xray-configs/{id}:reveal",
        {body: {config: row, fragment: FRAGMENT}},
      );
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations&dialog=xrayConfig&configId=${row.id}`, "tehran-1");
      await typeFresh(page);
      const dialog = page.getByRole("dialog", {name: N("xray.editor.titleEdit", {tag: "de-one"})});
      await expect(dialog.getByTestId("xray-editor-json")).toHaveValue(FRAGMENT);
      await dialog.getByRole("switch", {name: N("xray.editor.on")}).locator("xpath=ancestor::label").click();
      await expect(dialog.getByTestId("xray-resolver-warning")).toHaveText(N("xray.removal.resolver"));
      const save = dialog.getByRole("button", {name: N("xray.editor.save"), exact: true});
      await save.click();
      expect(bodies(mock, "PUT", `/xray-configs/${row.id}`)).toHaveLength(0);
      await save.click();
      await expect(page.getByText(N("xray.locations.toast.resolverUsesLocation"))).toBeVisible();
    });

    // T-404-panel-half-2. Mutant: the editor drops the answer of its save and says only "saved", so a page whose rows did not load says nothing
    // of a location the save took from the pair.
    test("p4b 6.5: with no location rows to warn from, the editor still says after the save that the location was removed", async ({page, context, baseURL}) => {
      const w = world();
      const row = xrayConfigFixture(w.a.id, {tag: "de-one"});
      const handlers = fresh(
        {...w.handlers, "GET /locations": err(500, "internal"), "GET /nodes/{id}/xray-configs": {body: {items: [row]}}, "PUT /xray-configs/{id}": {body: {config: row, location_removed: true, resolver_uses_location: false}}},
        "POST /xray-configs/{id}:reveal",
        {body: {config: row, fragment: FRAGMENT}},
      );
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations&dialog=xrayConfig&configId=${row.id}`, "tehran-1");
      await typeFresh(page);
      const dialog = page.getByRole("dialog", {name: N("xray.editor.titleEdit", {tag: "de-one"})});
      await expect(dialog.getByTestId("xray-editor-json")).toHaveValue(FRAGMENT);
      await dialog.locator('input[name="note"]').fill("edited");
      await dialog.getByRole("button", {name: N("xray.editor.save"), exact: true}).click();
      await expect.poll(() => bodies(mock, "PUT", `/xray-configs/${row.id}`).length).toBe(1);
      await expect(page.getByText(N("xray.locations.toast.locationRemoved"))).toBeVisible();
    });

    test("the import reads a paste, shows what is refused and what is unknown, and saves the chosen ones with the accepted paths", async ({page, context, baseURL}) => {
      const w = world();
      const parsed = {
        release: "v26.11.9",
        candidates: [
          {line: 1, note: "frankfurt reality", protocol: "vless", fragment: FRAGMENT, diff: [], warnings: [], rejected: [], omitted: []},
          {line: 2, note: "berlin", protocol: "vless", preview: FRAGMENT, diff: [], warnings: [{path: "outbounds[0].streamSettings.newThing", msg: "unknown key"}], rejected: [], omitted: []},
          {line: 3, note: "loop", protocol: "loopback", diff: [], warnings: [], rejected: [{path: "outbounds[0].protocol", msg: "never accepted"}], omitted: []},
        ],
        errors: [],
        left_out: [],
      };
      const handlers = fresh({...w.handlers, "POST /xray-configs:parse": {body: parsed}}, "POST /nodes/{id}/xray-configs", {status: 201, body: {items: []}});
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations&dialog=xrayImport`, "tehran-1");
      const dialog = page.getByRole("dialog", {name: N("xray.import.title")});
      await dialog.getByTestId("xray-import-paste").fill("vless://fixture");
      await dialog.getByRole("button", {name: N("xray.import.read"), exact: true}).click();
      await expect(dialog.getByTestId("xray-candidate-0")).toHaveAttribute("data-status", "ok");
      await expect(dialog.getByTestId("xray-candidate-1")).toHaveAttribute("data-status", "unknown");
      // A refused candidate has no way to be saved: no check box that is on, and no location fields.
      await expect(dialog.getByTestId("xray-candidate-2-rejected")).toBeVisible();
      await expect(dialog.getByTestId("candidate-2-location")).toHaveCount(0);
      // The save waits for a country, a tag and every unknown key to be accepted.
      const save = dialog.getByRole("button", {name: N("xray.import.save", {count: lang === "fa" ? "۲" : "2"})});
      await expect(save).toBeDisabled();
      for (const i of [0, 1]) await dialog.locator(`input[name="candidate-${i}-country"]`).fill("DE");
      await dialog.locator('input[name="tag-1"]').fill("berlin");
      await expect(save).toBeDisabled();
      await dialog.getByTestId("unknown-keys").getByRole("checkbox").check({force: true});
      await expect(save).toBeEnabled();
      await save.click();
      await typeFresh(page);
      await expect.poll(() => bodies(mock, "POST", `/nodes/${w.a.id}/xray-configs`).length).toBe(1);
      const body = bodies(mock, "POST", `/nodes/${w.a.id}/xray-configs`)[0] as {configs: {tag: string; accept_unknown: string[]; location: {country_code: string}}[]};
      expect(body.configs.map((c) => c.tag)).toEqual(["frankfurt-reality", "berlin"]);
      expect(body.configs[1]!.accept_unknown).toEqual(["outbounds[0].streamSettings.newThing"]);
      expect(body.configs[0]!.location.country_code).toBe("DE");
    });

    test("the editor opens through the reveal, which asks for the code first, and names the line and the column of a syntax error", async ({page, context, baseURL}) => {
      const w = world();
      const row = xrayConfigFixture(w.a.id, {tag: "de-one"});
      const handlers = fresh({...w.handlers, "GET /nodes/{id}/xray-configs": {body: {items: [row]}}}, "POST /xray-configs/{id}:reveal", {body: {config: row, fragment: FRAGMENT}});
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, `/nodes/${w.a.id}?tab=locations&dialog=xrayConfig&configId=${row.id}`, "tehran-1");
      await typeFresh(page);
      const dialog = page.getByRole("dialog", {name: N("xray.editor.titleEdit", {tag: "de-one"})});
      const json = dialog.getByTestId("xray-editor-json");
      await expect(json).toHaveValue(FRAGMENT);
      expect(bodies(mock, "POST", `/xray-configs/${row.id}:reveal`).length).toBeGreaterThan(0);
      await json.fill('{\n  "outbounds": [,]\n}');
      await expect(dialog.getByText(N("xray.editor.jsonError", {line: lang === "fa" ? "۲" : "2", column: lang === "fa" ? "۱۷" : "17"}))).toBeVisible();
      // A text that is not changed is not sent again.
      await json.fill(FRAGMENT);
      await expect(dialog.getByText(N("xray.editor.unchanged"), {exact: false})).toBeVisible();
    });

    test("the Locations page shows what the pair shares and which node lacks the rest", async ({page, context, baseURL}) => {
      const w = world();
      const pair = w.state.pairs[0]!;
      const handlers: Handlers = {
        ...w.handlers,
        "GET /locations": {
          body: {
            items: [
              xrayLocationRowFixture([w.a.id, w.b.id], {
                pairs: [{pair_id: pair.id, is_global: true, shared: true}],
                // One node reported just now and one an hour ago.
                nodes: [w.a, w.b].map((n, i) => ({node_id: n.id, configs: 1, enabled_configs: 1, available: true, pair_peer_has: true, resolver_uses_location: false, healthy: true, reported_at: new Date(Date.now() - (i === 0 ? 5_000 : 3_600_000)).toISOString()})),
              }),
              xrayLocationRowFixture([w.a.id], {location: {id: "00000000-0000-4000-8000-000000000b02", wire_id: 2, country_code: "NL", city: "Amsterdam"}, nodes: [{node_id: w.a.id, configs: 1, enabled_configs: 1, available: true, pair_peer_has: false, resolver_uses_location: false}], pairs: [{pair_id: pair.id, is_global: true, shared: false, missing_node_id: w.b.id}]}),
            ],
          },
        },
      };
      await openAdmin(context, baseURL, {handlers});
      await goto(page, "/locations", N("pages.locations.title"));
      const table = page.getByTestId("locations-table");
      await expect(table.getByTestId("location-1").locator('[data-shared="true"]')).toBeVisible();
      // p4b-proxy 14: old figures say when they were reported, and that they are old.
      await expect(table.getByTestId("location-1").locator('time[data-stale="false"]')).toHaveCount(1);
      await expect(table.getByTestId("location-1").locator('time[data-stale="true"]')).toContainText(lang === "fa" ? "قدیمی است" : "out of date");
      await expect(table.getByTestId("location-2").locator('[data-shared="false"]')).toContainText(N("xray.page.locations.missingOn", {node: "tehran-2"}));
      // An enabled exit that no report has judged reads as unknown, never as unhealthy.
      await expect(table.getByTestId("location-2")).toContainText(N("xray.locations.health.unknown"));
      await expect(table.getByTestId("location-2")).not.toContainText(N("xray.locations.health.unhealthy"));
    });

    test("the Xray page lists the refused exits and sends the fetch of a release to the Versions tab of the node", async ({page, context, baseURL}) => {
      const w = world();
      const row = xrayConfigFixture(w.a.id, {tag: "de-one"});
      const releases = xrayReleasesFixture([w.a, w.b]);
      releases.nodes[0] = {...releases.nodes[0]!, refused: [{release: "v26.11.9", config_ids: [row.id]}]};
      const handlers: Handlers = {...w.handlers, "GET /xray/releases": {body: releases}, "GET /nodes/{id}/xray-configs": {body: {items: [row]}}};
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, "/xray", N("pages.xray.title"));
      const first = page.getByTestId("xray-node-tehran-1");
      await expect(first.getByTestId("xray-refused-tehran-1")).toContainText("de-one");
      // O13b: the P4b button and its route are gone; the card points to bundles:fetch on the node page, where the fetch is asked for like any other.
      await expect(first.getByTestId("xray-fetch-tehran-1")).toHaveCount(0);
      await expect(first.getByTestId("xray-versions-tehran-1")).toHaveAttribute("href", new RegExp(`/nodes/${w.a.id}[?]tab=versions$`));
      expect(bodies(mock, "POST", `/nodes/${w.a.id}/xray:fetch`)).toHaveLength(0);
    });

    // Mutants: the command names the panel's newest release; a command is offered for a node that has downloaded nothing.
    test("p4b 7.7: the upgrade command names the release the node has downloaded, and with none there is no command", async ({page, context, baseURL}) => {
      const w = world();
      const releases = {...xrayReleasesFixture([w.a, w.b]), releases: ["v26.11.9", "v26.12.1"]};
      const bundles = [
        {items: [{kind: "xray", tag: "v26.11.9", wanted: 5, fetched: 5, fetch_state: "ready", installed: 4}], reboot_required: false},
        {items: [{kind: "xray", tag: "v26.12.1", wanted: 6, fetch_state: "fetching", installed: 4}], reboot_required: false},
      ];
      let installed = false;
      const handlers: Handlers = {...w.handlers, "GET /xray/releases": {body: releases}, "GET /nodes/{id}/bundles": (call) => ({body: installed ? {items: [{kind: "xray", tag: "v26.11.9", wanted: 5, fetched: 5, fetch_state: "ready", installed: 5}], reboot_required: false} : bundles[call.path.includes(w.a.id) ? 0 : 1]})};
      await openAdmin(context, baseURL, {handlers});
      await goto(page, "/xray", N("pages.xray.title"));
      await expect(page.getByTestId("xray-command-tehran-1")).toContainText("sudo ctrlz-node upgrade xray v26.11.9");
      await expect(page.getByTestId("xray-command-tehran-2")).toContainText(N("xray.page.xray.notFetched"));
      await expect(page.getByTestId("xray-command-tehran-2")).not.toContainText("sudo ctrlz-node");
      // Mutant: the command stays after the release it names is installed.
      installed = true;
      await page.reload();
      await expect(page.getByTestId("xray-command-tehran-1")).toContainText(N("xray.page.xray.alreadyInstalled"));
      await expect(page.getByTestId("xray-command-tehran-1")).not.toContainText("sudo ctrlz-node");
    });

    test("the Xray page says for each node whether its core runs, stopped since when, not installed, or not known", async ({page, context, baseURL}) => {
      const w = world();
      const releases = xrayReleasesFixture([w.a, w.b]);
      releases.nodes[0] = {...releases.nodes[0]!, core: "stopped", core_since: "2026-12-16T08:30:00Z"};
      releases.nodes[1] = {...releases.nodes[1]!, core: "unknown"};
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "GET /xray/releases": {body: releases}}});
      await goto(page, "/xray", N("pages.xray.title"));
      const stopped = page.getByTestId("xray-core-tehran-1");
      await expect(stopped).toHaveAttribute("data-state", "stopped");
      await expect(stopped).toContainText(N("xray.page.xray.core.stopped.label"));
      const unknown = page.getByTestId("xray-core-tehran-2");
      await expect(unknown).toHaveAttribute("data-state", "unknown");
      await expect(unknown).toContainText(N("xray.page.xray.core.unknown.label"));
    });

    test("a stopped core says why: the guard is off on one node, the core ended on the other", async ({page, context, baseURL}) => {
      const w = world();
      const releases = xrayReleasesFixture([w.a, w.b]);
      // No core_since, so the lines are the ones without a date and the test needs no date format.
      releases.nodes[0] = {...releases.nodes[0]!, core: "stopped", core_reason: "guard_off"};
      releases.nodes[1] = {...releases.nodes[1]!, core: "stopped", core_reason: "crashed"};
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "GET /xray/releases": {body: releases}}});
      await goto(page, "/xray", N("pages.xray.title"));
      const guard = page.getByTestId("xray-core-tehran-1");
      await expect(guard).toHaveAttribute("data-reason", "guard_off");
      await expect(guard).toContainText(N("xray.page.xray.core.stopped.label"));
      await expect(guard).toContainText(N("xray.page.xray.core.stopped.guardOff.textNoSince"));
      const crashed = page.getByTestId("xray-core-tehran-2");
      await expect(crashed).toHaveAttribute("data-reason", "crashed");
      await expect(crashed).toContainText(N("xray.page.xray.core.stopped.crashed.textNoSince"));
    });

    test("the proxy settings are saved with a fresh code and refuse a repeated probe address before asking the route", async ({page, context, baseURL}) => {
      const w = world();
      const handlers = fresh(w.handlers, "PUT /settings/proxy", {body: {grant_width: "prefix24", probe_urls: ["http://probe-a.example.org/generate_204"]}});
      const mock = await openAdmin(context, baseURL, {handlers});
      await goto(page, "/settings", adm(lang, "pages.settings.title"));
      const card = page.getByTestId("proxy-settings");
      await card.getByRole("radio", {name: N("xray.proxy.widths.prefix24")}).check({force: true});
      await card.locator('input[name="second"]').fill("http://probe-a.example.org/generate_204");
      await card.getByRole("button", {name: N("xray.proxy.submit"), exact: true}).click();
      await expect(card.getByText(N("xray.proxy.probeRepeated"))).toBeVisible();
      expect(bodies(mock, "PUT", "/settings/proxy")).toHaveLength(0);
      await card.locator('input[name="second"]').fill("");
      await card.getByRole("button", {name: N("xray.proxy.submit"), exact: true}).click();
      await typeFresh(page);
      await expect.poll(() => bodies(mock, "PUT", "/settings/proxy").length).toBe(1);
      expect(bodies(mock, "PUT", "/settings/proxy")[0]).toMatchObject({grant_width: "prefix24"});
    });
  });
}
