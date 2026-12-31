import {nodeFixture, pairFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import {xrayConfigFixture} from "@ctrlz/api-client/testing/xrayFixtures.ts";
import type {Locator, Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, bodies, commonText, gotoShell, LANGS, nodesText, openAdmin, typeCode, type Lang} from "./admin-support.ts";

// p4b-proxy 13.1, finding T404-loc-1: a change of the global pair that takes locations away says which and for how many profiles of how many
// accounts, offers to copy the exits to the joining node first, and sends nothing until the admin agrees. In mock mode; the server's own
// judgement is proved by the route and store tests of the API.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const CODE = "123456";
const DE = {id: "00000000-0000-4000-8000-000000000a01", wire_id: 1, country_code: "DE", city: "Frankfurt"};

/** The global pair shares Frankfurt; the node that is free has no exit yet. */
function world() {
  const a = nodeFixture({slot: 1, name: "tehran-1"});
  const b = nodeFixture({slot: 2, name: "tehran-2"});
  const c = nodeFixture({slot: 3, name: "shiraz-1"});
  const d = nodeFixture({slot: 4, name: "tabriz-1"});
  const configs = [xrayConfigFixture(a.id, {tag: "de-a", location: DE}), xrayConfigFixture(b.id, {tag: "de-b", location: DE})];
  const mock = createNodeMock({nodes: [a, b, c, d], pairs: [pairFixture(a, b)], xrayConfigs: configs, lossUse: {profiles: 7, accounts: 3}, freshRequired: true});
  return {a, b, c, d, ...mock};
}

for (const {lang, dir} of LANGS) {
  test.describe(`admin pair loss, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const N = (path: string, values?: Record<string, string | number>) => nodesText(lang, path, values);
    const goto = (page: Page) => gotoShell(page, lang as Lang, "/pair", N("pages.pair.title"));
    const typeFresh = async (page: Page) => {
      await expect(page.getByRole("dialog", {name: adm(lang, "fresh.title")})).toBeVisible();
      await typeCode(page, "totp_code", CODE);
    };
    const choose = async (dialog: Locator, label: string, name: string) => {
      await dialog.getByRole("button", {name: label}).click();
      await dialog.page().getByRole("option", {name: new RegExp(`^${name}`)}).click();
      await expect(dialog.page().getByRole("listbox")).toHaveCount(0);
    };
    const editGlobal = async (page: Page, id: string) => {
      await page.getByTestId(`pair-edit-${id}`).click();
      const dialog = page.getByRole("dialog", {name: N("pair.form.editTitle")});
      await expect(dialog).toBeVisible();
      return dialog;
    };

    test("a new node in the global pair is warned about, and nothing is sent until the loss is agreed", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      const id = w.state.pairs[0]!.id;
      const dialog = await editGlobal(page, id);
      await expect(dialog.getByTestId("pair-copy-first")).toHaveText(N("pair.form.copyFirst"));
      await choose(dialog, N("pair.form.fallback"), "shiraz-1");
      const warning = dialog.getByTestId("pair-loss");
      await expect(warning.locator(`[data-lost="${DE.id}"]`)).toContainText("Frankfurt");
      await expect(warning.getByTestId("pair-loss-use")).toContainText(lang === "fa" ? "۷" : "7 profiles");
      await expect(warning.getByTestId("pair-loss-use")).toContainText(lang === "fa" ? "۳" : "3 accounts");
      const save = dialog.getByRole("button", {name: N("pair.form.submitEdit")});
      await expect(save).toBeDisabled();
      expect(bodies(mock, "PUT", `/pairs/${id}`)).toEqual([]);
      await warning.getByRole("checkbox", {name: N("pair.loss.agree")}).locator("xpath=ancestor::label").click();
      await save.click();
      await typeFresh(page);
      const want = {primary_node_id: w.a.id, fallback_node_id: w.c.id, confirm_lost_locations: [DE.id]};
      await expect.poll(() => bodies(mock, "PUT", `/pairs/${id}`)).toEqual([want, want]);
      await expect(dialog).toHaveCount(0);
    });

    test("the exits are copied from the warning, the warning goes, and the change is sent with no confirmation", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      const id = w.state.pairs[0]!.id;
      const dialog = await editGlobal(page, id);
      await choose(dialog, N("pair.form.fallback"), "shiraz-1");
      await dialog.getByTestId(`pair-loss-copy-${w.c.id}`).click();
      await typeFresh(page);
      await expect.poll(() => w.state.xrayConfigs.filter((c) => c.node_id === w.c.id).length).toBe(1);
      const sent = bodies(mock, "POST", `/nodes/${w.a.id}/xray-configs:copy`);
      expect(sent.at(-1)).toEqual({to_node_id: w.c.id, ids: [w.state.xrayConfigs[0]!.id]});
      await expect(dialog.getByTestId("pair-loss")).toHaveCount(0);
      await dialog.getByRole("button", {name: N("pair.form.submitEdit")}).click();
      await expect.poll(() => bodies(mock, "PUT", `/pairs/${id}`)).toEqual([{primary_node_id: w.a.id, fallback_node_id: w.c.id}]);
    });

    test("a switch of the global pair to a pair with no exits asks for the same agreement", async ({page, context, baseURL}) => {
      const w = world();
      const other = pairFixture(w.c, w.d, {is_global: false});
      w.state.pairs.push(other);
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await page.getByTestId(`pair-global-${other.id}`).click();
      const dialog = page.getByRole("alertdialog");
      await expect(dialog.getByTestId("pair-loss")).toBeVisible();
      await expect(dialog.getByTestId("pair-switch-confirm")).toBeDisabled();
      expect(bodies(mock, "PUT", "/settings/global-pair")).toEqual([]);
      const box = dialog.getByRole("checkbox", {name: N("pair.loss.agree")});
      // A tick does not outlive the dialog it was given in: cancelled and opened again, the switch asks again.
      await box.locator("xpath=ancestor::label").click();
      await expect(dialog.getByTestId("pair-switch-confirm")).toBeEnabled();
      await dialog.getByRole("button", {name: commonText(lang, "cancel"), exact: true}).click();
      await expect(dialog).toHaveCount(0);
      await page.getByTestId(`pair-global-${other.id}`).click();
      await expect(dialog.getByTestId("pair-loss")).toBeVisible();
      await expect(box).not.toBeChecked();
      await expect(dialog.getByTestId("pair-switch-confirm")).toBeDisabled();
      await box.locator("xpath=ancestor::label").click();
      await dialog.getByTestId("pair-switch-confirm").click();
      await typeFresh(page);
      const want = {pair_id: other.id, confirm_lost_locations: [DE.id]};
      await expect.poll(() => bodies(mock, "PUT", "/settings/global-pair")).toEqual([want, want]);
      await expect(dialog).toHaveCount(0);
    });
  });
}
