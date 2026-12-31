import {nodeFixture, pairFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, bodies, gotoShell, LANGS, nodesText, openAdmin, type Lang} from "./admin-support.ts";

// p4b-proxy 8.2, 9.1 and 14.1 (package B10): the Resolver and Addresses tabs of a node, in mock mode (spec 17.1). The mock refuses what the
// route refuses (an unknown group, a location the node has not got), so the cases drive the page through the whole save.

test.beforeEach(({guard}) => allowAdminErrors(guard));

function world(over: Parameters<typeof nodeFixture>[0] = {}) {
  const a = nodeFixture({slot: 1, name: "tehran-1", ...over});
  const b = nodeFixture({slot: 2, name: "tehran-2"});
  const mock = createNodeMock({nodes: [a, b], pairs: [pairFixture(a, b)]});
  return {a, b, ...mock};
}

for (const {lang, dir} of LANGS) {
  test.describe(`admin resolver and addresses tabs, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const N = (path: string, values?: Record<string, string | number>) => nodesText(lang, path, values);
    const goto = (page: Page, path: string, title: string) => gotoShell(page, lang as Lang, path, title);

    test("the mode says what leaves the node, and a group with an upstream is saved in the order it was made", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, `/nodes/${w.a.id}?tab=resolve`, "tehran-1");
      await expect(page.getByTestId("resolve-leaves")).toHaveAttribute("data-mode", "recursive");
      await expect(page.getByTestId("resolve-leaves")).toContainText(N("node.resolve.leaves.recursive"));
      await page.getByText(N("node.resolve.mode.upstream.title"), {exact: true}).click();
      await expect(page.getByTestId("resolve-leaves")).toHaveAttribute("data-mode", "upstream");
      await expect(page.getByTestId("resolve-leaves")).toContainText(N("node.resolve.leaves.upstream"));

      // Saving an upstream mode with no upstream is refused on the page, before any request or fresh code.
      await page.getByRole("button", {name: N("node.resolve.submit")}).click();
      await expect(page.getByTestId("resolve-groups-error")).toBeVisible();
      expect(bodies(mock, "PUT", `/nodes/${w.a.id}/resolver`)).toHaveLength(0);

      await page.getByTestId("resolve-add-group").click();
      await page.locator('input[name="groups/0/upstreams/0/address"]').fill("203.0.113.9/dns-query");
      await page.getByTestId("resolve-add-upstream-0").click();
      await page.locator('input[name="groups/0/upstreams/1/address"]').fill("203.0.113.10/dns-query");
      // The second upstream goes first, by the button that does what the drag and the keyboard do.
      await page.getByRole("button", {name: N("node.resolve.order.up", {name: N("node.resolve.upstreams.rowName", {n: 2, group: "group1"})})}).click();
      await page.getByRole("button", {name: N("node.resolve.submit")}).click();
      await expect.poll(() => bodies(mock, "PUT", `/nodes/${w.a.id}/resolver`).length).toBe(1);
      const sent = bodies(mock, "PUT", `/nodes/${w.a.id}/resolver`)[0] as {mode: string; groups: {name: string; upstreams: {address: string}[]}[]};
      expect(sent.mode).toBe("upstream");
      expect(sent.groups[0]!.name).toBe("group1");
      expect(sent.groups[0]!.upstreams.map((u) => u.address)).toEqual(["203.0.113.10/dns-query", "203.0.113.9/dns-query"]);
      // The page now shows what the route answered: nothing left to save, and the rows carry the ids the route made.
      await expect(page.getByRole("button", {name: N("node.resolve.submit")})).toBeDisabled();
    });

    test("a rule needs a group, and the final default is the last rule", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, `/nodes/${w.a.id}?tab=resolve`, "tehran-1");
      await page.getByText(N("node.resolve.mode.hybrid.title"), {exact: true}).click();
      await expect(page.getByTestId("resolve-add-rule")).toBeDisabled();
      await page.getByTestId("resolve-add-group").click();
      await page.locator('input[name="groups/0/upstreams/0/address"]').fill("203.0.113.9/dns-query");
      await page.getByTestId("resolve-add-rule").click();
      await page.locator('input[name="rules/0/match_value"]').fill("example.org");
      await page.getByTestId("resolve-final").getByRole("switch").locator("xpath=ancestor::label").click();
      await page.getByRole("button", {name: N("node.resolve.submit")}).click();
      await expect.poll(() => bodies(mock, "PUT", `/nodes/${w.a.id}/resolver`).length).toBe(1);
      const sent = bodies(mock, "PUT", `/nodes/${w.a.id}/resolver`)[0] as {mode: string; rules: {group: string; final_default?: boolean; match_type?: string}[]};
      expect(sent.mode).toBe("hybrid");
      expect(sent.rules).toHaveLength(2);
      expect(sent.rules[0]).toMatchObject({match_type: "suffix", group: "group1"});
      expect(sent.rules[1]).toMatchObject({final_default: true, group: "group1"});
    });

    test("the bind addresses are edited on the Addresses tab, and what the node reported of them is said", async ({page, context, baseURL}) => {
      const w = world({dns_bind_ip: "10.0.0.5", proxy_bind_ip: "10.0.0.6", bind_error: "dns_not_local"});
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, `/nodes/${w.a.id}?tab=addresses`, "tehran-1");
      await expect(page.getByTestId("bind-error")).toHaveAttribute("data-bind-error", "dns_not_local");
      await expect(page.getByTestId("bind-error")).toContainText(N("node.bind.errors.dns_not_local"));
      const card = page.getByTestId("node-bind");
      await card.locator('input[name="dns_bind_ip"]').fill("10.0.0.15");
      await card.getByRole("button", {name: N("node.bind.submit")}).click();
      await expect.poll(() => bodies(mock, "PUT", `/nodes/${w.a.id}/bind-addresses`)).toEqual([{dns_bind_ip: "10.0.0.15", proxy_bind_ip: "10.0.0.6"}]);
      // A word that is no address is refused on the page and sends nothing.
      await card.locator('input[name="proxy_bind_ip"]').fill("not-an-address");
      await card.getByRole("button", {name: N("node.bind.submit")}).click();
      await expect(card.getByText(N("node.addresses.invalid"))).toBeVisible();
      expect(bodies(mock, "PUT", `/nodes/${w.a.id}/bind-addresses`)).toHaveLength(1);
    });

    // AD: the button that takes a draft back is "Discard changes" on every admin form, and it sends nothing.
    test("Discard changes takes the resolver and the bind address drafts back to what the node holds", async ({page, context, baseURL}) => {
      const w = world({dns_bind_ip: "10.0.0.5", proxy_bind_ip: "10.0.0.6"});
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      const discard = adm(lang, "settings.discard");
      await goto(page, `/nodes/${w.a.id}?tab=resolve`, "tehran-1");
      await expect(page.getByRole("button", {name: discard})).toBeDisabled();
      await page.getByText(N("node.resolve.mode.upstream.title"), {exact: true}).click();
      await expect(page.getByTestId("resolve-leaves")).toHaveAttribute("data-mode", "upstream");
      await page.getByRole("button", {name: discard}).click();
      await expect(page.getByTestId("resolve-leaves")).toHaveAttribute("data-mode", "recursive");
      await expect(page.getByRole("button", {name: discard})).toBeDisabled();

      await goto(page, `/nodes/${w.a.id}?tab=addresses`, "tehran-1");
      const card = page.getByTestId("node-bind");
      await card.locator('input[name="dns_bind_ip"]').fill("10.0.0.99");
      await card.getByRole("button", {name: discard}).click();
      await expect(card.locator('input[name="dns_bind_ip"]')).toHaveValue("10.0.0.5");
      expect(bodies(mock, "PUT", `/nodes/${w.a.id}/resolver`)).toHaveLength(0);
      expect(bodies(mock, "PUT", `/nodes/${w.a.id}/bind-addresses`)).toHaveLength(0);
    });
  });
}
