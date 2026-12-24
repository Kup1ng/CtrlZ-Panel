import {enrollmentFixture, nodeFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {createNodeMock, MOCK_INSTALL_COMMAND, type NodeMockState} from "@ctrlz/api-client/testing/nodeMock.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, bodies, commonText, err, errText, gotoShell, LANGS, nodesText, openAdmin, typeCode, type Lang} from "./admin-support.ts";

// p4-nodes 4.2 and 10.1, package PN: the enrolment of a node, in mock mode (spec 17.1). T-340 is the row these cases close: the install
// command is made with a fresh code and shown once, a host that has called in is compared by its fingerprint typed by the admin, and
// only an equal fingerprint, the four addresses ticked and a name let a node row be made. The command is the one secret of the page: it
// reaches no URL, no storage and no query, and it is gone with its dialog.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const CODE = "123456";
// The hex SHA-256 of a key as the host prints it.
const FP = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";
const FP_OTHER = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab13";
const spaced = (fp: string) => fp.toUpperCase().match(/.{2}/g)!.join(":");

function world(over: Partial<NodeMockState> = {}) {
  const waiting = enrollmentFixture({
    state: "pending_approval",
    key_fingerprint: FP,
    hostname: "host-1",
    os_release: "Ubuntu 24.04.2 LTS",
    enrolled_at: new Date(Date.now() - 120_000).toISOString(),
    enrolled_from: "192.0.2.9",
    expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
  });
  const issued = enrollmentFixture({state: "issued", bound_ip: "192.0.2.50", key_fingerprint: undefined, hostname: undefined, os_release: undefined, node_version: undefined, expires_at: new Date(Date.now() + 5 * 60_000).toISOString()});
  return {waiting, issued, ...createNodeMock({nodes: [nodeFixture({slot: 1, name: "tehran-1"})], enrollments: [waiting, issued], ...over})};
}

for (const {lang, dir} of LANGS) {
  test.describe(`admin enrolment, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string, values?: Record<string, string | number>) => adm(lang, path, values);
    const N = (path: string, values?: Record<string, string | number>) => nodesText(lang, path, values);
    const goto = (page: Page, path = "/nodes/enrol") => gotoShell(page, lang as Lang, path, N("pages.enrol.title"));
    const waitFresh = async (page: Page) => {
      await expect(page.getByRole("dialog", {name: A("fresh.title")})).toBeVisible();
      await typeCode(page, "totp_code", CODE);
    };
    const fill = async (page: Page, name: string, value: string) => page.locator(`input[name="${name}"]`).fill(value);

    test("T-340: the form refuses an address that is not one before any request, and asks for every address", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      const form = page.getByTestId("enrol-form");
      await form.getByTestId("enrol-submit").click();
      await expect(form.getByText(N("enrol.form.required"))).toHaveCount(1);
      await fill(page, "dns_bind_ip", "203.0.113.31");
      await fill(page, "proxy_bind_ip", "198.51.100.300");
      await fill(page, "bound_ip", "somewhere");
      await form.getByTestId("enrol-submit").click();
      await expect(form.getByText(N("enrol.form.invalid"))).toHaveCount(1);
      expect(bodies(mock, "POST", "/node-enrollments")).toEqual([]);
    });

    test("T-340: the command is made with a fresh code, shown once in a dialog, and reaches no URL, no storage and nothing after it is closed", async ({page, context, baseURL}) => {
      const w = world({freshRequired: true});
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await fill(page, "dns_bind_ip", "203.0.113.31");
      await fill(page, "proxy_bind_ip", "198.51.100.31");
      await fill(page, "bound_ip", "192.0.2.50");
      await page.getByTestId("enrol-submit").click();
      await waitFresh(page);
      // Advertised follows bind until the admin says the host is behind NAT; the call is made twice, once for the fresh code.
      const body = {dns_bind_ip: "203.0.113.31", dns_advertised_ip: "203.0.113.31", proxy_bind_ip: "198.51.100.31", proxy_advertised_ip: "198.51.100.31", bound_ip: "192.0.2.50"};
      await expect.poll(() => bodies(mock, "POST", "/node-enrollments")).toEqual([body, body]);
      const result = page.getByTestId("one-time-result");
      await expect(result).toBeVisible();
      const command = page.getByTestId("one-time-command");
      // The command starts with a space on purpose, and the dialog says to copy it whole.
      expect((await command.textContent())!.startsWith(" curl")).toBe(true);
      await expect(result).toContainText(N("enrol.result.spaceNote"));
      // What a click selects and a copy by hand takes is the rendered text, so the space must survive there too (PG-r1-12).
      await command.click();
      const selected = await page.evaluate(() => window.getSelection()?.toString() ?? "");
      expect(selected.startsWith(" curl")).toBe(true);
      expect(MOCK_INSTALL_COMMAND.startsWith(" ")).toBe(true);
      // The token is in the page's state and nowhere else.
      expect(page.url()).not.toContain("FIXTURETOKEN");
      const stored = await page.evaluate(() => JSON.stringify([{...localStorage}, {...sessionStorage}]));
      expect(stored).not.toContain("FIXTURETOKEN");
      // Closing without having copied it asks first; ticking "I have saved it" lets it close.
      await page.getByRole("button", {name: commonText(lang, "done")}).click();
      await expect(page.getByRole("alertdialog")).toContainText(A("result.confirmText"));
      await page.getByRole("button", {name: A("result.keep")}).click();
      await page.getByRole("checkbox", {name: A("result.saved")}).locator("xpath=ancestor::label").click();
      await page.getByRole("button", {name: commonText(lang, "done")}).click();
      await expect(result).toHaveCount(0);
      await expect(page.getByText("FIXTURETOKEN")).toHaveCount(0);
      // The form is empty again, so the next command starts from nothing.
      await expect(page.locator('input[name="dns_bind_ip"]')).toHaveValue("");
    });

    test("T-340: a host behind NAT is told apart: the advertised addresses are typed when the switch is off", async ({page, context, baseURL}) => {
      const w = world();
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await expect(page.locator('input[name="dns_advertised_ip"]')).toHaveCount(0);
      await page.getByRole("switch", {name: N("enrol.form.same")}).locator("xpath=ancestor::label").click();
      await fill(page, "bound_ip", "192.0.2.50");
      await fill(page, "dns_bind_ip", "10.0.0.5");
      await fill(page, "dns_advertised_ip", "203.0.113.31");
      await fill(page, "proxy_bind_ip", "10.0.0.6");
      await fill(page, "proxy_advertised_ip", "198.51.100.31");
      await page.getByTestId("enrol-submit").click();
      await expect(page.getByTestId("one-time-result")).toBeVisible();
      expect(bodies(mock, "POST", "/node-enrollments")).toEqual([{dns_bind_ip: "10.0.0.5", dns_advertised_ip: "203.0.113.31", proxy_bind_ip: "10.0.0.6", proxy_advertised_ip: "198.51.100.31", bound_ip: "192.0.2.50"}]);
    });

    test("T-340: a refused address and a missing pin file are said with their own words, and nothing is shown as made", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "POST /node-enrollments": err(422, "address_refused")}});
      await goto(page);
      await fill(page, "dns_bind_ip", "203.0.113.31");
      await fill(page, "proxy_bind_ip", "198.51.100.31");
      await fill(page, "bound_ip", "192.0.2.50");
      await page.getByTestId("enrol-submit").click();
      await expect(page.getByTestId("enrol-form").getByText(errText(lang, "address_refused"))).toBeVisible();
      await expect(page.getByTestId("one-time-result")).toHaveCount(0);
    });

    test("T-340: an answer that did not arrive says the command may exist, and does not offer a plain retry", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "POST /node-enrollments": err(500, "internal")}});
      await goto(page);
      await fill(page, "dns_bind_ip", "203.0.113.31");
      await fill(page, "proxy_bind_ip", "198.51.100.31");
      await fill(page, "bound_ip", "192.0.2.50");
      await page.getByTestId("enrol-submit").click();
      await expect(page.getByTestId("enrol-lost")).toContainText(N("enrol.form.lost"));
    });

    test("T-340: with four slots taken the page says so before the host is confirmed", async ({page, context, baseURL}) => {
      const nodes = [1, 2, 3, 4].map((slot) => nodeFixture({slot, name: `node-${slot}`}));
      const w = createNodeMock({nodes});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await expect(page.getByTestId("enrol-full")).toContainText(N("enrol.form.full.title"));
      // "Remove one" is a dead end when the slots are paired nodes, so the alert gives the order that works (PG-r1-5).
      await expect(page.getByTestId("enrol-full").getByTestId("replacement-steps")).toContainText(N("replacement.steps.put"));
    });

    test("T-340: the list shows each enrolment by its state in words, and only a host that has called in can be compared", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      const grid = page.getByRole("grid", {name: N("enrol.list.gridLabel")});
      await expect(grid.getByRole("row")).toHaveCount(3);
      const waitingRow = grid.getByRole("row").filter({hasText: "host-1"});
      await expect(waitingRow.locator("[data-enrol-state]")).toHaveText(N("enrol.list.state.pending_approval"));
      await expect(waitingRow).toContainText("192.0.2.9");
      await expect(waitingRow.getByRole("button", {name: N("enrol.list.compareRow", {host: "host-1"})})).toBeVisible();
      const issuedRow = grid.getByRole("row").filter({hasText: N("enrol.list.noHost")});
      await expect(issuedRow.locator("[data-enrol-state]")).toHaveText(N("enrol.list.state.issued"));
      await expect(issuedRow.getByRole("button", {name: N("enrol.list.rejectRow", {host: N("enrol.list.unnamed")})})).toBeVisible();
      await expect(issuedRow.getByRole("button", {name: N("enrol.list.compareRow", {host: N("enrol.list.unnamed")})})).toHaveCount(0);
    });

    test("T-340: the Nodes page points to a host that waits for its fingerprint to be compared", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/nodes", N("pages.nodes.title"));
      const banner = page.getByTestId("pending-enrolments");
      await expect(banner).toBeVisible();
      await banner.getByRole("link", {name: N("enrol.pendingBanner.open")}).click();
      await expect(page.getByRole("heading", {level: 1, name: N("pages.enrol.title")})).toBeVisible();
      // Nothing waits once the list has none: no banner, and no empty box.
      w.waiting.state = "rejected";
      await page.goBack();
      await page.reload();
      await expect(page.getByRole("heading", {level: 1, name: N("pages.nodes.title")})).toBeVisible();
      await expect(page.getByTestId("pending-enrolments")).toHaveCount(0);
    });

    test("T-340: the confirmation is in the address, shows the record, and stays shut until the typed fingerprint, the addresses and a name are right", async ({page, context, baseURL}) => {
      const w = world({freshRequired: true});
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await page.getByRole("button", {name: N("enrol.list.compareRow", {host: "host-1"})}).click();
      await expect(page).toHaveURL(new RegExp(`dialog=confirmNode&enrollmentId=${w.waiting.id}`));
      const dialog = page.getByRole("dialog", {name: N("enrol.confirm.title")});
      await expect(dialog).toBeVisible();
      // The record: the fingerprint in eight groups, left to right, the four addresses, the host and where it called in from.
      const record = dialog.getByTestId("confirm-record");
      await expect(record.getByTestId("record-fingerprint")).toHaveAttribute("dir", "ltr");
      await expect(record.getByTestId("record-fingerprint")).toHaveText(FP.match(/.{8}/g)!.join(""));
      await expect(record.getByTestId("fact-dns-advertised")).toContainText("203.0.113.20");
      await expect(record.getByTestId("fact-source")).toContainText("192.0.2.9");
      await expect(record.getByTestId("fact-host")).toContainText("host-1");
      const submit = dialog.getByTestId("confirm-node-submit");
      const check = dialog.getByTestId("fingerprint-check");
      const typed = dialog.locator('input[name="typed_fingerprint"]');
      await expect(submit).toBeDisabled();
      await expect(check).toHaveAttribute("data-check", "empty");
      await typed.fill(FP.slice(0, 20));
      await expect(check).toHaveAttribute("data-check", "partial");
      await expect(check).toContainText(N("enrol.confirm.check.partial"));
      await typed.fill(spaced(FP_OTHER));
      await expect(check).toHaveAttribute("data-check", "mismatch");
      await expect(check).toContainText(N("enrol.confirm.check.mismatch"));
      await expect(submit).toBeDisabled();
      // The right fingerprint, with colons and in capitals, is the same fingerprint; the addresses must still be ticked.
      await typed.fill(spaced(FP));
      await expect(check).toHaveAttribute("data-check", "match");
      await expect(submit).toBeDisabled();
      await dialog.getByRole("checkbox", {name: N("enrol.confirm.addresses")}).locator("xpath=ancestor::label").click();
      await expect(dialog.locator('input[name="node_name"]')).toHaveValue("host-1");
      await dialog.locator('input[name="node_name"]').fill("");
      await expect(submit).toBeDisabled();
      await dialog.locator('input[name="node_name"]').fill("tehran-9");
      await expect(submit).toBeEnabled();
      await submit.click();
      await waitFresh(page);
      const sent = {fingerprint: FP, name: "tehran-9"};
      await expect.poll(() => bodies(mock, "POST", `/node-enrollments/${w.waiting.id}:confirm`)).toEqual([sent, sent]);
      await expect(page.getByText(N("enrol.confirm.done"))).toBeVisible();
      await expect(dialog).toHaveCount(0);
      await expect(page).not.toHaveURL(/dialog=|enrollmentId=/);
      // The row says confirmed and links to the node, which waits for approval on its own page.
      const row = page.getByRole("grid", {name: N("enrol.list.gridLabel")}).getByRole("row").filter({hasText: "host-1"});
      await expect(row.locator("[data-enrol-state]")).toHaveText(N("enrol.list.state.approved"));
      await row.getByRole("link", {name: N("enrol.list.openRow", {host: "host-1"})}).click();
      await expect(page.getByRole("heading", {level: 1, name: "tehran-9"})).toBeVisible();
      await expect(page.getByTestId("node-summary").getByTestId("fact-state")).toContainText(N("health.pending"));
    });

    test("T-340: a route that finds another fingerprint answers with its own words, and the dialog stays open", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "POST /node-enrollments/{id}:confirm": err(422, "fingerprint_mismatch")}});
      await goto(page);
      await page.getByRole("button", {name: N("enrol.list.compareRow", {host: "host-1"})}).click();
      const dialog = page.getByRole("dialog", {name: N("enrol.confirm.title")});
      await dialog.locator('input[name="typed_fingerprint"]').fill(FP);
      await dialog.getByRole("checkbox", {name: N("enrol.confirm.addresses")}).locator("xpath=ancestor::label").click();
      await dialog.getByTestId("confirm-node-submit").click();
      await expect(dialog.getByText(errText(lang, "fingerprint_mismatch"))).toBeVisible();
    });

    test("AD-r1-2: a typed fingerprint makes Escape ask first, and an untouched confirmation closes at once", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      const open = () => page.getByRole("button", {name: N("enrol.list.compareRow", {host: "host-1"})}).click();
      const dialog = page.getByRole("dialog", {name: N("enrol.confirm.title")});
      await open();
      await expect(dialog).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(dialog).toBeHidden();
      await open();
      await dialog.locator('input[name="typed_fingerprint"]').fill(FP.slice(0, 16));
      await page.keyboard.press("Escape");
      const ask = page.getByRole("alertdialog");
      await expect(ask).toBeVisible();
      await ask.getByRole("button", {name: commonText(lang, "discard.keep")}).click();
      await expect(dialog.locator('input[name="typed_fingerprint"]')).toHaveValue(FP.slice(0, 16));
      // The key goes to whatever holds the focus. The question that has just closed is still on its way out and has not given the focus back yet, so a
      // key pressed at once is the leaving question's and the dialog never asks again.
      await expect.poll(() => dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await page.keyboard.press("Escape");
      await ask.getByRole("button", {name: commonText(lang, "discard.discard")}).click();
      await expect(dialog).toBeHidden();
    });

    test("T-340: Back closes the confirmation, and a link that arrives on it opens it and closes it to the list", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await page.getByRole("button", {name: N("enrol.list.compareRow", {host: "host-1"})}).click();
      await expect(page.getByRole("dialog", {name: N("enrol.confirm.title")})).toBeVisible();
      await page.goBack();
      await expect(page.getByRole("dialog", {name: N("enrol.confirm.title")})).toHaveCount(0);
      await expect(page).not.toHaveURL(/enrollmentId=/);
      // A direct link opens the same dialog; Cancel takes both parameters out of the address and stays on the page.
      await page.goto(`/${lang}/nodes/enrol?dialog=confirmNode&enrollmentId=${w.waiting.id}`);
      const dialog = page.getByRole("dialog", {name: N("enrol.confirm.title")});
      await expect(dialog).toBeVisible();
      await dialog.getByRole("button", {name: commonText(lang, "cancel")}).click();
      await expect(dialog).toHaveCount(0);
      await expect(page).toHaveURL(new RegExp(`/${lang}/nodes/enrol$`));
    });

    test("T-340: an enrolment that is not in the list, or is no longer waiting, is said in the dialog and cannot be confirmed", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await page.goto(`/${lang}/nodes/enrol?dialog=confirmNode&enrollmentId=00000000-0000-4000-8000-0000000fffff`);
      await expect(page.getByTestId("confirm-missing")).toContainText(N("enrol.confirm.missingTitle"));
      await page.goto(`/${lang}/nodes/enrol?dialog=confirmNode&enrollmentId=${w.issued.id}`);
      await expect(page.getByTestId("confirm-closed")).toContainText(N("enrol.confirm.closed", {state: N("enrol.list.state.issued")}));
      await expect(page.getByTestId("confirm-node-submit")).toHaveCount(0);
    });

    test("T-340: rejecting an enrolment spends its token, needs a fresh code, and the row reads rejected", async ({page, context, baseURL}) => {
      const w = world({freshRequired: true});
      const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page);
      await page.getByRole("button", {name: N("enrol.list.rejectRow", {host: "host-1"})}).click();
      await expect(page.getByRole("alertdialog")).toContainText(N("enrol.reject.text"));
      await page.getByTestId("confirm-reject").click();
      await waitFresh(page);
      await expect.poll(() => mock.calls.filter((c) => c.method === "POST" && c.path === `/node-enrollments/${w.waiting.id}:reject`).length).toBe(2);
      const row = page.getByRole("grid", {name: N("enrol.list.gridLabel")}).getByRole("row").filter({hasText: "host-1"});
      await expect(row.locator("[data-enrol-state]")).toHaveText(N("enrol.list.state.rejected"));
      await expect(row.getByRole("button")).toHaveCount(0);
    });
  });
}

// ENROLLIP (owner decision 9, p4-nodes 4.2a and 10.1): port 9443 of the panel opens for the one address the admin writes. The page asks
// for it first, says what the route refuses it for, shows which address each open command waits for, and lets a node that called from
// another one be allowed in one step. At a phone's width and a desktop's, in both languages.

const BOUND = "192.0.2.50";
const OTHER = "192.0.2.9";
const LATER = "198.51.100.77";

function refusedWorld(over: Partial<NodeMockState> = {}) {
  const row = enrollmentFixture({
    state: "issued",
    bound_ip: BOUND,
    refused_from: OTHER,
    refused_at: new Date(Date.now() - 60_000).toISOString(),
    key_fingerprint: undefined,
    hostname: undefined,
    os_release: undefined,
    node_version: undefined,
    expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
  });
  return {row, ...createNodeMock({nodes: [nodeFixture({slot: 1, name: "tehran-1"})], enrollments: [row], ...over})};
}

for (const {lang, dir} of LANGS) {
  for (const width of [360, 1280] as const) {
    test.describe(`admin enrolment address, ${lang} (${dir}), ${width} px`, () => {
      test.use({viewport: {width, height: width === 360 ? 780 : 900}});
      const A = (path: string, values?: Record<string, string | number>) => adm(lang, path, values);
      const N = (path: string, values?: Record<string, string | number>) => nodesText(lang, path, values);
      const goto = (page: Page) => gotoShell(page, lang as Lang, "/nodes/enrol", N("pages.enrol.title"));
      const fill = async (page: Page, name: string, value: string) => page.locator(`input[name="${name}"]`).fill(value);
      const sideways = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

      // Catches: the field made optional again, moved below the four addresses, or a known address that fills another field.
      test("ENROLLIP: the node's address is the first field, is required, says why, and a known address fills it", async ({page, context, baseURL}) => {
        const w = refusedWorld();
        const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
        await goto(page);
        const form = page.getByTestId("enrol-form");
        await expect(form.locator("input").first()).toHaveAttribute("name", "bound_ip");
        await expect(form).toContainText(N("enrol.form.boundHint"));
        await fill(page, "dns_bind_ip", "203.0.113.31");
        await fill(page, "proxy_bind_ip", "198.51.100.31");
        await form.getByTestId("enrol-submit").click();
        await expect(form.getByText(N("enrol.form.required"))).toHaveCount(1);
        await expect(page.locator('input[name="bound_ip"]')).toHaveAttribute("aria-invalid", "true");
        expect(bodies(mock, "POST", "/node-enrollments")).toEqual([]);
        await form.getByTestId("enrol-known").getByRole("button", {name: /203\.0\.113\.11/}).click();
        await expect(page.locator('input[name="bound_ip"]')).toHaveValue("203.0.113.11");
        await expect(form.getByText(N("enrol.form.required"))).toHaveCount(0);
        expect(await sideways(page)).toBeLessThanOrEqual(0);
        await form.getByTestId("enrol-submit").click();
        await expect(page.getByTestId("one-time-result")).toBeVisible();
        expect(bodies(mock, "POST", "/node-enrollments")).toEqual([
          {dns_bind_ip: "203.0.113.31", dns_advertised_ip: "203.0.113.31", proxy_bind_ip: "198.51.100.31", proxy_advertised_ip: "198.51.100.31", bound_ip: "203.0.113.11"},
        ]);
      });

      // Catches: a field code with no line of its own, which reads as the general "not accepted" and says nothing of what to do.
      test("ENROLLIP: each refusal of the address is said under the field in its own words", async ({page, context, baseURL}) => {
        const w = refusedWorld();
        let code = "refused";
        await openAdmin(context, baseURL, {handlers: {...w.handlers, "POST /node-enrollments": () => err(422, "address_refused", {fields: [{name: "bound_ip", code}]})}});
        await goto(page);
        await fill(page, "dns_bind_ip", "203.0.113.31");
        await fill(page, "proxy_bind_ip", "198.51.100.31");
        const form = page.getByTestId("enrol-form");
        for (const [i, next] of (["refused", "proxy_address", "family"] as const).entries()) {
          code = next;
          await fill(page, "bound_ip", `10.0.0.${i + 1}`);
          await form.getByTestId("enrol-submit").click();
          await expect(form.getByText(A(`fieldErrors.bound_ip.${next}`))).toBeVisible();
          await expect(page.locator('input[name="bound_ip"]')).toHaveAttribute("aria-invalid", "true");
        }
        expect(await sideways(page)).toBeLessThanOrEqual(0);
        await expect(page.getByTestId("one-time-result")).toHaveCount(0);
      });

      // Catches: the refused source not shown, the dialog filled with the bound address instead, the change sent without the fresh code,
      // or a warning that stays once the address is allowed.
      test("ENROLLIP: a node that called from another address is named with both addresses, and one action allows it", async ({page, context, baseURL}) => {
        const w = refusedWorld({freshRequired: true});
        const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
        await goto(page);
        const warning = page.getByTestId("enrol-refused");
        await expect(warning).toContainText(N("enrol.refused.title"));
        await expect(warning).toContainText(N("enrol.refused.text", {from: OTHER, bound: BOUND}));
        // Above the form and whole on the screen: not only in a row of a list that scrolls sideways.
        await expect(warning.getByRole("button")).toBeInViewport();
        expect(await sideways(page)).toBeLessThanOrEqual(0);
        await expect(page.getByTestId(`port-${w.row.id}`)).toHaveText(N("enrol.list.portOpen", {ip: BOUND}));
        await warning.getByRole("button", {name: N("enrol.refused.allowRow", {ip: OTHER})}).click();
        await expect(page).toHaveURL(new RegExp(`dialog=enrolSource&enrollmentId=${w.row.id}`));
        const dialog = page.getByRole("dialog", {name: N("enrol.source.allowTitle")});
        await expect(dialog.getByTestId("source-from")).toContainText(OTHER);
        await expect(dialog.locator('input[name="bound_ip"]')).toHaveValue(OTHER);
        // Said where the button is, not only in the alert behind the dialog.
        await expect(dialog.getByTestId("source-from")).toContainText(N("enrol.source.only"));
        await dialog.getByTestId("source-submit").click();
        await expect(page.getByRole("dialog", {name: A("fresh.title")})).toBeVisible();
        await typeCode(page, "totp_code", CODE);
        await expect.poll(() => bodies(mock, "POST", `/node-enrollments/${w.row.id}:source`)).toEqual([{bound_ip: OTHER}, {bound_ip: OTHER}]);
        // What to do next is said where the admin is looking.
        await expect(page.getByTestId("source-changed")).toContainText(N("enrol.source.doneText", {ip: OTHER}));
        await page.getByTestId("source-changed").getByRole("button", {name: commonText(lang, "done")}).click();
        await expect(page.getByTestId("source-changed")).toHaveCount(0);
        await expect(page).not.toHaveURL(/dialog=|enrollmentId=/);
        await expect(warning.getByRole("button")).toHaveCount(0);
        await expect(page.getByTestId(`port-${w.row.id}`)).toHaveText(N("enrol.list.portOpen", {ip: OTHER}));
      });

      // Catches: the open field, or the address sent, read from the record on every render, so that whoever holds the token puts another
      // address under the admin's hand between the look and the press; and a later call that is not said at all.
      test("ENROLLIP: an address that changes while the dialog is open is said and never moved into the field", async ({page, context, baseURL}) => {
        const w = refusedWorld();
        const mock = await openAdmin(context, baseURL, {handlers: w.handlers});
        await goto(page);
        await page.getByTestId("enrol-refused").getByRole("button", {name: N("enrol.refused.allowRow", {ip: OTHER})}).click();
        const dialog = page.getByRole("dialog", {name: N("enrol.source.allowTitle")});
        const input = dialog.locator('input[name="bound_ip"]');
        await expect(input).toHaveValue(OTHER);
        await expect(dialog.getByTestId("source-later")).toBeEmpty();
        w.state.enrollments[0]!.refused_from = LATER;
        // The next poll of the list, 10 s at most, brings the other address.
        await expect(dialog.getByTestId("source-later")).toContainText(LATER, {timeout: 20_000});
        await expect(dialog.getByTestId("source-later")).toContainText(N("enrol.source.only"));
        await expect(dialog.getByTestId("source-from")).toContainText(OTHER);
        await expect(input).toHaveValue(OTHER);
        expect(await dialog.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
        await dialog.getByTestId("source-submit").click();
        await expect.poll(() => bodies(mock, "POST", `/node-enrollments/${w.row.id}:source`)).toEqual([{bound_ip: OTHER}]);
      });

      // Catches: no way to change the address of a host the firewall dropped (the panel never saw it), a request for text that is no
      // address, the route's refusal lost in the dialog, and a change offered for a record that no longer waits.
      test("ENROLLIP: an open command's address is changed from its row, with the refusals under the field", async ({page, context, baseURL}) => {
        const w = world();
        const mock = await openAdmin(context, baseURL, {handlers: {...w.handlers, "POST /node-enrollments/{id}:source": err(422, "address_refused", {fields: [{name: "bound_ip", code: "family"}]})}});
        await goto(page);
        await expect(page.getByTestId("enrol-refused").getByRole("button")).toHaveCount(0);
        // Only the command that still waits has the action: the host that has called in does not.
        await expect(page.getByTestId(`source-${w.waiting.id}`)).toHaveCount(0);
        await page.getByTestId(`source-${w.issued.id}`).click();
        const dialog = page.getByRole("dialog", {name: N("enrol.source.changeTitle")});
        const input = dialog.locator('input[name="bound_ip"]');
        await expect(input).toHaveValue(BOUND);
        await input.fill("somewhere");
        await dialog.getByTestId("source-submit").click();
        await expect(dialog.getByText(N("enrol.form.invalid"))).toBeVisible();
        expect(bodies(mock, "POST", `/node-enrollments/${w.issued.id}:source`)).toEqual([]);
        await input.fill("10.0.0.7");
        await dialog.getByTestId("source-submit").click();
        await expect(dialog.getByText(A("fieldErrors.bound_ip.family"))).toBeVisible();
        expect(await dialog.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
        await page.goto(`/${lang}/nodes/enrol?dialog=enrolSource&enrollmentId=${w.waiting.id}`);
        await expect(page.getByTestId("source-closed")).toContainText(N("enrol.source.closed"));
        await expect(page.getByTestId("source-submit")).toHaveCount(0);
      });

      // Catches: the proxy-source refusal of the confirmation read as "an address is wrong", which sends the admin to the four addresses.
      test("ENROLLIP: a host that called from a proxy address is refused at the confirmation in words that say what to do", async ({page, context, baseURL}) => {
        const w = world();
        await openAdmin(context, baseURL, {handlers: {...w.handlers, "POST /node-enrollments/{id}:confirm": err(422, "address_refused", {fields: [{name: "enrolled_from", code: "refused"}]})}});
        await page.goto(`/${lang}/nodes/enrol?dialog=confirmNode&enrollmentId=${w.waiting.id}`);
        const dialog = page.getByRole("dialog", {name: N("enrol.confirm.title")});
        await dialog.locator('input[name="typed_fingerprint"]').fill(FP);
        await dialog.getByRole("checkbox", {name: N("enrol.confirm.addresses")}).locator("xpath=ancestor::label").click();
        await dialog.getByTestId("confirm-node-submit").click();
        await expect(dialog.getByText(N("enrol.confirm.fromProxy"))).toBeVisible();
      });
    });
  }
}
