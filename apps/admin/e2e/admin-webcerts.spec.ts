import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import {accountFixture, acmeSettingsFixture, certRowFixture, DAY, iso, orderFixture} from "@ctrlz/api-client/testing/opsFixtures.ts";
import {createOpsMock, mockApply, mockWebHosts} from "@ctrlz/api-client/testing/opsMock.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, bodies, commonText, gotoShell, LANGS, nodesText, openAdmin, opsText, type Handlers, type Lang} from "./admin-support.ts";

// p6-ops 5.11 item 10: the panel and admin cards of the Certificates page, in mock mode, in both languages at a phone's and a desktop's width.
// The guarantees under test: the records come step by step (CAA, then CNAME, then the switch), each marked seen or not seen and copied as a
// registrar wants it; the switch stays closed with its reason; each card says which certificate every host serves and why; and the owner's
// choice can be made, seen waiting, applied and taken back.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const PANEL = "panel.example.ir";
const CLAIM = "verify.example.ir";
const ADMIN = "admin.example.ir";
const pem = (label: string, body: string) => `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----`;
const CHAIN = pem("CERTIFICATE", "A".repeat(80));
const KEY = pem("PRIVATE KEY", "B".repeat(80));

function world(opsOver: Parameters<typeof createOpsMock>[0] = {}, extra: Handlers = {}) {
  const nodes = createNodeMock({});
  const ops = createOpsMock(opsOver);
  // The domain is the node mock's; what each web host serves comes from the rows of the ops mock.
  const handlers: Handlers = {
    ...nodes.handlers,
    ...ops.handlers,
    "GET /settings/domain": () => ({status: 200, body: {...nodes.state.domain, web_hosts: mockWebHosts(ops.state)}}),
    ...extra,
  };
  return {ops, handlers};
}

/** The ACME settings of a first setup: both switches off, the panel's records seen, the claim page's not yet, the admin's not yet. */
function firstSetup() {
  const acme = acmeSettingsFixture({auto_panel: false});
  const claim = acme.hosts.find((h) => h.kind === "claim")!;
  claim.caa_seen_at = undefined;
  claim.cname = undefined;
  return acme;
}

const panelRows = () => {
  const issued = certRowFixture({kind: "panel", names: [PANEL, CLAIM], not_after: iso(Date.now(), 80 * DAY), renew_at: iso(Date.now(), 25 * DAY)});
  const uploaded = certRowFixture({kind: "panel", source: "uploaded", ca: undefined, names: [PANEL, CLAIM], not_after: iso(Date.now(), 30 * DAY), renew_at: undefined});
  return {issued, uploaded};
};

/** Nothing of the page is wider than the window. The shell scrolls its main column, not the document, so both are read. */
const noSidewaysScroll = async (page: Page) => {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  expect(await page.locator(".app-layout__main").evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
};

for (const {lang, dir} of LANGS) {
  for (const width of [360, 1280] as const) {
    test.describe(`web host certificates, ${lang} (${dir}), ${width}px`, () => {
      test.use({viewport: {width, height: 900}});
      const O = (path: string, values?: Record<string, string | number>) => opsText(lang, path, values);
      const N = (path: string) => nodesText(lang, path);
      const goto = (page: Page) => gotoShell(page, lang as Lang, "/certificates", O("pages.certificates.title"));

      test("the records come step by step: CAA first, the CNAME only once it is seen, and the switch says why it is closed", async ({page, context, baseURL}) => {
        await openAdmin(context, baseURL, {handlers: world({acme: firstSetup()}).handlers});
        await goto(page);
        await expect(page.getByTestId("web-order")).toBeVisible();
        const card = page.getByTestId("cert-card-panel");
        await expect(card.getByTestId("web-setup-panel")).toHaveAttribute("data-done", "no");

        // Both hosts of the panel's certificate have their two records, each with its own mark.
        await expect(card.getByTestId("acme-caa-panel").getByTestId("web-caa-record")).toHaveCount(2);
        await expect(card.getByTestId("acme-caa-claim").getByTestId("web-caa-record")).toHaveCount(2);
        await expect(card.getByTestId("acme-caa-status-panel")).toHaveAttribute("data-mark", "seen");
        await expect(card.getByTestId("acme-caa-status-claim")).toHaveAttribute("data-mark", "not_seen");
        // The CNAME of the host whose CAA is not seen is not shown.
        await expect(card.getByTestId("acme-cname-panel")).toBeVisible();
        await expect(card.getByTestId("acme-cname-claim")).toHaveCount(0);
        await expect(card.getByTestId("web-cname-wait-claim")).toContainText(O("acme.hosts.cnameWait"));

        await expect(card.getByRole("switch", {name: O("acme.hosts.auto", {host: O("acme.hosts.panel")})})).toBeDisabled();
        const block = card.getByTestId("web-switch-block-panel");
        await expect(block).toHaveAttribute("data-block", "caa_not_seen");
        await expect(block).toContainText(CLAIM);
        await noSidewaysScroll(page);
      });

      test("a CNAME to the zone that stands is said also where step 2 is not offered", async ({page, context, baseURL}) => {
        // The way back of the guide with the account deactivated: no CAA set counts, and the admin host's CNAME was forgotten.
        const acme = acmeSettingsFixture({auto_panel: false, accounts: [accountFixture("letsencrypt", "new")]});
        for (const h of acme.hosts) {
          h.caa = [];
          h.caa_seen_at = undefined;
          h.cname = undefined;
          h.cname_seen_at = h.kind === "admin" ? iso(Date.now(), -60_000) : undefined;
        }
        await openAdmin(context, baseURL, {handlers: world({acme}).handlers});
        await goto(page);
        const admin = page.getByTestId("cert-card-admin");
        await expect(admin.getByTestId("acme-cname-status-admin")).toHaveAttribute("data-mark", "seen");
        await expect(admin.getByTestId("web-cname-wait-admin")).toContainText(O("acme.hosts.cnameStands", {host: ADMIN}));
        await expect(admin.getByTestId("web-cname-wait-admin")).not.toContainText(O("acme.hosts.cnameWait"));
        // A host with no CNAME reads as before.
        const panel = page.getByTestId("cert-card-panel");
        await expect(panel.getByTestId("web-cname-wait-panel")).toContainText(O("acme.hosts.cnameWait"));
        await expect(panel.getByTestId("acme-cname-status-panel")).toHaveCount(0);
        await noSidewaysScroll(page);
      });

      test("each field is copied as the registrar wants it, the CNAME target with no dot at its end", async ({page, context, baseURL}) => {
        await context.grantPermissions(["clipboard-read", "clipboard-write"]);
        await openAdmin(context, baseURL, {handlers: world({acme: firstSetup()}).handlers});
        await goto(page);
        const card = page.getByTestId("cert-card-panel");
        const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
        await card.getByRole("button", {name: O("acme.hosts.copy.caaValue", {tag: "issue", host: PANEL})}).click();
        await expect.poll(clipboard).toBe("letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.example.org/acme/acct/1");
        await card.getByRole("button", {name: O("acme.hosts.copy.caaName", {tag: "issuewild", host: CLAIM})}).click();
        await expect.poll(clipboard).toBe(CLAIM);
        await card.getByRole("button", {name: O("acme.hosts.copy.cnameTarget", {host: PANEL})}).click();
        await expect.poll(clipboard).toBe("_acme-challenge.dns.example.ir");
      });

      test("the switch is one write, and the card of the other says that nothing renews it", async ({page, context, baseURL}) => {
        const w = world({acme: acmeSettingsFixture({auto_panel: false})});
        await openAdmin(context, baseURL, {handlers: w.handlers});
        await goto(page);
        await page.getByRole("switch", {name: O("acme.hosts.auto", {host: O("acme.hosts.panel")})}).locator("xpath=ancestor::label").click();
        await expect.poll(() => w.ops.state.acme.auto_panel).toBe(true);
        expect(w.ops.state.writes).toContain("PUT /settings/acme");
        await expect(page.getByTestId("web-other-off-admin")).toBeVisible();
        await expect(page.getByTestId("web-other-off-panel")).toHaveCount(0);
      });

      test("each card says what every host serves and why, and the owner's choice is made, waits, is applied and is taken back", async ({page, context, baseURL}) => {
        const {issued, uploaded} = panelRows();
        const w = world({certificates: [issued, uploaded]});
        mockApply(w.ops.state);
        await openAdmin(context, baseURL, {handlers: w.handlers});
        await goto(page);
        const card = page.getByTestId("cert-card-panel");
        await expect(card.getByTestId("web-served-panel")).toHaveAttribute("data-why", "issued");
        await expect(card.getByTestId("web-served-claim")).toHaveAttribute("data-why", "issued");
        await expect(card.getByTestId("web-served-panel")).toContainText(PANEL);
        await expect(card.getByTestId("web-apply-panel")).toHaveCount(0);
        // Only an upload can be chosen.
        await expect(card.getByTestId(`cert-serve-${issued.id}`)).toHaveCount(0);

        await card.getByTestId(`cert-serve-${uploaded.id}`).click();
        await expect(card.getByTestId("web-served-panel")).toHaveAttribute("data-waiting", "chosen");
        await expect(card.getByTestId("web-apply-panel")).toContainText("domain-apply.sh --certs-only");
        await expect(card.getByTestId(`cert-chosen-${uploaded.id}`)).toBeVisible();
        await noSidewaysScroll(page);

        mockApply(w.ops.state);
        await page.reload();
        await expect(card.getByTestId("web-served-panel")).toHaveAttribute("data-why", "chosen");
        await expect(card.getByTestId("web-apply-panel")).toHaveCount(0);

        // Retiring the chosen row says that it ends the choice.
        await card.getByTestId(`cert-retire-${uploaded.id}`).click();
        await expect(page.getByTestId("retire-chosen")).toBeVisible();
        await page.getByRole("alertdialog").getByRole("button", {name: commonText(lang, "cancel"), exact: true}).click();
        await expect(page.getByRole("alertdialog")).toHaveCount(0);

        await card.getByTestId("web-automatic-panel").click();
        await expect(card.getByTestId("web-served-panel")).toHaveAttribute("data-waiting", "issued");
        expect(w.ops.state.pinned.panel).toBeUndefined();
      });

      test("the next renewal and the last order are said, with the reason a held order waits", async ({page, context, baseURL}) => {
        const {issued} = panelRows();
        const held = orderFixture({kind: "panel", names: [PANEL, CLAIM], state: "queued", error_code: "cname_missing", finished_at: undefined, nodes: []});
        await openAdmin(context, baseURL, {handlers: world({certificates: [issued], orders: [held]}).handlers});
        await goto(page);
        await expect(page.getByTestId("web-renewal-panel")).toHaveAttribute("data-renewal", "at");
        await expect(page.getByTestId("web-renewal-panel")).toContainText(O("acmeError.cname_missing"));
        // The admin host's switch is off and it has no order.
        await expect(page.getByTestId("web-renewal-admin")).toHaveAttribute("data-renewal", "auto_off");
        await expect(page.getByTestId("web-last-admin")).toContainText(O("certs.web.noIssue"));
        await expect(page.getByTestId("web-served-admin")).toHaveAttribute("data-why", "outside");
        await expect(page.getByTestId("web-served-admin")).toContainText(ADMIN);
      });

      for (const serve of [true, false]) {
        test(`an upload from the panel card says what is served now and sends serve: ${serve}`, async ({page, context, baseURL}) => {
          const mock = await openAdmin(context, baseURL, {handlers: world({certificates: [panelRows().issued]}).handlers});
          await goto(page);
          await page.getByTestId("cert-upload-panel").click();
          const dialog = page.getByRole("dialog", {name: N("domain.certs.upload.title")});
          await expect(dialog.getByTestId("upload-served").getByTestId("web-served-panel")).toBeVisible();
          const box = dialog.getByRole("checkbox", {name: N("domain.certs.upload.serve")});
          await expect(box).toBeChecked();
          if (!serve) await dialog.getByText(N("domain.certs.upload.serve"), {exact: true}).click();
          await dialog.getByTestId("cert-chain").fill(CHAIN);
          await dialog.getByTestId("cert-key").fill(KEY);
          await noSidewaysScroll(page);
          // The dialog's body scrolls inside too, so what is too wide in it shows in neither of the two above.
          expect(await dialog.locator("[data-slot=\"modal-body\"]").evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
          await dialog.getByRole("button", {name: N("domain.certs.upload.submit"), exact: true}).click();
          await expect.poll(() => bodies(mock, "POST", "/certificates")).toEqual([{kind: "panel", chain_pem: CHAIN, key_pem: KEY, serve}]);
          await expect(dialog).toHaveCount(0);
        });
      }

      test("an upload that leaves the claim page out is said", async ({page, context, baseURL}) => {
        const handlers = world({}, {"POST /certificates": {status: 201, body: {id: "00000000-0000-4000-8000-000000000c01", names: [PANEL], not_after: iso(Date.now(), 60 * DAY), claim_host_missing: CLAIM}}}).handlers;
        await openAdmin(context, baseURL, {handlers});
        await goto(page);
        await page.getByTestId("cert-upload-panel").click();
        const dialog = page.getByRole("dialog", {name: N("domain.certs.upload.title")});
        await dialog.getByTestId("cert-chain").fill(CHAIN);
        await dialog.getByTestId("cert-key").fill(KEY);
        await dialog.getByRole("button", {name: N("domain.certs.upload.submit"), exact: true}).click();
        await expect(page.getByText(N("domain.certs.upload.claimMissing"))).toBeVisible();
      });
    });
  }
}
