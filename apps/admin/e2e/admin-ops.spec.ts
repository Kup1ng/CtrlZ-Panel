import {alertFixture, nodeFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import {acmeSettingsFixture, bundleFixture} from "@ctrlz/api-client/testing/opsFixtures.ts";
import {createOpsMock} from "@ctrlz/api-client/testing/opsMock.ts";
import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, err, gotoShell, LANGS, openAdmin, opsText, typeCode, type Handlers, type Lang} from "./admin-support.ts";

// p6-ops 10.2 (package O14): the Updates, Bundles, Trust and Certificates pages, the page upload, the ACME settings and the Versions tab of a node,
// in mock mode (spec 17.1) on the model of the routes O13 will build (`api-client/testing/opsMock.ts`). Every case runs in both languages. The
// guarantees under test: Fetch now is `admin-fresh` and only for a class with a source; the certificate class has no switch of its own; the upload
// sends 1 MiB chunks in order and continues from where the server is after a lost connection, and a result that arrives after the dialog was
// closed is still shown; a rollback that did not happen is said where it was asked; Revoke lists every row the reason takes and
// says to revoke a stolen node first; Retire says what is left; Issue is closed with its reason in words; and a Versions row gives the exact
// command only when there is something to run.

test.beforeEach(({guard}) => allowAdminErrors(guard));

const CODE = "123456";
const MIB = 1_048_576;

function world(opsOver: Parameters<typeof createOpsMock>[0] = {}) {
  const node = nodeFixture({slot: 1, name: "tehran-1"});
  const nodes = createNodeMock({nodes: [node]});
  const ops = createOpsMock(opsOver);
  const handlers: Handlers = {...nodes.handlers, ...ops.handlers};
  return {node, nodes, ops, handlers};
}

for (const {lang, dir} of LANGS) {
  test.describe(`admin operations screens, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const O = (path: string, values?: Record<string, string | number>) => opsText(lang, path, values);
    const goto = (page: Page, path: string, key: string) => gotoShell(page, lang as Lang, path, O(key));

    test("Updates: Fetch now needs the fresh code, a class with no source has none, the certificate class has no switch", async ({page, context, baseURL}) => {
      const w = world({freshRequired: true});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates", "pages.updates.title");
      await expect(page.getByTestId("updates-list").getByRole("article")).toHaveCount(10);

      // Unbound has no online source and the certificate class never fetches (`class_offline_only`): neither draws the button.
      await expect(page.getByTestId("class-fetch-unbound")).toHaveCount(0);
      await expect(page.getByTestId("class-fetch-certificate")).toHaveCount(0);
      await expect(page.getByTestId("class-switch-certificate")).toHaveCount(0);
      await expect(page.getByTestId("class-certificates-link")).toBeVisible();

      await page.getByTestId("class-fetch-geoip").click();
      await expect(page.getByRole("dialog", {name: adm(lang, "fresh.title")})).toBeVisible();
      await typeCode(page, "totp_code", CODE);
      await expect.poll(() => w.ops.state.writes).toContain("POST /updates/{class}:fetch");

      // The switch of a class is one write, and the row shows it off.
      const name = O("classes.geoip.name");
      await page.getByRole("switch", {name: O("updates.switchLabel", {name})}).locator("xpath=ancestor::label").click();
      await expect(page.getByTestId("class-geoip")).toHaveAttribute("data-state", "off");
      expect(w.ops.state.writes).toContain("PUT /updates/{class}");
    });

    test("Updates: an open alert of an update kind is shown in words, and another kind is not", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {
        handlers: w.handlers,
        alerts: [alertFixture({kind: "update_stale", severity: "critical", params: {key: "dnsroot"}}), alertFixture({kind: "sms_gateway"})],
      });
      await goto(page, "/updates", "pages.updates.title");
      const banner = page.getByTestId("update-alerts");
      await expect(banner.locator('[data-alert-kind="update_stale"]')).toContainText(O("alerts.kinds.update_stale.title", {name: O("classes.dnsroot.name")}));
      await expect(banner.locator('[data-alert-kind="sms_gateway"]')).toHaveCount(0);
    });

    test("Upload: the file goes up in 1 MiB chunks in order, then it is checked and taken", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates?dialog=bundleUpload", "pages.updates.title");
      const bytes = Buffer.alloc(2 * MIB + 5, 7);
      await page.getByTestId("upload-input").setInputFiles({name: "bundle.ctrlz", mimeType: "application/octet-stream", buffer: bytes});
      await expect(page.getByTestId("upload-taken")).toBeVisible({timeout: 15_000});
      expect(w.ops.state.chunks).toEqual([0, 1, 2]);
      expect(w.ops.state.writes).toContain("POST /bundle-uploads/{id}:finish");
    });

    test("Upload: a lost connection pauses it and Continue goes on from the chunk the server holds, with none sent twice", async ({page, context, baseURL}) => {
      const w = world();
      const real = w.ops.handlers["PUT /bundle-uploads/{id}/chunks/{n}"]!;
      let failed = false;
      const handlers: Handlers = {
        ...w.handlers,
        "PUT /bundle-uploads/{id}/chunks/{n}": (call, state) => {
          if (call.path.endsWith("/chunks/1") && !failed) {
            failed = true;
            return err(503, "service_unavailable");
          }
          return real(call, state);
        },
      };
      await openAdmin(context, baseURL, {handlers});
      await goto(page, "/updates?dialog=bundleUpload", "pages.updates.title");
      await page.getByTestId("upload-input").setInputFiles({name: "bundle.ctrlz", mimeType: "application/octet-stream", buffer: Buffer.alloc(2 * MIB + 5, 3)});
      await expect(page.getByTestId("upload-paused")).toBeVisible({timeout: 15_000});
      expect(w.ops.state.chunks).toEqual([0]);
      await page.getByTestId("upload-continue").click();
      await expect(page.getByTestId("upload-taken")).toBeVisible({timeout: 15_000});
      expect(w.ops.state.chunks).toEqual([0, 1, 2]);
    });

    test("Bundles: Activate on a binary kind says that nothing is installed, and Rollback exists for a data kind only", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates/bundles", "pages.bundles.title");
      await expect(page.getByTestId("bundle-rollback-geoip-9")).toBeVisible();
      await expect(page.getByTestId("bundle-rollback-xray-4")).toHaveCount(0);
      await page.getByTestId("bundle-activate-xray-5").click();
      await expect(page.getByTestId("bundle-effect")).toHaveAttribute("data-effect", "names_only");
      await page.getByTestId("bundle-confirm").click();
      await expect(page.getByTestId("bundle-xray-5")).toHaveAttribute("data-state", "active");
      expect(w.ops.state.writes).toContain("POST /bundles/{id}:activate");
    });

    // Catches a dialog that reads the result only in the run that sent the file: reopened during the check it showed "being checked", then nothing.
    for (const {name, error, shows} of [
      {name: "refused", error: "signature" as const, shows: "upload-failed"},
      {name: "taken", error: null, shows: "upload-taken"},
    ]) {
      test(`Upload: opened again while the file is being checked, the dialog shows that it was ${name}`, async ({page, context, baseURL}) => {
        const w = world({upload: {id: "00000000-0000-4000-8000-000000000e01", size_bytes: 5, sha256: "a".repeat(64), next_chunk: 1, state: "received", created_at: new Date().toISOString()}, uploadError: error, uploadChecksLeft: 2});
        await openAdmin(context, baseURL, {handlers: w.handlers});
        await goto(page, "/updates?dialog=bundleUpload", "pages.updates.title");
        await expect(page.getByTestId("upload-checking")).toBeVisible();
        await expect(page.getByTestId(shows)).toBeVisible({timeout: 15_000});
        if (error) await expect(page.getByTestId(shows)).toContainText(O(`lastError.${error}`));
        await expect(page.getByTestId("upload-checking")).toHaveCount(0);
      });
    }

    // Catches a refusal that is kept nowhere once the dialog was closed before the check ended.
    test("Upload: a refusal that came while the dialog was closed is told at the next opening", async ({page, context, baseURL}) => {
      const w = world({upload: {id: "00000000-0000-4000-8000-000000000e02", size_bytes: 5, sha256: "b".repeat(64), next_chunk: 1, state: "failed", error_code: "no_space", created_at: new Date().toISOString()}});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates?dialog=bundleUpload", "pages.updates.title");
      await expect(page.getByTestId("upload-last-failed")).toContainText(O("lastError.no_space"));
      await expect(page.getByTestId("upload-pick")).toBeEnabled();
    });

    test("Upload: a failed read of the earlier upload is said, with a retry", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: {...w.handlers, "GET /bundle-uploads": err(503, "service_unavailable")}});
      await goto(page, "/updates?dialog=bundleUpload", "pages.updates.title");
      await expect(page.getByTestId("bundle-upload").getByTestId("refresh-failed")).toBeVisible({timeout: 15_000});
    });

    // Catches a page that leaves the toast "rollback asked" as the last word: the request's result is read by no route.
    test("Bundles: a rollback that did not go back is said above its kind and on the Updates page", async ({page, context, baseURL}) => {
      const w = world({rollbackFails: true});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates/bundles", "pages.bundles.title");
      await expect(page.getByTestId("rollback-failed-geoip")).toHaveCount(0);
      await page.getByTestId("bundle-rollback-geoip-9").click();
      await expect(page.getByTestId("bundle-effect")).toHaveAttribute("data-effect", "rollback_geoip");
      await page.getByTestId("bundle-confirm").click();
      await expect(page.getByTestId("rollback-failed-geoip")).toContainText(O("bundles.rollback.failedTitle", {name: O("kinds.geoip")}), {timeout: 20_000});
      await expect(page.getByTestId("bundle-geoip-9")).toHaveAttribute("data-state", "active");
      await goto(page, "/updates", "pages.updates.title");
      await expect(page.getByTestId("class-rollback-geoip")).toContainText(O("updates.row.rollbackFailed"));
    });

    // Catches a page that calls a rollback in progress failed, or leaves Rollback on so that a second one is asked.
    test("Bundles: a rollback that still runs is said as running, with Rollback off and no failure", async ({page, context, baseURL}) => {
      const w = world({rollbackRuns: true});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates/bundles", "pages.bundles.title");
      await page.getByTestId("bundle-rollback-geoip-9").click();
      await page.getByTestId("bundle-confirm").click();
      await expect(page.getByTestId("rollback-running-geoip")).toContainText(O("bundles.rollback.runningTitle", {name: O("kinds.geoip")}), {timeout: 20_000});
      await expect(page.getByTestId("bundle-rollback-geoip-9")).toBeDisabled();
      await expect(page.getByTestId("rollback-failed-geoip")).toHaveCount(0);
      await goto(page, "/updates", "pages.updates.title");
      await expect(page.getByTestId("class-rollback-running-geoip")).toContainText(O("updates.row.rollbackRunning"));
      await expect(page.getByTestId("class-rollback-geoip")).toHaveCount(0);
    });

    // Catches a Rollback on services, which changes nothing, and a row that names no other way back.
    test("Bundles: services has no Rollback and links to the Catalogue", async ({page, context, baseURL}) => {
      const w = world();
      w.ops.state.bundles.push(bundleFixture("services", 12, {state: "active"}), bundleFixture("services", 11, {state: "previous"}));
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/updates/bundles", "pages.bundles.title");
      await expect(page.getByTestId("bundle-services-restore")).toHaveAttribute("href", `/${lang}/catalog`);
      await expect(page.getByTestId("bundle-rollback-services-12")).toHaveCount(0);
    });

    test("Certificates: Revoke lists every row a key compromise takes and says to revoke a stolen node first", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/certificates", "pages.certificates.title");
      const card = page.getByTestId("cert-card-wildcard");
      await card.locator('li[data-source="issued"]').getByRole("button", {name: O("certs.revoke.open")}).click();
      const dialog = page.getByRole("alertdialog", {name: O("certs.revoke.title")});
      await expect(dialog).toBeVisible();
      // The first reason takes the one row, and the stolen-node line belongs to the compromise only.
      await expect(page.getByTestId("revoke-takes").getByRole("listitem")).toHaveCount(1);
      await expect(page.getByTestId("revoke-stolen-node")).toHaveCount(0);
      await page.getByTestId("revoke-reason").getByText(O("certs.revoke.reason.key_compromise.title")).click();
      // The issued and the uploaded wildcard rows share a holder; the panel and admin rows do not.
      await expect(page.getByTestId("revoke-takes").getByRole("listitem")).toHaveCount(2);
      await expect(page.getByTestId("revoke-stolen-node")).toBeVisible();
      await page.getByTestId("cert-revoke-confirm").click();
      await expect(card.locator('[data-state="revoking"]').first()).toBeVisible();
      expect(w.ops.state.writes).toContain("POST /certificates/{id}:revoke");
      expect(w.ops.state.certificates.filter((c) => c.revocation).map((c) => c.kind)).toEqual(["wildcard", "wildcard"]);
    });

    test("Certificates: Retire names what is left, and a host with no other row is left without one", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/certificates", "pages.certificates.title");
      await page.getByTestId("cert-card-admin").getByRole("button", {name: O("certs.retire.open")}).click();
      await expect(page.getByTestId("retire-leaves")).toHaveAttribute("data-leaves", "host_without");
      await page.getByTestId("cert-retire-confirm").click();
      await expect.poll(() => w.ops.state.writes).toContain("POST /certificates/{id}:retire");
    });

    test("Certificates: Issue is closed with its reason, and open where nothing stops it", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/certificates", "pages.certificates.title");
      // The zone has an order that waits for a node, so a second one is refused (`order_open`); the admin host's switch is off (`auto_off`).
      await expect(page.getByTestId("cert-issue-wildcard")).toBeDisabled();
      await expect(page.getByTestId("cert-block-wildcard")).toHaveAttribute("data-block", "order_open");
      await expect(page.getByTestId("cert-block-admin")).toHaveAttribute("data-block", "auto_off");
      await expect(page.getByTestId("cert-issue-panel")).toBeEnabled();
      await page.getByTestId("cert-issue-panel").click();
      await expect.poll(() => w.ops.state.orders[0]?.state).toBe("queued");
      expect(w.ops.state.orders[0]).toMatchObject({kind: "panel", purpose: "issue"});
    });

    test("ACME settings: the switch of automatic issuing is one write, and the records are on the cards", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/certificates?dialog=acme", "pages.certificates.title");
      const dialog = page.getByRole("dialog", {name: O("acme.title")});
      await expect(dialog).toBeVisible();
      // The records of the web hosts and their switches are on their cards (p6-ops 5.11), which admin-webcerts.spec.ts drives.
      await expect(dialog.getByTestId("acme-hosts-moved")).toBeVisible();
      await dialog.getByRole("switch", {name: O("acme.enabled")}).locator("xpath=ancestor::label").click();
      await expect.poll(() => w.ops.state.acme.enabled).toBe(false);
    });

    test("ACME settings: ZeroSSL is picked first, the keys are typed, and the CA and the keys go in one write", async ({page, context, baseURL}) => {
      // The route refuses ZeroSSL while a host issues by itself (`caa_ca`, spec 5.6: the CAA proof binds the Let's Encrypt account), so this admin
      // starts with both hosts off. The default fixture has the panel host on, and the answer to this write would be that 422.
      const w = world({acme: acmeSettingsFixture({auto_panel: false})});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/certificates?dialog=acme", "pages.certificates.title");
      const dialog = page.getByRole("dialog", {name: O("acme.title")});
      await expect(dialog.getByTestId("acme-eab")).toHaveCount(0);
      await dialog.getByRole("button", {name: new RegExp(O("acme.ca"))}).click();
      await page.getByRole("option", {name: O("acme.cas.zerossl")}).click();
      // Nothing was sent: the authority refuses ZeroSSL without keys, so the pick waits for them.
      expect(w.ops.state.acme.ca).toBe("letsencrypt");
      await expect(dialog.getByTestId("acme-eab")).toBeVisible();
      await dialog.locator("input[name=eab_kid]").fill("kid-1");
      await dialog.locator("input[name=eab_hmac]").fill("hmac-secret-value");
      await dialog.getByTestId("acme-eab-save").click();
      await expect.poll(() => w.ops.state.acme.ca).toBe("zerossl");
    });

    test("ACME settings: dropping the ZeroSSL pick drops the hidden typed keys, so closing asks nothing", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await goto(page, "/certificates?dialog=acme", "pages.certificates.title");
      const dialog = page.getByRole("dialog", {name: O("acme.title")});
      await dialog.getByRole("button", {name: new RegExp(O("acme.ca"))}).click();
      await page.getByRole("option", {name: O("acme.cas.zerossl")}).click();
      await dialog.locator("input[name=eab_kid]").fill("kid-1");
      await dialog.locator("input[name=eab_hmac]").fill("hmac-secret-value");
      await dialog.getByRole("button", {name: new RegExp(O("acme.ca"))}).click();
      await page.getByRole("option", {name: O("acme.cas.letsencrypt")}).click();
      await expect(dialog.getByTestId("acme-eab")).toHaveCount(0);
      // The key goes to whatever holds the focus: the list that has just closed has not given it back to the select yet, and a key pressed at once is its own.
      await expect.poll(() => dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await page.keyboard.press("Escape");
      // Nothing visible was unsaved, so the dialog closes without a discard ask.
      await expect(dialog).toHaveCount(0);
    });

    test("Versions: the exact command appears only when a bundle is ready and newer than what runs, and an ask is one write", async ({page, context, baseURL}) => {
      const w = world();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, `/nodes/${w.node.id}?tab=versions`, "tehran-1");
      await expect(page.getByTestId("node-versions")).toBeVisible();
      await expect(page.getByTestId("versions-command-xray")).toContainText("sudo ctrlz-node upgrade xray v26.11.9");
      await expect(page.getByTestId("versions-command-node")).toContainText("sudo ctrlz-node upgrade 42");
      // Unbound is still downloading and the geography file installs itself: no command for either.
      await expect(page.getByTestId("versions-command-unbound")).toHaveCount(0);
      await expect(page.getByTestId("versions-command-geoip")).toHaveCount(0);
      await expect(page.getByTestId("versions-reboot")).toBeVisible();
      await page.getByTestId("versions-fetch-unbound").click();
      await expect.poll(() => w.ops.state.writes).toContain("POST /nodes/{id}/bundles:fetch");
    });
  });
}
