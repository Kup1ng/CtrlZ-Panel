import type {Page} from "@playwright/test";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {screenHandlers} from "@ctrlz/api-client/testing/screenMock.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectNoSecretResidue} from "@ctrlz/ui/testing/secretResidue.ts";

import {callsTo, openList} from "./endpoint-screens-support.ts";
import {lockedUntilPassword, text as endpointText} from "./endpoint-pages-support.ts";
import {CLAIM, ENDPOINT, endpointPath} from "./endpoints-support.ts";
import {LANGS, LOCK_PASSWORD, PROFILE, text as profileText} from "./profiles-support.ts";

// The Plain DNS part of the IPs page, spec p3 4.6 Screens and 7.5 (D82; owner answers 66 and 73): the claim link with Copy, a QR and the script line, Make
// link and New link, and the addresses the link has made, each with its registration time, last activity, an auto-delete toggle with a tooltip and a Delete
// button. There is no way to add an address by hand. Home router holds four claims (two made by the link, the second with auto-delete on; a range set by
// support; a suspended one) and a link; Laptop has none of either.

test.use({viewport: {width: 1280, height: 900}, allowConsole: [/status of 4\d\d/]});

const ipsPath = (lang: "fa" | "en") => endpointPath(lang, ENDPOINT.home, "ips");

for (const {lang, dir} of LANGS) {
  const text = (path: string, values: Record<string, string | number> = {}) => endpointText(lang, path, values);
  const dialogOf = (page: Page, title: string) => page.getByRole("dialog", {name: title});
  const claimRow = (page: Page, cidr: string) => page.getByRole("listitem").filter({hasText: cidr}).filter({has: page.getByRole("button", {name: text("ips.claims.deleteAria", {cidr})})});

  test.describe(`${lang} (${dir})`, () => {
    test("T-267 (D82): the link is shown with Copy, a QR, the instruction and the script line, and no address can be added by hand", async ({page, context, baseURL}) => {
      await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      const card = page.getByTestId("claim-link-card");
      await expect(card).toContainText("/c/");
      await expect(card.getByTestId("setup-qr")).toBeVisible();
      await expect(card).toContainText(text("ips.link.instruction"));
      await expect(card.getByRole("button", {name: text("ips.link.new") })).toBeVisible();
      // The script line of 7.5, with the value filled in and the claim route of the claim host.
      await expect(card.getByTestId("copy-block")).toContainText("curl -4 -fsS -H 'Content-Type: application/json'");
      await expect(card.getByTestId("copy-block")).toContainText("/api/v1/public/claim-link");
      await expect(page.getByRole("button", {name: /add (an )?address|افزودن نشانی/i})).toHaveCount(0);
      await expect(page.getByTestId("claims-section").getByRole("dialog")).toHaveCount(0);
    });

    test("T-267 (D82): each address shows when it was registered and its last activity, a range is marked as set by support, and a suspended one cannot be deleted", async ({page, context, baseURL}) => {
      await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      const first = claimRow(page, "203.0.113.7/32");
      // Registered has a time in both rows; the first has a last activity, the second none yet.
      await expect(first.getByText(/\S/).first()).toBeVisible();
      await expect(first).not.toContainText(text("ips.claims.noActivity"));
      const second = claimRow(page, "198.51.100.9/32");
      await expect(second).toContainText(text("ips.claims.noActivity"));
      await expect(claimRow(page, "192.0.2.0/28")).toContainText(text("ips.claims.bySupport"));
      const suspended = claimRow(page, "192.0.2.64/26");
      await expect(suspended).toContainText(text("ips.claims.suspended"));
      await expect(suspended.getByRole("button", {name: text("ips.claims.deleteAria", {cidr: "192.0.2.64/26"})})).toBeDisabled();
      await expect(page.getByText(text("ips.claims.unknown"))).toBeVisible();
    });

    test("T-267 (D82, answer 73): the auto-delete toggle is off by default, sends its value, and a tooltip says what it does", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      const first = claimRow(page, "203.0.113.7/32");
      const toggle = first.getByRole("switch", {name: text("ips.claims.autoDeleteAria", {cidr: "203.0.113.7/32"})});
      await expect(toggle).not.toBeChecked();
      await expect(claimRow(page, "198.51.100.9/32").getByRole("switch")).toBeChecked();
      // The sweep never ends a range set by support, so its row has no switch (W-r1-2).
      await expect(claimRow(page, "192.0.2.0/28").getByRole("switch")).toHaveCount(0);
      await first.getByText(text("ips.claims.autoDelete"), {exact: true}).click();
      await expect.poll(() => callsTo(mock.calls, "PATCH", `/endpoints/${ENDPOINT.home}/ip-claims/${CLAIM.active}`).length).toBe(1);
      expect(callsTo(mock.calls, "PATCH", `/endpoints/${ENDPOINT.home}/ip-claims/${CLAIM.active}`)[0]!.body).toEqual({auto_delete: true});
      await expect(toggle).toBeChecked();
      // The explanation is on the info button's tooltip, and a tap on that button shows it in the row too (a touch screen has no hover).
      await first.getByRole("button", {name: text("ips.claims.autoDeleteInfoAria", {cidr: "203.0.113.7/32"})}).click();
      await expect(first.getByText(text("ips.claims.autoDeleteHint")).last()).toBeVisible();
    });

    test("T-267 (D82): deleting an address asks first and then sends the release", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      await page.getByRole("button", {name: text("ips.claims.deleteAria", {cidr: "198.51.100.9/32"})}).click();
      const dialog = dialogOf(page, text("ips.claims.deleteTitle", {cidr: "198.51.100.9/32"}));
      await expect(dialog).toContainText(text("ips.claims.deleteText"));
      await dialog.getByRole("button", {name: text("ips.claims.deleteSubmit")}).click();
      await expect(dialog).toBeHidden();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/ip-claims/${CLAIM.second}:release`)).toHaveLength(1);
      await expect(claimRow(page, "198.51.100.9/32")).toHaveCount(0);
    });

    test("T-267 (D82, answer 66): New link asks first, says the linked addresses stay, and then shows the new value", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      const card = page.getByTestId("claim-link-card");
      const old = await card.locator("[data-testid=copy-block]").innerText();
      await card.getByRole("button", {name: text("ips.link.newAria", {name: "Home router"})}).click();
      const dialog = dialogOf(page, text("ips.link.newTitle", {name: "Home router"}));
      await expect(dialog).toContainText(text("ips.link.newText"));
      await dialog.getByRole("button", {name: text("ips.link.newSubmit")}).click();
      await expect(dialog).toBeHidden();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/claim-link:rotate`)).toHaveLength(1);
      await expect.poll(async () => card.locator("[data-testid=copy-block]").innerText()).not.toBe(old);
      // The addresses stay.
      await expect(claimRow(page, "203.0.113.7/32")).toBeVisible();
    });

    test("T-267 (D82): an Endpoint with no link offers Make link, which asks the server for the first one", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(endpointPath(lang, ENDPOINT.laptop, "ips"));
      await expect(page.getByTestId("claim-link-card")).toContainText(text("ips.link.none"));
      // Plain DNS is on and no address is active: the banner of the spec shows, with Make link too.
      await expect(page.getByTestId("claims-no-linked")).toContainText(text("ips.claims.noLinkedTitle"));
      await page.getByTestId("claim-link-card").getByRole("button", {name: text("ips.link.makeAria", {name: "Laptop"})}).click();
      await expect.poll(() => callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.laptop}/claim-link:rotate`).length).toBe(1);
      await expect(page.getByTestId("claim-link-card")).toContainText("/c/");
      await expect(page.getByTestId("claims-no-linked").getByRole("button", {name: text("ips.claims.noLinkedCopy")})).toBeVisible();
    });

    test("T-267 (D82): with Plain DNS off the page says nothing is served, and offers the Endpoint's edit", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, legacy_dns: false} : e));
      await page.goto(ipsPath(lang));
      await expect(page.getByText(text("ips.claims.legacyOffTitle"))).toBeVisible();
      await expect(page.getByTestId("claims-no-linked")).toHaveCount(0);
      await page.getByTestId("claims-section").getByRole("button", {name: text("ips.claims.legacyOffLink")}).click();
      await expect(page).toHaveURL(new RegExp(`deviceDialog=edit&deviceId=${ENDPOINT.home}`));
    });

    test("S6-r1-5: deleting an address of an Endpoint on a locked profile asks for the lock password, a wrong one stays, the right one deletes", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      // Office PC holds the second link claim of Home router: its profile is locked, so the release is a write to a locked Endpoint.
      mock.screens.claims.set(ENDPOINT.office, mock.screens.claims.get(ENDPOINT.home)!.filter((c) => c.id === CLAIM.second));
      const base = screenHandlers(mock.screens)["POST /endpoints/{id}/ip-claims/{claim_id}:release"]!;
      mock.on("POST /endpoints/{id}/ip-claims/{claim_id}:release", (call, state) => {
        const asked = lockedUntilPassword(PROFILE.office, LOCK_PASSWORD, () => ({status: 200}))(call);
        return asked.status === 200 ? base(call, state) : asked;
      });
      await page.goto(endpointPath(lang, ENDPOINT.office, "ips"));
      await page.getByRole("button", {name: text("ips.claims.deleteAria", {cidr: "198.51.100.9/32"})}).click();
      await dialogOf(page, text("ips.claims.deleteTitle", {cidr: "198.51.100.9/32"})).getByRole("button", {name: text("ips.claims.deleteSubmit")}).click();
      const needed = page.getByRole("dialog", {name: profileText(lang, "profiles", "lock.dialog.needTitle")});
      await expect(needed).toBeVisible();
      const field = needed.getByLabel(/Office/);
      await field.fill("not the password");
      await needed.getByRole("button", {name: profileText(lang, "profiles", "lock.dialog.continue")}).click();
      await expect(needed).toBeVisible();
      await field.fill(LOCK_PASSWORD);
      await needed.getByRole("button", {name: profileText(lang, "profiles", "lock.dialog.continue")}).click();
      await expect(needed).toBeHidden();
      expect(mock.screens.claims.get(ENDPOINT.office)).toEqual([]);
      expect(page.url()).not.toContain(LOCK_PASSWORD);
      await expectNoSecretResidue(page, [LOCK_PASSWORD, "not the password"], "the lock password of an address delete");
    });

    // Deleting an active address empties its Plain DNS identity's stack, so every locked profile is needed (S6-r3-5); the lock does not stop a press of
    // the link (answer 72), only this owner's own delete.
    test("S6-r3-5 (D82): deleting an active address asks for every lock password", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.profiles = mock.screens.profiles.map((p) => (p.id === PROFILE.travel ? {...p, locked: true} : p));
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, profile_id: PROFILE.office, profile2_id: PROFILE.travel} : e));
      mock.on("POST /endpoints/{id}/ip-claims/{claim_id}:release", {status: 423, body: errorBody("profile_locked", {fields: [{name: "/lock_passwords", code: "required"}]})});
      await page.goto(ipsPath(lang));
      await page.getByRole("button", {name: text("ips.claims.deleteAria", {cidr: "203.0.113.7/32"})}).click();
      await dialogOf(page, text("ips.claims.deleteTitle", {cidr: "203.0.113.7/32"})).getByRole("button", {name: text("ips.claims.deleteSubmit")}).click();
      const needed = page.getByRole("dialog", {name: profileText(lang, "profiles", "lock.dialog.needTitle")});
      await expect(needed).toBeVisible();
      await expect(needed).toContainText(profileText(lang, "profiles", "lock.dialog.needText"));
      await expect(needed).not.toContainText(profileText(lang, "profiles", "lock.dialog.needAnyText"));
    });
  });
}
