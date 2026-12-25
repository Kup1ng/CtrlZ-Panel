import {inviteFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {claimFixture, PLAN_PLUS, TENANT_A, TENANT_B, tenantFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, commonText, createTrigger, err, errText, gotoShell, LANGS, openAdmin, p7Text, typeCode, type Lang} from "./admin-support.ts";
import {CODE, dialogOf, headerAction, p7World, pickReason} from "./p7-support.ts";

// p7-admin-ops 13.7 `users-actions.spec`: the user page and its actions (suspend, activate, reset, logout, delete and its undo, the one-time password),
// in mock mode on the model of `p7Mock.ts`. Both languages. What is under test: a write sends the reason and nothing the page did not choose; the
// fresh code is asked and the write goes on after it; `:delete` and the re-issue need the step-up token; a secret shows once in a one-time result and
// is gone after Close; the page of A never reads B (13.1).

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`user actions, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);
    const open = (page: Parameters<typeof gotoShell>[0], id = TENANT_A) => gotoShell(page, lang as Lang, `/users/${id}`, id === TENANT_A ? "+989120001001" : "+989350002002");

    test("Suspend sends the reason and the choice about the DNS, and the page shows the new status", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await headerAction(page, lang as Lang, P("tenant.actions.suspend"));
      const dialog = dialogOf(page, P("tenant.suspend.title"));
      await expect(dialog).toBeVisible();
      await expect(dialog.getByRole("button", {name: P("tenant.suspend.confirm")})).toBeDisabled();
      await pickReason(page, lang as Lang, dialog, "abuse");
      await dialog.getByRole("button", {name: P("tenant.suspend.confirm")}).click();
      await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-status", "suspended");
      expect(w.p7.state.writes).toContain("POST /tenants/{tenant_id}:suspend");
      expect(JSON.stringify(w.p7.state.bodies["POST /tenants/{tenant_id}:suspend"])).toContain("abuse");
      // The stop of the DNS is on by default, so the account is held: the chip and the banner say so and not that the devices are still answered (spec 5.1).
      await expect(page.getByTestId("tenant-header-chip")).toHaveAttribute("data-status", "suspended");
      const banner = page.getByTestId("tenant-suspended-banner");
      await expect(banner).toHaveAttribute("data-held", "true");
      await expect(banner).toContainText(P("tenant.banner.held"));
    });

    test("Suspend with the stop of the DNS turned off says that the devices still get answers", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await expect(page.getByTestId("tenant-suspended-banner")).toHaveCount(0);
      await headerAction(page, lang as Lang, P("tenant.actions.suspend"));
      const dialog = dialogOf(page, P("tenant.suspend.title"));
      await dialog.getByRole("checkbox", {name: P("tenant.suspend.stopDns")}).locator("xpath=ancestor::label").click();
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByRole("button", {name: P("tenant.suspend.confirm")}).click();
      await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-status", "suspended");
      expect(JSON.stringify(w.p7.state.bodies["POST /tenants/{tenant_id}:suspend"])).toContain('"stop_dns":false');
      await expect(page.getByTestId("tenant-header-chip")).toHaveAttribute("data-status", "suspended");
      const banner = page.getByTestId("tenant-suspended-banner");
      await expect(banner).toHaveAttribute("data-held", "false");
      await expect(banner).toContainText(P("tenant.banner.suspended"));
    });

    test("Create user sends no plan_id for the default plan, and the chosen plan's id for another one", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/users", adm(lang as Lang, "pages.users.title"));
      const create = async (phone: string, planName?: string) => {
        await createTrigger(page, adm(lang as Lang, "users.create.open")).click();
        const form = page.getByRole("dialog", {name: adm(lang as Lang, "users.create.title")});
        await form.locator('input[name="phone"]').fill(phone);
        if (planName) {
          await form.getByRole("button", {name: new RegExp(`${adm(lang as Lang, "users.create.plan")}$`)}).click();
          await page.getByRole("option", {name: planName}).click();
        }
        await form.getByRole("button", {name: adm(lang as Lang, "users.create.submit"), exact: true}).click();
        const result = page.getByTestId("one-time-result");
        await expect(result).toBeVisible();
        // Done on a value that was never copied asks first, so "I have saved it" is ticked: the dialog then closes.
        await page.getByRole("checkbox", {name: adm(lang as Lang, "result.saved")}).locator("xpath=ancestor::label").click();
        await page.getByRole("button", {name: commonText(lang as Lang, "done")}).click();
        await expect(result).toHaveCount(0);
      };
      await create("09121110001");
      await create("09121110002", "Plus");
      const sent = w.p7.state.bodies["POST /users"] as Record<string, unknown>[];
      // The default plan is the API's to pick: a plan id sent for it would override a default another admin has moved meanwhile.
      expect(sent[0]).toEqual({phone: "09121110001", locale: lang});
      expect(sent[1]).toEqual({phone: "09121110002", locale: lang, plan_id: PLAN_PLUS});
      expect(w.p7.state.tenants.find((t) => t.phone_e164 === "+989121110002")?.plan_id).toBe(PLAN_PLUS);
    });

    test("a write that needs the fresh code asks for it and goes on after it", async ({page, context, baseURL}) => {
      const w = p7World({freshRequired: true});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await page.getByTestId("tenant-logout").click();
      const dialog = dialogOf(page, P("tenant.logout.title"));
      await pickReason(page, lang as Lang, dialog, "security");
      await dialog.getByRole("button", {name: P("tenant.logout.confirm")}).click();
      await typeCode(page, "totp_code", CODE);
      await expect.poll(() => w.p7.state.writes).toContain("POST /tenants/{tenant_id}/users/{user_id}:logout");
    });

    test("Reset password shows the one-time password once, and it is gone after Close", async ({page, context, baseURL}) => {
      const w = p7World({tenants: [tenantFixture({security: {...tenantFixture().security, totp_enabled: true}}), tenantFixture({tenant_id: TENANT_B})]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await page.getByTestId("tenant-reset").click();
      const dialog = dialogOf(page, P("tenant.reset.title"));
      await dialog.getByTestId("reset-kind-password").click();
      await pickReason(page, lang as Lang, dialog, "user_request");
      await dialog.getByRole("button", {name: P("tenant.reset.confirm")}).click();
      const result = page.getByRole("dialog", {name: P("tenant.secret.reset.title")});
      await expect(result.getByText("Fixture-One-Time-9")).toBeVisible();
      // Done on a value that was never copied asks first, so "I have saved it" is ticked: the dialog then closes.
      await result.getByRole("checkbox", {name: adm(lang as Lang, "result.saved")}).locator("xpath=ancestor::label").click();
      await result.getByRole("button", {name: commonText(lang as Lang, "done")}).click();
      await expect(page.getByText("Fixture-One-Time-9")).toHaveCount(0);
    });

    // FE 8.10: "Issue the one-time password again" is offered while such a password is live, and takes nearly the whole card of a 360 px phone. The shell scrolls its
    // main column. The label still fits on one line here, so the width cannot tell whether the button may wrap on a narrower phone: its computed white-space does.
    test("at 360 px the Security tab does not scroll sideways, and the re-issue button may wrap", async ({page, context, baseURL}) => {
      const security = {...tenantFixture().security, one_time_password_expires_at: new Date(Date.now() + 24 * 3_600_000).toISOString()};
      const w = p7World({tenants: [tenantFixture({security})]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await page.setViewportSize({width: 360, height: 780});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await expect(page.getByTestId("tenant-reissue")).toBeVisible();
      await expect(page.getByTestId("tenant-reissue")).toHaveCSS("white-space", "normal");
      expect(await page.locator(".app-layout__main").evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
    });

    test("a user with no second factor is told to use the forgotten-password path, not given a secret", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await page.getByTestId("tenant-reset").click();
      const dialog = dialogOf(page, P("tenant.reset.title"));
      await dialog.getByTestId("reset-kind-password").click();
      await pickReason(page, lang as Lang, dialog);
      await dialog.getByRole("button", {name: P("tenant.reset.confirm")}).click();
      await expect(dialog.getByRole("alert")).toBeVisible();
      expect(w.p7.state.writes).not.toContain("POST /tenants/{tenant_id}/users/{user_id}:reset");
    });

    test("Delete asks the phone number and the step-up code, then the page shows the erasure with its undo", async ({page, context, baseURL}) => {
      const w = p7World({stepUp: true});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await headerAction(page, lang as Lang, P("tenant.actions.delete"));
      const dialog = dialogOf(page, P("tenant.delete.title"));
      await expect(dialog.getByRole("button", {name: P("tenant.delete.confirm")})).toBeDisabled();
      await pickReason(page, lang as Lang, dialog, "legal");
      await dialog.getByTestId("delete-phone").fill("09120001001");
      await dialog.getByRole("button", {name: P("tenant.delete.confirm")}).click();
      await typeCode(page, "totp_code", CODE);
      await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-status", "deleting");
      expect(w.p7.state.writes).toContain("POST /tenants/{tenant_id}:delete");
    });

    // p7-admin-ops 5.11 (review ACCOUNT-C5-4): a suspended account takes no sign-in, so what the hold refuses stays refused until it is activated. Catches: the
    // sentence left out of the dialog, or said of an account the hold is not on.
    for (const {what, signedIn} of [
      {what: "a used account", signedIn: true},
      {what: "an account nobody had signed in to", signedIn: false},
    ]) {
      test(`Take the deletion back of a suspended account, ${what}`, async ({page, context, baseURL}) => {
        const erasure = {
          requested_at: new Date(Date.now() - 3_600_000).toISOString(),
          requested_by: "admin" as const,
          keep_analytics: false,
          undo_until: new Date(Date.now() + 86_400_000).toISOString(),
          returns_suspended: true,
        };
        const tenant = tenantFixture({status: "deleting", erasure});
        if (!signedIn) delete tenant.last_login_at;
        const w = p7World({tenants: [tenant]});
        await openAdmin(context, baseURL, {handlers: w.handlers});
        await open(page);
        await headerAction(page, lang as Lang, P("tenant.actions.undelete"));
        const dialog = dialogOf(page, P("tenant.undelete.title"));
        await expect(dialog).toContainText(P("tenant.undelete.textSuspended"));
        const sentence = dialog.getByText(P("tenant.undelete.activateFirst"));
        await expect(sentence).toHaveCount(signedIn ? 1 : 0);
      });
    }

    test("two tenants: the page of A reads A only, and a write of A moves nothing of B", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-tenant", TENANT_A);
      expect(w.p7.state.tenantReads.every((path) => !path.includes(TENANT_B))).toBe(true);
      const before = JSON.stringify(w.p7.state.tenants.find((t) => t.tenant_id === TENANT_B));
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await page.getByTestId("tenant-logout").click();
      const dialog = dialogOf(page, P("tenant.logout.title"));
      await pickReason(page, lang as Lang, dialog);
      await dialog.getByRole("button", {name: P("tenant.logout.confirm")}).click();
      await expect.poll(() => w.p7.state.writes).toContain("POST /tenants/{tenant_id}/users/{user_id}:logout");
      expect(JSON.stringify(w.p7.state.tenants.find((t) => t.tenant_id === TENANT_B))).toBe(before);
    });

    // p7-admin-ops 6.5 (T-336): the admin range. Confirm stays off until the cidr reads and the reason is picked; with no recent press the page says so and still
    // lets the server decide; a press inside the range lists it; a refusal reads in words under the form; a range that holds a node's address links to the Nodes page.
    test("Add a range: blocked until the cidr and the reason are set, then sends the cidr and the reason and refreshes the claims", async ({page, context, baseURL}) => {
      const endpoint = "00000000-0000-4000-8000-0000000a2001";
      const press = claimFixture({id: "10000000-0000-4000-8000-0000000000c1", cidr: "203.0.113.9/32", source: "link", proven_at: new Date(Date.now() - 3_600_000).toISOString()});
      const w = p7World({tenants: [tenantFixture({claims: [press]}), tenantFixture({tenant_id: TENANT_B, user_id: "00000000-0000-4000-8000-0000000b1001", endpoints: [], claims: []})]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.endpoints")}).click();
      await page.getByTestId(`range-${endpoint}`).click();
      const dialog = dialogOf(page, P("tenant.range.title"));
      await expect(dialog).toBeVisible();
      const confirm = dialog.getByRole("button", {name: P("tenant.range.confirm")});
      await expect(confirm).toBeDisabled();
      await dialog.getByTestId("range-cidr").fill("203.0.113.5/24");
      await pickReason(page, lang as Lang, dialog, "support");
      // A host bit after the width is not a range: the reason alone does not open Confirm.
      await expect(confirm).toBeDisabled();
      await dialog.getByTestId("range-cidr").fill("198.51.100.0/24");
      await expect(dialog.getByTestId("range-no-press")).toBeVisible();
      await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
      await expect(dialog.getByTestId("range-presses")).toContainText("203.0.113.9/32");
      await expect(confirm).toBeEnabled();
      await confirm.click();
      await expect.poll(() => w.p7.state.writes).toContain("POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims");
      const sent = w.p7.state.bodies["POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims"]![0] as Record<string, unknown>;
      expect(sent.cidr).toBe("203.0.113.0/24");
      expect(sent.reason).toBe("support");
      expect(JSON.stringify(w.p7.state.tenants.find((t) => t.tenant_id === TENANT_B))).not.toContain("203.0.113");
      // The dialog closes and the page reads the account again: the range is a claim of the Endpoint and the press it absorbed is released, in the words of the language.
      await expect(dialog).toBeHidden();
      await expect(page.getByTestId("tenant-claims")).toContainText("203.0.113.0/24");
      await expect(page.getByTestId(`claim-${press.id}`)).toContainText(P("claims.state.released"));
    });

    test("Add a range: the form follows the direction of the language, keeps the address left to right, and Escape sends nothing", async ({page, context, baseURL}) => {
      const endpoint = "00000000-0000-4000-8000-0000000a2001";
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await expect(page.locator("html")).toHaveAttribute("dir", dir);
      await page.getByRole("tab", {name: P("tenant.tabs.endpoints")}).click();
      await expect(page.getByTestId(`range-${endpoint}`)).toHaveText(P("tenant.range.button"));
      await page.getByTestId(`range-${endpoint}`).click();
      const dialog = dialogOf(page, P("tenant.range.title"));
      await expect(dialog).toBeVisible();
      // An address is Latin and left to right in both languages, while the labels around it follow the page.
      await expect(dialog.getByTestId("range-cidr")).toHaveAttribute("dir", "ltr");
      await expect(dialog.getByText(P("tenant.range.cidr"), {exact: true})).toBeVisible();
      await expect(dialog.getByTestId("range-no-press")).toHaveText(P("tenant.range.pressedNone"));
      await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
      await pickReason(page, lang as Lang, dialog, "support");
      await expect(dialog.getByRole("button", {name: P("tenant.range.confirm")})).toBeEnabled();
      // The reason list closes first (its popover takes the first Escape while it is still on its way out, which left the dialog open in the run of the fa page), then Escape is the dialog's.
      await expect(page.getByRole("listbox")).toHaveCount(0);
      await page.keyboard.press("Escape");
      await expect(dialog).toBeHidden();
      expect(w.p7.state.writes).not.toContain("POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims");
      expect(w.p7.state.tenants[0]!.claims).toEqual([]);
    });

    // The answers of the route that the page shows under the form, each in the words of its code and in the language of the page. The dialog stays open, so the admin can
    // change the cidr and try again, and nothing of the account moves.
    const RANGE_ROUTE = "POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims" as const;
    const L = lang as Lang;
    const field = (code: string, name = "cidr") => err(422, "validation_failed", {fields: [{name, code}]});
    const REFUSALS: {name: string; reply: ReturnType<typeof err>; shows: [testId: string, text: string][]}[] = [
      {name: "409 ip_not_proven", reply: err(409, "ip_not_proven"), shows: [["action-error", errText(L, "ip_not_proven")]]},
      {name: "409 ip_unavailable", reply: err(409, "ip_unavailable"), shows: [["action-error", errText(L, "ip_unavailable")], ["range-unavailable", P("tenant.range.unavailable")]]},
      {name: "422 cidr out_of_range", reply: field("out_of_range"), shows: [["range-fields", adm(L, "fieldErrors.out_of_range")]]},
      {name: "422 cidr reserved_range", reply: field("reserved_range"), shows: [["range-fields", errText(L, "fields.reserved_range")]]},
      {name: "422 cidr unsupported_family", reply: field("unsupported_family"), shows: [["range-fields", errText(L, "fields.unsupported_family")]]},
      {name: "422 max_ip_claims exceeded", reply: field("exceeded", "max_ip_claims"), shows: [["range-fields", errText(L, "fields.exceeded")]]},
    ];
    for (const refusal of REFUSALS) {
      test(`Add a range: ${refusal.name} is shown in words under the form and moves nothing`, async ({page, context, baseURL}) => {
        const endpoint = "00000000-0000-4000-8000-0000000a2001";
        const w = p7World();
        let asked = 0;
        await openAdmin(context, baseURL, {
          handlers: {
            ...w.handlers,
            [RANGE_ROUTE]: () => {
              asked += 1;
              return refusal.reply;
            },
          },
        });
        await open(page);
        await page.getByRole("tab", {name: P("tenant.tabs.endpoints")}).click();
        await page.getByTestId(`range-${endpoint}`).click();
        const dialog = dialogOf(page, P("tenant.range.title"));
        await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
        await pickReason(page, L, dialog, "support");
        await dialog.getByRole("button", {name: P("tenant.range.confirm")}).click();
        for (const [testId, text] of refusal.shows) await expect(dialog.getByTestId(testId)).toContainText(text);
        await expect(dialog).toBeVisible();
        expect(asked).toBe(1);
        expect(w.p7.state.tenants[0]!.claims).toEqual([]);
        // An answer that is not the node's names no node and offers no link to the Nodes page.
        await expect(dialog.getByTestId("range-node-link")).toHaveCount(0);
      });
    }

    test("Add a range: at 360 px each press shows its address and time, Check again reads the account, and nothing scrolls sideways", async ({page, context, baseURL}) => {
      const endpoint = "00000000-0000-4000-8000-0000000a2001";
      const press = claimFixture({endpoint_id: endpoint, cidr: "203.0.113.9/32", source: "link", proven_at: new Date(Date.now() - 3_600_000).toISOString()});
      const w = p7World({tenants: [tenantFixture({claims: []})]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await page.setViewportSize({width: 360, height: 780});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.endpoints")}).click();
      await page.getByTestId(`range-${endpoint}`).click();
      const dialog = dialogOf(page, P("tenant.range.title"));
      await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
      await expect(dialog.getByTestId("range-no-press")).toBeVisible();
      // The user opens the link while the dialog is open.
      w.p7.state.tenants = [tenantFixture({claims: [press]})];
      await dialog.getByRole("button", {name: P("tenant.range.checkAgain")}).click();
      await expect(dialog.getByTestId("range-presses")).toContainText("203.0.113.9/32");
      await expect(dialog.getByTestId("range-presses").locator("time")).toBeVisible();
      expect(await dialog.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
    });

    // Through the model, not a canned answer: no press of this Endpoint's link in the last day is the route's own 409 `ip_not_proven`, shown in words.
    test("Add a range: with no press inside the range the model refuses it and the page says what to ask the user", async ({page, context, baseURL}) => {
      const endpoint = "00000000-0000-4000-8000-0000000a2001";
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.endpoints")}).click();
      await page.getByTestId(`range-${endpoint}`).click();
      const dialog = dialogOf(page, P("tenant.range.title"));
      await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
      await pickReason(page, L, dialog, "support");
      await dialog.getByRole("button", {name: P("tenant.range.confirm")}).click();
      await expect(dialog.getByTestId("action-error")).toHaveText(errText(L, "ip_not_proven"));
      // A refusal is not a write: the mock records only the writes it took, so the route is absent and the account is as it was.
      expect(w.p7.state.writes).not.toContain(RANGE_ROUTE);
      expect(w.p7.state.tenants[0]!.claims).toEqual([]);
    });

    test("Add a range: a press that is not there is refused in words, and a node's address links to the Nodes page", async ({page, context, baseURL}) => {
      const endpoint = "00000000-0000-4000-8000-0000000a2001";
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await open(page);
      await page.getByRole("tab", {name: P("tenant.tabs.endpoints")}).click();
      await page.getByTestId(`range-${endpoint}`).click();
      const dialog = dialogOf(page, P("tenant.range.title"));
      await dialog.getByTestId("range-cidr").fill("93.184.216.0/24");
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByRole("button", {name: P("tenant.range.confirm")}).click();
      await expect(dialog.getByTestId("range-node")).toContainText(adm(lang as Lang, "fieldErrors.node_address"));
      await expect(dialog.getByTestId("range-node-link")).toHaveText(P("tenant.range.nodesLink"));
      await expect(dialog.getByTestId("range-node-link")).toHaveAttribute("href", /\/nodes$/);
      // The body names no node, and the plain "not available" line is not shown beside the node's.
      await expect(dialog.getByTestId("range-unavailable")).toHaveCount(0);
      expect(w.p7.state.tenants[0]!.claims).toEqual([]);
    });

    // p7-admin-ops 5.6 (T-335): the state filter, the link to the user of a used invite, and "Make a new link" with its dialog and result.
    test("Invites: the filter asks for its state, a used invite links to its user, and a new link is made and shown once", async ({page, context, baseURL}) => {
      const pending = inviteFixture({id: "10000000-0000-4000-8000-0000000000b1", phone_e164: "+989350002001"});
      const expired = inviteFixture({id: "10000000-0000-4000-8000-0000000000b2", phone_e164: "+989350002002", state: "expired"});
      const used = inviteFixture({id: "10000000-0000-4000-8000-0000000000b3", phone_e164: "+989350002003", state: "used", accepted_tenant_id: TENANT_B});
      const w = p7World({invites: [pending, expired, used]});
      // The list handler of the model, wrapped to record which state each read asked for: the filter must reach the server, not hide rows in the page.
      const asked: (string | null)[] = [];
      const list = w.p7.handlers["GET /invites"]!;
      await openAdmin(context, baseURL, {
        handlers: {
          ...w.handlers,
          "GET /invites": (call, state) => {
            asked.push(call.query.get("state"));
            return list(call, state);
          },
        },
      });
      await gotoShell(page, lang as Lang, "/invites", adm(lang as Lang, "pages.invites.title"));
      const grid = page.getByRole("grid", {name: adm(lang as Lang, "invites.gridLabel")});
      await expect(grid.getByRole("row")).toHaveCount(4);
      // A used invite has the link to its user, and no other row has one; Make a new link is for a pending and an expired invite only.
      await expect(page.getByTestId(`invite-user-${used.id}`)).toHaveAttribute("href", new RegExp(`/users/${TENANT_B}$`));
      await expect(page.getByTestId(`invite-user-${pending.id}`)).toHaveCount(0);
      await expect(page.getByTestId(`invite-renew-${pending.id}`)).toBeVisible();
      await expect(page.getByTestId(`invite-renew-${expired.id}`)).toBeVisible();
      await expect(page.getByTestId(`invite-renew-${used.id}`)).toHaveCount(0);

      // The filter: "Used" sends state=used and the grid holds that row only.
      await page.getByTestId("invites-filter").getByRole("button").click();
      await page.getByRole("option", {name: adm(lang as Lang, "invites.state.used")}).click();
      await expect.poll(() => asked).toContain("used");
      await expect(grid.getByRole("row")).toHaveCount(2);
      await expect(grid.getByRole("row").nth(1)).toContainText("+989350002003");
      await page.getByTestId("invites-filter").getByRole("button").click();
      await page.getByRole("option", {name: P("invites.all")}).click();
      await expect(grid.getByRole("row")).toHaveCount(4);

      // Make a new link: the dialog says the old link stops, the call is the :renew of that invite and nothing else, and the result shows the link.
      await page.getByTestId(`invite-renew-${pending.id}`).click();
      const dialog = dialogOf(page, P("invites.renew.title"));
      await expect(dialog).toBeVisible();
      expect(w.p7.state.writes).not.toContain("POST /invites/{id}:renew");
      await dialog.getByTestId("renew-confirm").click();
      await expect.poll(() => w.p7.state.writes).toContain("POST /invites/{id}:renew");
      const result = page.getByRole("dialog", {name: adm(lang as Lang, "invites.result.title")});
      await expect(result).toBeVisible();
      await expect(result.getByTestId("one-time-link")).toHaveText("https://panel.example.ir/invite#renewed-fixture");
      // The old invite is revoked by the renewal, and the grid read again shows it so; the other rows are as they were.
      expect(w.p7.state.invites.find((i) => i.id === pending.id)?.state).toBe("revoked");
      expect(w.p7.state.invites.find((i) => i.id === expired.id)?.state).toBe("expired");
      expect(w.p7.state.invites.find((i) => i.id === used.id)?.state).toBe("used");
      await result.getByRole("checkbox", {name: adm(lang as Lang, "result.saved")}).locator("xpath=ancestor::label").click();
      await result.getByRole("button", {name: commonText(lang as Lang, "done")}).click();
      await expect(page.getByTestId("one-time-link")).toHaveCount(0);
      // The list was read again: the made link is a new pending row beside the three that were there.
      await expect(grid.getByRole("row")).toHaveCount(5);
    });
  });
}
