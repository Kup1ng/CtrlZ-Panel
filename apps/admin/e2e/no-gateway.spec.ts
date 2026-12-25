import {templateFixture, gatewayFixture, inviteFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {TENANT_A, tenantFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {adm, allowAdminErrors, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {dialogOf, p7World, pickReason} from "./p7-support.ts";

// p1-auth 12.5: the console of an installation with no SMS gateway (D167 item 16). What needs a text message is not offered,
// and what takes its place is said where the admin meets the gap. Each test names the mutation it catches. Mock mode; what
// the server answers in this state is internal/adminapi (flow_no_gateway_test.go).

test.beforeEach(({guard}) => allowAdminErrors(guard));

const NO_SMS = {me: {sms_available: false}} as const;

for (const {lang, dir} of LANGS) {
  test.describe(`no SMS gateway, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string, values?: Record<string, string | number>) => adm(lang as Lang, path, values);
    const P = (path: string) => p7Text(lang as Lang, path);
    const goto = (page: Parameters<typeof gotoShell>[0], path: string, title: string) => gotoShell(page, lang as Lang, path, title);

    // Catches: an invite made for a person who can never finish it, or renewed, and the way that does work not offered.
    test("Invites offers no new invite and no renewal, says why, and leads to Create user", async ({page, context, baseURL}) => {
      const pending = inviteFixture();
      await openAdmin(context, baseURL, {...NO_SMS, handlers: {"GET /invites": {body: {items: [pending]}}}});
      await goto(page, "/invites", A("pages.invites.title"));
      await expect(page.getByTestId("invites-no-sms")).toContainText(A("invites.noSms.text"));
      await expect(page.getByRole("button", {name: A("invites.create.open")})).toHaveCount(0);
      await expect(page.getByTestId(`invite-renew-${pending.id}`)).toHaveCount(0);
      await page.getByRole("link", {name: A("invites.noSms.createUser")}).click();
      await expect(page.getByRole("dialog", {name: A("users.create.title")})).toBeVisible();
    });

    // Catches: a saved or typed address that opens the invite dialog the page no longer offers.
    test("the address of the invite dialog opens nothing", async ({page, context, baseURL}) => {
      await openAdmin(context, baseURL, NO_SMS);
      await goto(page, "/invites?dialog=createInvite", A("pages.invites.title"));
      await expect(page.getByTestId("invites-no-sms")).toBeVisible();
      await expect(page.getByRole("dialog")).toHaveCount(0);
    });

    // Catches: a registration mode that opens sign-up to nobody, saved without a word.
    test("Settings warns beside a registration mode that needs a text message, and not beside closed", async ({page, context, baseURL}) => {
      await openAdmin(context, baseURL, {...NO_SMS, handlers: {"GET /settings/registration": {body: {mode: "open", open_grace_days: 0, takeover_idle_days: 30}}}});
      await goto(page, "/settings", A("pages.settings.title"));
      await expect(page.getByTestId("registration-no-sms")).toContainText(A("settings.registration.noSms"));

      const closed = await context.newPage();
      await openAdmin(context, baseURL, {...NO_SMS, handlers: {"GET /settings/registration": {body: {mode: "closed", open_grace_days: 0, takeover_idle_days: 30}}}});
      await gotoShell(closed, lang as Lang, "/settings", A("pages.settings.title"));
      await expect(closed.getByText(A("settings.registration.modeText.closed"))).toBeVisible();
      await expect(closed.getByTestId("registration-no-sms")).toHaveCount(0);
    });

    // Catches: an installation with no gateway looking like one that is broken, and a second language offered for a message.
    test("the SMS page says no gateway is set up, and that every message is Persian", async ({page, context, baseURL}) => {
      await openAdmin(context, baseURL, {
        ...NO_SMS,
        handlers: {"GET /sms/gateways": {body: {items: [gatewayFixture({provider: "sms_ir", role: "disabled", configured: false})]}}, "GET /sms/templates": {body: {items: [templateFixture()]}}},
      });
      await goto(page, "/sms", A("pages.sms.title"));
      await expect(page.getByTestId("sms-not-set-up")).toContainText(A("sms.notSetUp"));
      await page.getByRole("tab", {name: A("sms.tabs.templates")}).click();
      await expect(page.getByText(A("sms.templates.persianOnly"))).toBeVisible();
    });

    // Catches: a reset that the server answers `use_forgot_password` offered to the admin, for a page that sends no code.
    test("a password reset of a user with no authenticator is stopped, with the reason", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {...NO_SMS, handlers: w.handlers});
      await gotoShell(page, lang as Lang, `/users/${TENANT_A}`, "+989120001001");
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await page.getByTestId("tenant-reset").click();
      const dialog = dialogOf(page, P("tenant.reset.title"));
      await dialog.getByTestId("reset-kind-password").click();
      await expect(dialog.getByTestId("reset-no-sms")).toContainText(P("tenant.reset.noSms.noSecondFactor"));
      await pickReason(page, lang as Lang, dialog, "user_request");
      await expect(dialog.getByRole("button", {name: P("tenant.reset.confirm")})).toBeDisabled();
      expect(w.p7.state.writes).not.toContain("POST /tenants/{tenant_id}/users/{user_id}:reset");
    });

    // Catches: the block reaching a user an administrator can reset.
    test("a password reset of a user with an authenticator goes through as before", async ({page, context, baseURL}) => {
      const w = p7World({tenants: [tenantFixture({security: {...tenantFixture().security, totp_enabled: true}})]});
      await openAdmin(context, baseURL, {...NO_SMS, handlers: w.handlers});
      await gotoShell(page, lang as Lang, `/users/${TENANT_A}`, "+989120001001");
      await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
      await page.getByTestId("tenant-reset").click();
      const dialog = dialogOf(page, P("tenant.reset.title"));
      await dialog.getByTestId("reset-kind-password").click();
      await expect(dialog.getByTestId("reset-no-sms")).toHaveCount(0);
      await pickReason(page, lang as Lang, dialog, "user_request");
      await expect(dialog.getByRole("button", {name: P("tenant.reset.confirm")})).toBeEnabled();
    });
  });
}
