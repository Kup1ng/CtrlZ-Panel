import {publicConfigFixture, securityNoticeFixture} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enAccount from "../../../packages/i18n/messages/en/account.json";
import faAccount from "../../../packages/i18n/messages/fa/account.json";
import enErrors from "../../../packages/i18n/messages/en/errors.json";
import faErrors from "../../../packages/i18n/messages/fa/errors.json";
import enShell from "../../../packages/i18n/messages/en/shell.json";
import faShell from "../../../packages/i18n/messages/fa/shell.json";
import {allowAccountErrors, gotoAccount, open, row} from "./account-support.ts";
import {allowAuthErrors, callsTo, field, gotoForm, LANGS, openAnonymous, submit, text} from "./auth-support.ts";
import {banners, openWith} from "./notices-support.ts";

// p1-auth 12.5: the panel of an installation with no SMS gateway (D167 item 16), which is a supported state and not a fault.
// Every control that needs a text message is gone or says what works instead. The flows of the pages that only an anonymous
// visitor sees are also asserted beside their own rows (login.spec.ts, forgot.spec.ts, invite.spec.ts, register.spec.ts).
// Each test names the mutation it catches. Mock mode (spec 17.1); the server's side is internal/api and internal/adminapi.

test.beforeEach(({guard}) => {
  allowAuthErrors(guard);
  allowAccountErrors(guard);
});

const ACCOUNT = {fa: faAccount, en: enAccount} as const;
const ERRORS = {fa: faErrors, en: enErrors} as const;
const SHELL = {fa: faShell, en: enShell} as const;
const PHONE = "09123456789";

/** `GET /auth/config` of an installation with no gateway. */
const noSms = (over: Parameters<typeof publicConfigFixture>[0] = {}) => ({
  "GET /auth/config": {body: publicConfigFixture({sms_available: false, ...over})},
});

for (const {lang, dir} of LANGS) {
  test.describe(`no SMS gateway, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 800}});
    const T = (path: string) => text(lang, path);
    const account = ACCOUNT[lang];
    const shell = SHELL[lang];
    const setPassword = ERRORS[lang].banners.setPassword;

    // Catches: a sign-up link that leads to a form whose code can never arrive.
    test("open registration: no link to it, and the page itself says why and offers no form", async ({page, context}) => {
      await openAnonymous(context, {}, {sms_available: false, registration_mode: "open"});
      await gotoForm(page, `/${lang}/login`);
      await expect(page.getByRole("link", {name: T("login.forgot")})).toBeVisible();
      await expect(page.getByRole("link", {name: T("login.register")})).toHaveCount(0);
      await page.goto(`/${lang}/register`);
      await expect(page.getByText(T("register.noSms"))).toBeVisible();
      await expect(page.locator("form")).toHaveCount(0);
      await expect(page.getByRole("link", {name: T("login.invite")})).toHaveCount(0);
    });

    // Catches: the number editor offered to a person who can receive neither of its two codes.
    test("Account: the number says who changes it and offers no editor; a user without a password is told what signs them in", async ({page, context, baseURL}) => {
      await open(context, baseURL, {me: {user: {has_password: false}}, handlers: noSms({passkey_enabled: false})});
      await gotoAccount(page, lang);
      await expect(row(page, "phone")).toContainText(account.phone.noSms);
      await expect(row(page, "phone").getByRole("button")).toHaveCount(0);
      await expect(row(page, "password")).toContainText(account.password.noneHintNoSms);
    });

    // Catches: a Send code button that answers 503 every time, and a passkey that would have worked left out.
    test("reauthentication with nothing but a text message says so; with a passkey it offers the passkey", async ({page, context, baseURL}) => {
      const none = await open(context, baseURL, {me: {user: {has_password: false}}, handlers: noSms({passkey_enabled: false})});
      await gotoAccount(page, lang);
      await row(page, "password").getByRole("button").first().click();
      const panel = row(page, "password").getByTestId("reauth-no-sms");
      await expect(panel).toContainText(account.reauth.noSms);
      await expect(row(page, "password").getByRole("button", {name: account.reauth.send})).toHaveCount(0);
      await expect(row(page, "password").locator("input")).toHaveCount(0);
      expect(callsTo(none, "POST", "/auth/reauth/otp/request")).toHaveLength(0);

      const second = await context.newPage();
      await open(context, baseURL, {me: {user: {has_password: false}, security: {passkeys: 1}}, handlers: noSms({passkey_enabled: true})});
      await gotoAccount(second, lang);
      await row(second, "password").getByRole("button").first().click();
      await expect(row(second, "password").getByTestId("reauth-no-sms")).toContainText(account.reauth.noSmsPasskey);
      await expect(row(second, "password").getByRole("button", {name: account.reauth.passkey})).toBeVisible();
    });

    // Catches: the advice to set up the one thing that lets an admin reset the password missing, or shown to a person who cannot
    // act on it, and the password banner sending a person who can prove nothing to a form that will refuse them.
    test("banners: the authenticator for who can set one up, and the administrator for who can prove nothing", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: noSms({passkey_enabled: false})});
      await page.goto(`/${lang}/profiles`);
      await expect(banners(page)).toHaveCount(1);
      await expect(banners(page)).toContainText(shell.banners.addAuthenticator.title);
      await expect(banners(page).getByRole("link")).toHaveAttribute("href", /\/preferences\/account#totp$/);

      const second = await context.newPage();
      await open(context, baseURL, {me: {user: {has_password: false}}, handlers: noSms({passkey_enabled: false})});
      await second.goto(`/${lang}/profiles`);
      await expect(banners(second)).toHaveCount(1);
      await expect(banners(second)).toContainText(setPassword.askAdmin);
      await expect(banners(second)).not.toContainText(shell.banners.addAuthenticator.title);

      const third = await context.newPage();
      await open(context, baseURL, {me: {user: {has_password: false}, security: {passkeys: 1}}, handlers: noSms({passkey_enabled: true})});
      await third.goto(`/${lang}/profiles`);
      await expect(banners(third)).toHaveCount(2);
      await expect(banners(third).filter({hasText: setPassword.text})).toHaveCount(1);
      await expect(banners(third).filter({hasText: shell.banners.addAuthenticator.title})).toHaveCount(1);
    });

    // Catches: either banner shown on an installation that does send text messages.
    test("with a gateway there is neither banner", async ({page, context, baseURL}) => {
      await open(context, baseURL, {me: {user: {has_password: false}}});
      await page.goto(`/${lang}/profiles`);
      await expect(page.locator(".shell-page")).toBeVisible();
      await expect(banners(page)).toHaveCount(0);
    });

    // Catches: the passkey notice sending a person to Forgot Password, which cannot send its code.
    test("the passkey notice names the administrator, not Forgot Password", async ({page, context, baseURL}) => {
      await openWith(context, baseURL, {notifications: [securityNoticeFixture()], handlers: noSms({passkey_enabled: true})});
      await page.goto(`/${lang}/profiles`);
      const notice = banners(page).filter({hasText: shell.bell.kinds.passkey_added.title});
      await expect(notice).toContainText(lang === "fa" ? "از مدیر بخواهید" : "ask your administrator to reset your passkeys");
      await expect(notice).not.toContainText(lang === "fa" ? "را فراموش کرده‌اید" : "use Forgot password");
    });

    // Catches: a person told to come back with an SMS code.
    test("Log out names a password or a passkey", async ({page, context, baseURL}) => {
      await open(context, baseURL, {handlers: noSms({passkey_enabled: true})});
      await page.goto(`/${lang}/profiles`);
      await page.getByRole("row", {name: lang === "fa" ? /تنظیمات/ : /Preferences/}).first().click();
      await page.getByRole("row", {name: lang === "fa" ? /خروج/ : /Log out/}).first().click();
      await expect(page.getByRole("alertdialog")).toContainText(shell.logout.textNoSms);
      await expect(page.getByRole("alertdialog")).not.toContainText(shell.logout.text);
    });

    // Catches: the only way offered for a lost authenticator being Forgot Password, which is closed here; and the recovery
    // field appearing without the password that the server asks beside it.
    test("forced password change: a recovery code takes the place of the lost authenticator, with the current password", async ({page, context, baseURL}) => {
      await open(context, baseURL, {me: {user: {must_reset: true}, security: {totp_enabled: true}}, handlers: noSms()});
      await gotoForm(page, `/${lang}/change-password`);
      await expect(page.getByText(T("changePassword.lostAuthenticatorNoSms"), {exact: true})).toBeVisible();
      await expect(page.getByText(T("changePassword.lostAuthenticator"), {exact: true})).toHaveCount(0);
      await page.getByRole("button", {name: T("changePassword.useRecovery")}).click();
      await expect(field(page, "recovery_code")).toBeVisible();
      await expect(field(page, "reauth_password")).toBeVisible();
      await expect(page.getByRole("button", {name: T("changePassword.useRecovery")})).toHaveCount(0);
    });
  });
}

// D167 item 16: text messages are Persian whatever the interface speaks. Catches: an English reader left to guess why the
// message is unreadable, or the line shown to a Persian reader, to whom it says nothing.
for (const {lang} of LANGS) {
  test(`a code step tells an ${lang === "en" ? "English reader the message is Persian" : "Persian reader nothing about the language"}`, async ({page, context}) => {
    await openAnonymous(context, {"POST /auth/otp/request": {status: 202, body: {challenge_id: "A".repeat(43), expires_in_s: 300, resend_after_s: 60}}});
    await gotoForm(page, `/${lang}/login?step=otp-phone`);
    await field(page, "phone").fill(PHONE);
    await submit(page).click();
    await expect(field(page, "code")).toBeVisible();
    const note = text("en", "fields.otp.persianMessage");
    if (lang === "en") await expect(page.getByText(note)).toBeVisible();
    else await expect(page.getByText(text("fa", "fields.otp.persianMessage"))).toHaveCount(0);
  });
}
