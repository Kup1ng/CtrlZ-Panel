import {createP7Mock, type P7MockState} from "@ctrlz/api-client/testing/p7Mock.ts";
import type {Locator, Page} from "@playwright/test";
import {expect} from "@ctrlz/ui/testing/guard.ts";

import {p7Text, shellText, type Handlers, type Lang} from "./admin-support.ts";

// Shared by the P7 admin specs (users-actions, plans, claims, announcements, feedback and the smoke screens) and written for the mock of
// `api-client/testing/p7Mock.ts`, which answers the routes B2 to B6 will build. Nothing here runs a server of its own.

export const CODE = "123456";

export function p7World(over: Partial<P7MockState> = {}) {
  const p7 = createP7Mock(over);
  return {p7, handlers: p7.handlers as Handlers};
}

/**
 * The dialog that is open, found by its title. A form is a `dialog` and a confirmation (the reason dialogs, Cancel, Make default) is an `alertdialog`,
 * so both roles are tried; the title is in one of them only.
 */
export const dialogOf = (page: Page, title: string) => page.getByRole("alertdialog", {name: title}).or(page.getByRole("dialog", {name: title}));

/** An action of the page header: it lives in the "More options" menu, at every width (a lone action with `direct` would be a button of its own, and none of these is). */
export async function headerAction(page: Page, lang: Lang, label: string) {
  await page.locator(".page-header").getByRole("button", {name: shellText(lang, "header.more")}).click();
  await page.getByRole("menuitem", {name: label}).click();
}

/** What a click on a Switch must hit: its label (the root has no role, and the input is visually hidden). */
export const switchOf = (scope: Page | Locator, name: string) => scope.getByRole("switch", {name}).locator("xpath=ancestor::label");

/** Picks a reason in an open reason dialog: a Select's button is named by its value and then its label, so the label is the end of the name. */
export async function pickReason(page: Page, lang: Lang, dialog: Locator, id: "user_request" | "support" | "abuse" | "payment" | "security" | "legal" | "test" | "other" = "support") {
  await dialog.getByRole("button", {name: new RegExp(`${p7Text(lang, "reason.label")}$`)}).click();
  await page.getByRole("option", {name: p7Text(lang, `reason.${id}`)}).click();
}

export const p7Heading = async (page: Page, title: string) => expect(page.getByRole("heading", {level: 1, name: title})).toBeVisible();
