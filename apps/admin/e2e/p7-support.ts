import {createP7Mock, type P7MockState} from "@ctrlz/api-client/testing/p7Mock.ts";
import type {Locator, Page} from "@playwright/test";
import {expect} from "@ctrlz/ui/testing/guard.ts";

import {p7Text, type Handlers, type Lang} from "./admin-support.ts";

// Shared by the P7 admin specs (users-actions, plans, claims, announcements, feedback and the smoke screens) and written for the mock of
// `api-client/testing/p7Mock.ts`, which answers the routes B2 to B6 will build. Nothing here runs a server of its own.

export const CODE = "123456";

export function p7World(over: Partial<P7MockState> = {}) {
  const p7 = createP7Mock(over);
  return {p7, handlers: p7.handlers as Handlers};
}

/** The dialog that is open, found by its title. */
export const dialogOf = (page: Page, title: string) => page.getByRole("dialog", {name: title});

/** Picks a reason in an open reason dialog: a Select's button is named by its value and then its label, so the label is the end of the name. */
export async function pickReason(page: Page, lang: Lang, dialog: Locator, id: "user_request" | "support" | "abuse" | "payment" | "security" | "legal" | "test" | "other" = "support") {
  await dialog.getByRole("button", {name: new RegExp(`${p7Text(lang, "reason.label")}$`)}).click();
  await page.getByRole("option", {name: p7Text(lang, `reason.${id}`)}).click();
}

export const p7Heading = async (page: Page, title: string) => expect(page.getByRole("heading", {level: 1, name: title})).toBeVisible();
