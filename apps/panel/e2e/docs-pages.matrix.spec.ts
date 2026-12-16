import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import enShell from "../../../packages/i18n/messages/en/shell.json";
import faShell from "../../../packages/i18n/messages/fa/shell.json";
import {openProfiles} from "./profiles-support.ts";

// The guide of the panel (p7 11, X5): the fixture page and the index render in the project's language, direction and theme, have no sideways
// scroll at 375, carry dark text on the accent and have no serious or critical axe violation (13.1). A2 adds the real pages to the same list.

const PAGES = [
  {name: "docs-index", path: "/docs"},
  {name: "docs-guide-welcome", path: "/docs/guide/welcome"},
];

for (const page_ of PAGES) {
  test(`${page_.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    await openProfiles(context, baseURL, {theme: matrix!.theme});
    const response = await page.goto(`/${matrix!.lang}${page_.path}`);
    await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `panel-${page_.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}

test("a page that is not in the manifest is the Not found screen, in the language of the path", async ({page, context, baseURL, matrix}) => {
  expect(matrix).not.toBeNull();
  await openProfiles(context, baseURL, {theme: matrix!.theme});
  await page.goto(`/${matrix!.lang}/docs/guide/no-such-page`);
  // The screen, not the status of the first answer: a page of the shell is served as 200, because the session gate draws a skeleton on the server,
  // so the server render never reads the page and its notFound() is seen after hydration (spec 8.7: the page appears after client recovery).
  // The screen is the contract of p7 11.1, and it is the same screen as an unknown path (shell.spec).
  const shell = matrix!.lang === "fa" ? faShell : enShell;
  await expect(page.locator(".empty-state__title")).toHaveText(shell.notFound.title);
  // The shell is on the screen: the sidebar from 768 up, and at 375 the sidebar is hidden and the menu button that opens it is shown (shell.spec).
  if (matrix!.width >= 768) await expect(page.locator("aside.sidebar")).toBeVisible();
  else {
    await expect(page.locator("aside.sidebar")).toBeHidden();
    await expect(page.getByRole("button", {name: shell.sidebar.openMenu})).toBeVisible();
  }
  await expect(page.getByRole("link", {name: shell.notFound.home})).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", matrix!.lang);
  await expect(page.getByRole("navigation", {name: (matrix!.lang === "fa" ? faDocs : enDocs).nav.onThisPage})).toHaveCount(0);
});

test("the guide page shows the heading anchors and a contents block that links to them", async ({page, context, baseURL, matrix}) => {
  expect(matrix).not.toBeNull();
  const t = (matrix!.lang === "fa" ? faDocs : enDocs).nav.onThisPage;
  await openProfiles(context, baseURL, {theme: matrix!.theme});
  await page.goto(`/${matrix!.lang}/docs/guide/welcome`);
  const contents = page.getByRole("navigation", {name: t});
  await expect(contents).toBeVisible();
  const first = contents.getByRole("link").first();
  const href = await first.getAttribute("href");
  expect(href).toMatch(/^#[a-z0-9-]+$/);
  await expect(page.locator(href!)).toBeAttached();
});
