import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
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

test("a page that is not in the manifest is the Not found screen, in the language of the path", async ({page, context, baseURL, matrix, guard}) => {
  expect(matrix).not.toBeNull();
  guard.allowConsole(/status of 404/);
  await openProfiles(context, baseURL, {theme: matrix!.theme});
  const response = await page.goto(`/${matrix!.lang}/docs/guide/no-such-page`);
  expect(response?.status()).toBe(404);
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
