import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {openAdmin} from "./admin-support.ts";

// The technical documentation of the admin app (p7 11, X5, X10): the index and the fixture page render in the project's language, direction and
// theme, with no sideways scroll at 375, dark text on the accent and no serious or critical axe violation. A2 adds the real pages to this list.

const PAGES = [
  {name: "docs-index", path: "/docs"},
  {name: "docs-tech-overview", path: "/docs/tech/overview"},
];

for (const entry of PAGES) {
  test(`${entry.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    await openAdmin(context, baseURL, {});
    const response = await page.goto(`/${matrix!.lang}${entry.path}`);
    await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `admin-${entry.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}

test("the technical documentation is behind the sign-in, like the rest of the admin app", async ({page, context, baseURL, matrix}) => {
  expect(matrix).not.toBeNull();
  await openAdmin(context, baseURL, {cookie: false});
  await page.goto(`/${matrix!.lang}/docs/tech/overview`);
  await expect(page).toHaveURL(/\/login/);
});
