import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {openAnonymous} from "./auth-support.ts";

// p7 11.7 and 13.7: the free DNS page, signed out, in the 12 matrix projects. The cases of each state are in free-dns.spec.ts.

const PAIR = {enabled: true, primary_free_ip: "203.0.113.53", fallback_free_ip: "203.0.113.54"};

for (const state of [
  {name: "on", body: PAIR},
  {name: "off", body: {enabled: false}},
]) {
  test(`free-dns ${state.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    await openAnonymous(context, {"GET /public/free-dns": {body: state.body}});
    const response = await page.goto(`/${matrix!.lang}/free-dns`);
    await expect(page.getByRole("heading", {level: 1})).toBeVisible();
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `panel-free-dns-${state.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}
