import {UPGRADE_NODE_A, UPGRADE_NODE_B, upgradeClosedFixture, upgradeFixture, upgradeStoppedFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {p7World} from "./p7-support.ts";

// p7-admin-ops 10.7 `upgrade.spec`: the Upgrade page on the mock of `p7Mock.ts`, read only. The six states, a node that is below the target it was asked for (and not a node whose
// bundle number differs from the name of the panel release), the words of the closed way back and of the steps, the restore line that replaces the rollback when the way is closed
// by `min_code`, and that the page writes nothing.

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`upgrade, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);

    test("an up to date panel shows the release, no node as behind, and the rollback as open", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/upgrade", P("upgrade.title"));
      await expect(page.getByTestId("upgrade-page")).toHaveAttribute("data-state", "up_to_date");
      await expect(page.getByTestId("upgrade-state-chip")).toHaveText(P("upgrade.state.up_to_date"));
      await expect(page.getByTestId("upgrade-state")).toContainText("26.12.0");
      // The node versions are bundle numbers, the release a dotted name: they are never compared with each other.
      await expect(page.getByTestId(`upgrade-node-${UPGRADE_NODE_A}`)).toHaveAttribute("data-behind", "false");
      await expect(page.getByTestId(`upgrade-node-${UPGRADE_NODE_B}`)).toHaveAttribute("data-behind", "false");
      await expect(page.getByTestId("rollback-open")).toBeVisible();
      await expect(page.getByTestId("rollback-closed")).toHaveCount(0);
      await expect(page.getByTestId("upgrade-run")).toContainText(P("upgrade.run.none"));
      expect(w.p7.state.writes).toEqual([]);
    });

    test("a run stopped at a node marks the node below its target and names the step that failed", async ({page, context, baseURL}) => {
      const w = p7World({upgrade: upgradeStoppedFixture()});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/upgrade", P("upgrade.title"));
      await expect(page.getByTestId("upgrade-page")).toHaveAttribute("data-state", "stopped_at_node");
      await expect(page.getByTestId(`upgrade-node-${UPGRADE_NODE_A}`)).toHaveAttribute("data-behind", "false");
      await expect(page.getByTestId(`upgrade-node-${UPGRADE_NODE_B}`)).toHaveAttribute("data-behind", "true");
      await expect(page.getByTestId(`upgrade-node-${UPGRADE_NODE_B}`)).toContainText(P("upgrade.nodes.state.rolled_back"));
      await expect(page.getByTestId("upgrade-step-nodes")).toHaveText(P("upgrade.run.steps.nodes"));
      await expect(page.getByTestId("upgrade-steps").locator("li[data-state=failed]")).toHaveCount(1);
      await expect(page.getByTestId("upgrade-state")).toContainText("26.12.1");
    });

    test("a way back closed by the schema says why and offers the restore line instead of the rollback", async ({page, context, baseURL}) => {
      const w = p7World({upgrade: upgradeClosedFixture()});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/upgrade", P("upgrade.title"));
      await expect(page.getByTestId("upgrade-page")).toHaveAttribute("data-state", "rollback_closed");
      await expect(page.getByTestId("rollback-closed-reason")).toHaveText(P("upgrade.rollback.reasons.min_code"));
      await expect(page.getByTestId("upgrade-commands")).toContainText("restore full --release 26.11.0");
      await expect(page.getByTestId("upgrade-commands")).not.toContainText("ctrlz rollback");
      await expect(page.getByTestId("upgrade-steps").getByRole("listitem")).toHaveCount(7);
    });

    test("a word this build does not know is shown as it came", async ({page, context, baseURL}) => {
      const w = p7World({upgrade: upgradeFixture({state: "rollback_closed", rollback_open: false, rollback_closed_reason: "future_word"})});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/upgrade", P("upgrade.title"));
      await expect(page.getByTestId("rollback-closed-reason")).toHaveText("future_word");
    });
  });
}
