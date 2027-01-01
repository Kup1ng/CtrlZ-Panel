import {adminAnnouncementFixture, maintenanceFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, createTrigger, err, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {dialogOf, p7World, switchOf} from "./p7-support.ts";

// p7-admin-ops 13.7 `announcements.spec`: the Announcements page and its Maintenance tab on the mock of `p7Mock.ts`. A new announcement shows both
// previews and the reach before it is sent; one that has started takes new texts and a new end only; cancel stops a live one at once; the maintenance
// notice cannot be turned on without a text and is kept when it ends.

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`announcements, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);

    test("a new announcement shows the reach and both previews, then appears in the live tab", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/announcements", P("announcements.title"));
      await createTrigger(page, P("announcements.create")).click();
      const dialog = dialogOf(page, P("announcements.form.createTitle"));
      await expect(dialog.getByTestId("announcement-save")).toBeDisabled();
      await dialog.getByTestId("announcement-title").fill("Maintenance tonight");
      await dialog.getByTestId("announcement-body").fill("The panel will be slow for an hour.");
      await expect(dialog.getByTestId("announcement-reach")).toBeVisible();
      await expect(dialog.getByTestId("announcement-preview")).toBeVisible();
      await dialog.getByTestId("announcement-save").click();
      await expect.poll(() => w.p7.state.announcements.length).toBe(1);
      // It starts now, so it is live, and the page opens on Scheduled.
      await page.getByRole("tab", {name: P("announcements.tabs.live")}).click();
      await expect(page.getByText("Maintenance tonight")).toBeVisible();
    });

    test("one that has started says that only the texts and the end can change", async ({page, context, baseURL}) => {
      const live = adminAnnouncementFixture({banner: true});
      const w = p7World({announcements: [live]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/announcements?tab=live", P("announcements.title"));
      await page.getByTestId(`announcement-edit-${live.id}`).click();
      const dialog = dialogOf(page, P("announcements.form.editTitle"));
      await expect(dialog.getByTestId("announcement-started-note")).toBeVisible();
      await expect(dialog.getByRole("switch", {name: P("announcements.form.banner")})).toBeDisabled();
    });

    test("Cancel stops a live announcement and it leaves the live tab", async ({page, context, baseURL}) => {
      const live = adminAnnouncementFixture();
      const w = p7World({announcements: [live]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/announcements?tab=live", P("announcements.title"));
      await page.getByTestId(`announcement-cancel-${live.id}`).click();
      await dialogOf(page, P("announcements.cancelDialog.title")).getByTestId("announcement-cancel-confirm").click();
      await expect.poll(() => w.p7.state.announcements[0]!.state).toBe("cancelled");
      await expect(page.getByTestId(`announcement-cancel-${live.id}`)).toHaveCount(0);
    });

    test("Maintenance cannot be turned on without a text, and is saved with both texts", async ({page, context, baseURL}) => {
      const w = p7World();
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/announcements?tab=maintenance", P("announcements.title"));
      const panel = page.getByTestId("maintenance");
      await expect(panel).toBeVisible();
      await expect(page.getByTestId("maintenance-save")).toBeDisabled();
      await switchOf(panel, P("maintenance.switch")).click();
      await expect(panel).toContainText(P("maintenance.needText"));
      await panel.getByTestId("maintenance-text-fa").fill("نگه‌داری");
      await panel.getByTestId("maintenance-text-en").fill("Maintenance");
      await page.getByTestId("maintenance-save").click();
      await expect(page.getByTestId("maintenance-saved")).toBeVisible();
      expect(w.p7.state.maintenance.analytics).toBe(true);
    });

    // p7-admin-ops 8.3 (T-350): the two states of the Maintenance tab that the first case does not reach.
    test("Maintenance whose end has passed reads Ended with its texts kept, and Use the texts again turns it on with no end", async ({page, context, baseURL}) => {
      const yesterday = new Date(Date.now() - 86_400_000).toISOString();
      const w = p7World({maintenance: maintenanceFixture({analytics: true, active: false, text_fa: "نگه‌داری شبانه", text_en: "Night maintenance", until: yesterday})});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/announcements?tab=maintenance", P("announcements.title"));
      const panel = page.getByTestId("maintenance");
      // The end is behind us, so users see nothing: the state says Ended, the line says the texts are kept, and the fields hold them.
      await expect(panel).toHaveAttribute("data-state", "ended");
      await expect(page.getByTestId("maintenance-state")).toContainText(P("maintenance.state.ended"));
      await expect(page.getByTestId("maintenance-state")).toContainText(P("maintenance.endedText"));
      await expect(panel.getByTestId("maintenance-text-en")).toHaveValue("Night maintenance");
      await expect(panel.getByTestId("maintenance-text-fa")).toHaveValue("نگه‌داری شبانه");
      await expect(page.getByTestId("maintenance-save")).toBeDisabled();
      expect(w.p7.state.writes).not.toContain("PUT /settings/maintenance");
      // Use the texts again clears the old end, which makes the draft a change; saving it turns the notice on with no end.
      await page.getByTestId("maintenance-reuse").click();
      await expect(page.getByTestId("maintenance-save")).toBeEnabled();
      await expect(page.getByTestId("maintenance-reuse")).toHaveCount(0);
      await page.getByTestId("maintenance-save").click();
      await expect(page.getByTestId("maintenance-saved")).toBeVisible();
      await expect(panel).toHaveAttribute("data-state", "on");
      const sent = w.p7.state.bodies["PUT /settings/maintenance"] as Record<string, unknown>[];
      expect(sent).toHaveLength(1);
      expect(sent[0]).toMatchObject({analytics: true, text_en: "Night maintenance"});
      expect(sent[0]).not.toHaveProperty("until");
      expect(w.p7.state.maintenance.active).toBe(true);
    });

    test("a save that fails is said in the card, the fields keep what was typed, and the next save goes through", async ({page, context, baseURL}) => {
      const w = p7World();
      let calls = 0;
      const put = w.p7.handlers["PUT /settings/maintenance"]!;
      await openAdmin(context, baseURL, {
        handlers: {
          ...w.handlers,
          "PUT /settings/maintenance": (call, state) => (++calls === 1 ? err(503, "service_unavailable") : put(call, state)),
        },
      });
      await gotoShell(page, lang as Lang, "/announcements?tab=maintenance", P("announcements.title"));
      const panel = page.getByTestId("maintenance");
      await switchOf(panel, P("maintenance.switch")).click();
      await panel.getByTestId("maintenance-text-fa").fill("نگه‌داری");
      await panel.getByTestId("maintenance-text-en").fill("Maintenance");
      await page.getByTestId("maintenance-save").click();
      await expect(page.getByTestId("maintenance-error")).toBeVisible();
      await expect(page.getByTestId("maintenance-saved")).toHaveCount(0);
      // Nothing was saved and nothing typed was lost: the state is still Off, and the same save can be tried again.
      expect(w.p7.state.maintenance.analytics).toBe(false);
      await expect(panel).toHaveAttribute("data-state", "off");
      await expect(panel.getByTestId("maintenance-text-en")).toHaveValue("Maintenance");
      await expect(panel.getByTestId("maintenance-text-fa")).toHaveValue("نگه‌داری");
      await expect(page.getByTestId("maintenance-save")).toBeEnabled();
      await page.getByTestId("maintenance-save").click();
      await expect(page.getByTestId("maintenance-saved")).toBeVisible();
      await expect(page.getByTestId("maintenance-error")).toHaveCount(0);
      expect(w.p7.state.maintenance.analytics).toBe(true);
      expect(calls).toBe(2);
    });
  });
}
