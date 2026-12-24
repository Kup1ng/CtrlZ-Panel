import {announcementFixture} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {banners, bell, LANGS, openBell, openWith, shell} from "./notices-support.ts";

// p7-admin-ops 8.1, 8.3 and FE 8.8 item 3 in mock mode (D1 group c): what the panel does with the members of an announcement, and the admin's maintenance
// notice on a tenant page. Written and not run here (D69); GitHub runs it.

const PERSIAN = {title: "تعمیر شبانه", body: "امشب سرویس چند دقیقه قطع می‌شود."};
const ENGLISH = {title_en: "Night maintenance", body_en: "The service stops for a few minutes tonight."};

for (const {lang} of LANGS) {
  test.describe(lang, () => {
    test("a banner announcement shows its own title and text in the person's language, as a warning when it is one (FE 8.8)", async ({page, context, baseURL}) => {
      const mock = await openWith(context, baseURL, {});
      mock.state.announcements = [announcementFixture({...PERSIAN, ...ENGLISH, severity: "warning", banner: true})];
      await page.goto(`/${lang}/profiles`);
      const banner = banners(page).first();
      const title = lang === "en" ? ENGLISH.title_en : PERSIAN.title;
      const body = lang === "en" ? ENGLISH.body_en : PERSIAN.body;
      await expect(banner).toContainText(title);
      await expect(banner).toContainText(body);
      // A warning announcement is the warning banner, and its words are the admin's, not the generic name of the kind.
      await expect(banner).toHaveClass(/alert--warning/);
      await expect(banner).not.toContainText(shell(lang, "bell.announcement"));
    });

    test("an announcement that is not a banner stays in the bell only, and one without a title is called Announcement", async ({page, context, baseURL}) => {
      const mock = await openWith(context, baseURL, {});
      mock.state.announcements = [announcementFixture({...PERSIAN, banner: false}), announcementFixture({body: "Plain text.", starts_at: "2026-11-02T00:00:00Z"})];
      await page.goto(`/${lang}/profiles`);
      // The second one has no `banner` member: a row from before the flag, which is a banner.
      await expect(banners(page)).toHaveCount(1);
      await expect(banners(page).first()).toContainText("Plain text.");
      await expect(banners(page).first()).toContainText(shell(lang, "bell.announcement"));
      await openBell(page);
      const dialog = page.getByRole("dialog");
      await expect(dialog).toContainText(PERSIAN.title);
      await expect(dialog).toContainText(shell(lang, "bell.announcement"));
      await expect(bell(page)).toBeVisible();
    });

    test("the admin's maintenance notice stands above Domain Test with the fixed sentence, and shows nothing when there is none (8.3)", async ({page, context, baseURL}) => {
      const mock = await openWith(context, baseURL, {});
      mock.on("GET /analytics/status", {
        body: {
          state: "ok",
          newest_ts: 1_700_000_000,
          retention: {raw_days: 30, aggregate_months: 12},
          floors: {endpoints: []},
          levels: {none: 0, some: 0, full: 0},
          realtime: {used: 0, max: 5},
          maintenance: {text: "Statistics are being rebuilt.", until: "2099-01-01T00:00:00Z"},
        },
      });
      await page.goto(`/${lang}/analytics/domain-test`);
      const notice = page.getByTestId("test-admin-maintenance");
      await expect(notice).toBeVisible();
      await expect(page.getByTestId("test-admin-maintenance-text")).toHaveText("Statistics are being rebuilt.");
      await expect(notice).toContainText(lang === "en" ? "DNS filtering is not affected." : "فیلترینگ DNS تحت تاثیر نیست.");
    });

    test("no maintenance notice is drawn when the status carries none", async ({page, context, baseURL}) => {
      await openWith(context, baseURL, {});
      await page.goto(`/${lang}/analytics/domain-test`);
      await expect(page.getByTestId("test-admin-maintenance")).toHaveCount(0);
    });
  });
}
