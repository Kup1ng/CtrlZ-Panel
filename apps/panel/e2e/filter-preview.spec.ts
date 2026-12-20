import type {Page} from "@playwright/test";
import {previewResultFixture} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {LANGS, PROFILE, openProfiles, profilePath, radioRow, text, type Lang} from "./profiles-support.ts";

// P5 package C5, the filter-mode preview dialog, in mock mode (spec p5-analytics 9.2, 11.7 `filter-preview.spec.ts`, T-151 to T-153). Home has two Endpoints at the
// Full level, so a mode choice opens the preview; the mock runs a job on the first read and ends it on the second, which the dialog asks 2 s apart.

test.use({viewport: {width: 1280, height: 800}});

const NAMES = {fa: {malware: "بدافزار"}, en: {malware: "Malware"}} as const;
const P = (lang: Lang, key: string, values: Record<string, string | number> = {}) => text(lang, "profiles", `filters.preview.${key}`, values);
const link = (lang: Lang, profile: string = PROFILE.home, mode = "balanced") => `${profilePath(lang, profile, "filters")}?filterDialog=preview:malware:${mode}`;
const dialogOf = (page: Page) => page.getByTestId("filter-preview");
const run = (page: Page, lang: Lang) => page.getByRole("button", {name: P(lang, "run")}).click();
// `text()` fills plain arguments only, and this label is an ICU plural in English and a number in Persian, which the page writes in Persian digits.
const daysName = (lang: Lang, n: number) => (lang === "fa" ? `${new Intl.NumberFormat("fa-IR").format(n)} روز` : `${n} ${n === 1 ? "day" : "days"}`);
const headline = (page: Page) => page.getByTestId("preview-headline");
const RESULT = {timeout: 20_000} as const;
const POST = "POST /profiles/{id}/filters/{filter_id}/preview" as const;

for (const {lang} of LANGS) {
  test.describe(lang, () => {
    test("T-147, T-151: on a profile with a Full Endpoint a mode choice opens the preview and writes nothing", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(profilePath(lang, PROFILE.home, "filters"));
      await page.waitForLoadState("networkidle");
      await page.getByRole("button", {name: text(lang, "profiles", "filters.modeButton", {name: NAMES[lang].malware, mode: text(lang, "profiles", "filters.modes.strict.name")})}).click();
      await radioRow(page, text(lang, "profiles", "filters.modes.balanced.name")).click();
      await expect(page).toHaveURL(/filterDialog=preview(%3A|:)malware(%3A|:)balanced/);
      await expect(page.getByRole("dialog", {name: P(lang, "title", {name: NAMES[lang].malware})})).toBeVisible();
      await expect(dialogOf(page)).toContainText(P(lang, "change", {from: text(lang, "profiles", "filters.modes.strict.name"), to: text(lang, "profiles", "filters.modes.balanced.name")}));
      // Opening asked for nothing and wrote nothing: a run is a press.
      expect(mock.count(POST)).toBe(0);
      expect(mock.screens.filters.get(PROFILE.home)?.find((f) => f.filter_id === "malware")?.mode).toBe("strict");
      // Back closes it.
      await page.goBack();
      await expect(dialogOf(page)).toHaveCount(0);
    });

    test("T-151, T-152: Run asks for the chosen period, shows the share, the numbers, the chart and the changed names, and a reload finds the same job", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(link(lang));
      await page.getByRole("radio", {name: daysName(lang, 3)}).click();
      await run(page, lang);
      await expect(page.getByTestId("preview-running")).toBeVisible();
      await expect(headline(page)).toBeVisible(RESULT);
      expect(mock.count(POST)).toBe(1);
      const job = [...mock.screens.previews.values()][0]!.job;
      expect(job).toMatchObject({filter_id: "malware", from_mode: "strict", to_mode: "balanced", window_days: 3});
      await expect(page).toHaveURL(new RegExp(`${job.id}`));
      await expect(page.getByTestId("preview-chart")).toBeVisible();
      await expect(page.getByTestId("preview-row")).toHaveCount(8);
      await expect(page.getByTestId("preview-partial")).toHaveCount(0);
      // The decided-by-rule count and the share are on the page.
      await expect(dialogOf(page)).toContainText(P(lang, "stats.byRule"));
      await page.reload();
      await expect(headline(page)).toBeVisible(RESULT);
      expect(mock.count(POST)).toBe(1);
    });

    test("p6-catalog 16.2: a result says which catalogue version it was made on, in the digits of the language", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(link(lang));
      await run(page, lang);
      await expect(headline(page)).toBeVisible(RESULT);
      // The result of the fixture is for catalogue 42. A release between two runs changes the answer, so the version is part of the result.
      const version = new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US", {useGrouping: false}).format(previewResultFixture().catalog_version);
      await expect(page.getByTestId("preview-catalog")).toHaveText(P(lang, "catalogVersion", {n: version}));
    });

    test("T-152: the list searches by name, sorts by queries or by name, and shows the approximate ones", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(link(lang));
      await run(page, lang);
      await expect(headline(page)).toBeVisible(RESULT);
      const rows = page.getByTestId("preview-row");
      await expect(rows.first()).toContainText("ads.example.net");
      await page.getByRole("button", {name: P(lang, "list.sort")}).click();
      await page.getByRole("option", {name: P(lang, "list.sorts.name")}).click();
      await expect(rows.first()).toContainText("ads.example.net");
      await expect(rows.nth(1)).toContainText("cdn.shop.example");
      await page.getByRole("searchbox", {name: P(lang, "list.search")}).fill("tracker");
      await expect(rows).toHaveCount(1);
      await expect(rows.first()).toContainText("tracker.example.org");
      await page.getByRole("searchbox", {name: P(lang, "list.search")}).fill("zzz");
      await expect(page.getByTestId("preview-list")).toContainText(P(lang, "list.empty"));
      await page.getByRole("searchbox", {name: P(lang, "list.search")}).fill("");
      await expect(page.getByTestId("preview-list")).toContainText(P(lang, "list.approximate"));
    });

    test("T-152: Add rule hands the name to P2's rule dialog, and the preview stays under a banner that says it is out of date", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL, {rules: 20});
      await page.goto(link(lang));
      await run(page, lang);
      await expect(headline(page)).toBeVisible(RESULT);
      await page.getByRole("button", {name: P(lang, "list.addRuleAria", {name: "ads.example.net"})}).click();
      const rule = page.getByRole("dialog", {name: text(lang, "rules", "dialog.add")});
      await expect(rule).toBeVisible();
      await expect(rule.getByRole("list", {name: text(lang, "rules", "dialog.tagsLabel")})).toContainText("ads.example.net");
      await rule.getByRole("button", {name: new RegExp(`${lang === "fa" ? "افزودن" : "Add"} `)}).last().click();
      await expect(rule).toBeHidden();
      expect(mock.screens.rules.get(PROFILE.home)?.some((r) => r.pattern === "ads.example.net")).toBe(true);
      // The profile moved, so the same job is stale with no result; the list the person was reading stays and the banner says why.
      await expect(dialogOf(page)).toContainText(P(lang, "ends.stale"));
      await expect(page.getByTestId("preview-row")).toHaveCount(8);
      await expect(page.getByRole("button", {name: P(lang, "runAgain")}).first()).toBeVisible();
    });

    test("T-147: Apply is the Filters write: the mode changes, the dialog closes", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(link(lang));
      await run(page, lang);
      await expect(headline(page)).toBeVisible(RESULT);
      await page.getByRole("button", {name: P(lang, "apply", {mode: text(lang, "profiles", "filters.modes.balanced.name")})}).click();
      await expect(dialogOf(page)).toHaveCount(0);
      expect(mock.screens.filters.get(PROFILE.home)?.find((f) => f.filter_id === "malware")).toEqual({filter_id: "malware", enabled: true, mode: "balanced"});
      await expect(page).not.toHaveURL(/filterDialog/);
    });

    test("T-153: a result with a coverage reason carries the Partial Data badge, with the reasons in words", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      mock.screens.previewResult = previewResultFixture({reasons: ["level", "lost"], covered_share: 0.8});
      await page.goto(link(lang));
      await run(page, lang);
      await expect(headline(page)).toBeVisible(RESULT);
      const badge = page.getByTestId("preview-partial");
      await expect(badge).toContainText(text(lang, "profiles", "filters.preview.reasons.level"));
      await expect(badge).toContainText(text(lang, "profiles", "filters.preview.reasons.lost"));
    });

    test("T-152: a change of no name says so and draws no chart and no list", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      mock.screens.previewResult = previewResultFixture({changed: 0, changed_queries: 0, share: 0, items: [], series: []});
      await page.goto(link(lang));
      await run(page, lang);
      await expect(headline(page)).toContainText(lang === "fa" ? "هیچ دامنه" : "No domain");
      await expect(page.getByTestId("preview-chart")).toHaveCount(0);
      await expect(page.getByTestId("preview-list")).toHaveCount(0);
    });

    test("T-153: a profile with no Full Endpoint gets the text of the log in place of a preview, and can still apply", async ({page, context, baseURL, guard}) => {
      guard.allowConsole(/status of 409/);
      const mock = await openProfiles(context, baseURL);
      for (const e of mock.screens.endpoints) e.analytics_level = "some";
      await page.goto(link(lang));
      await run(page, lang);
      await expect(dialogOf(page)).toContainText(text(lang, "analytics", "preview_full_only"));
      await page.getByRole("button", {name: P(lang, "applyDirect")}).click();
      await expect(dialogOf(page)).toHaveCount(0);
      expect(mock.screens.filters.get(PROFILE.home)?.find((f) => f.filter_id === "malware")?.mode).toBe("balanced");
    });

    test("T-151: a job that failed says why in words and offers Run again", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      mock.screens.previewEnd = "failed";
      mock.screens.previewError = "timeout";
      await page.goto(link(lang));
      await run(page, lang);
      await expect(dialogOf(page)).toContainText(P(lang, "ends.timeout"), RESULT);
      await expect(page.getByRole("button", {name: P(lang, "runAgain")})).toBeVisible();
      mock.screens.previewEnd = "done";
      await page.getByRole("button", {name: P(lang, "runAgain")}).click();
      await expect(headline(page)).toBeVisible(RESULT);
      expect(mock.count(POST)).toBe(2);
    });

    test("T-151: a job that is not there any more (its hour is over) says so and offers Run again", async ({page, context, baseURL, guard}) => {
      guard.allowConsole(/status of 404/);
      await openProfiles(context, baseURL);
      await page.goto(`${link(lang)}:6f1c1b0e-8f35-4d57-9b8f-1d1c2a3b4c5d`);
      await expect(dialogOf(page)).toContainText(P(lang, "ends.gone"));
      await expect(page.getByRole("button", {name: P(lang, "runAgain")})).toBeVisible();
    });

    test("T-151, P2 7.3: on a locked profile the preview runs, and Add rule and Apply are shut with the reason", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(link(lang, PROFILE.office));
      await expect(dialogOf(page)).toContainText(P(lang, "locked"));
      await run(page, lang);
      await expect(headline(page)).toBeVisible(RESULT);
      await expect(page.getByRole("button", {name: P(lang, "apply", {mode: text(lang, "profiles", "filters.modes.balanced.name")})})).toBeDisabled();
      await expect(page.getByRole("button", {name: P(lang, "list.addRuleAria", {name: "ads.example.net"})})).toBeDisabled();
    });

    test("T-151: a second preview while one runs is refused with the words of the error", async ({page, context, baseURL, guard}) => {
      guard.allowConsole(/status of 409/);
      const mock = await openProfiles(context, baseURL);
      await page.goto(link(lang));
      // A preview of another tab holds the place.
      mock.screens.previews.set("held", {job: {id: "held", profile_id: PROFILE.home, filter_id: "malware", from_mode: "strict", to_mode: "relaxed", window_days: 7, status: "running", stale: false, created_at: "2026-12-04T08:00:00Z"}, version: "", reads: 0});
      await run(page, lang);
      // Not page.getByRole("alert"): Next's route announcer is an alert too.
      await expect(dialogOf(page).getByRole("alert")).toContainText(text(lang, "errors", "job_running"));
    });
  });
}
