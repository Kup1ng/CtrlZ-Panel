import type {Page} from "@playwright/test";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {uid} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enCommon from "../../../packages/i18n/messages/en/common.json";
import faCommon from "../../../packages/i18n/messages/fa/common.json";
import enJobs from "../../../packages/i18n/messages/en/jobs.json";
import faJobs from "../../../packages/i18n/messages/fa/jobs.json";
import {jobReads, profileRow} from "./profiles-list-support.ts";
import {FOLDER, LANGS, PROFILE, folderPath, openProfiles, profileHeader, profilePath, profilesPath, screen, text, type Lang, type ScreensMock} from "./profiles-support.ts";

// The gate of P2, screens (docs/reviews/p2-profiles/gate-2026-12-23.md), each at a phone and a desktop width in both languages:
// T-401-screens-1, a Disable that ran out is said nowhere; T-401-screens-2, a change that was not sent because an earlier large job is
// running keeps what the person chose and follows that job only when asked, under its own title; T-401-screens-3, a large rules batch or
// upload is followed after its dialog is closed and after the screen is left, and a failure is told.

const COMMON = {fa: faCommon, en: enCommon} as const;
const JOBS = {fa: faJobs, en: enJobs} as const;
const R = (lang: Lang, path: string, values: Record<string, string | number> = {}) => text(lang, "rules", path, values);
const P = (lang: Lang, path: string, values: Record<string, string | number> = {}) => text(lang, "profiles", path, values);

const WIDTHS = [
  {width: 360, height: 740},
  {width: 1280, height: 800},
] as const;

/** The words of a message before its first argument: "Disabled until", "Last changed". */
const opening = (lang: Lang, path: string, argument: string) => P(lang, path, {[argument]: ""}).trim();

const homeProfile = (mock: ScreensMock) => mock.screens.profiles.find((p) => p.id === PROFILE.home)!;
const rulesList = (page: Page, lang: Lang, name = "Home") => page.getByRole("list", {name: R(lang, "list.listLabel", {name})});
const ruleRow = (page: Page, lang: Lang, pattern: string) => rulesList(page, lang).getByRole("listitem").filter({hasText: pattern});
const bar = (page: Page, lang: Lang) => page.getByRole("toolbar", {name: COMMON[lang].selection.barLabel});
const barButton = (page: Page, lang: Lang, key: "move" | "edit" | "disable" | "delete") => bar(page, lang).getByRole("button", {name: new RegExp(`^${R(lang, `batch.${key}`)}`)});
const jobDialog = (page: Page, lang: Lang, title: string) => page.getByRole("dialog", {name: title, exact: true});
const anyJobDialog = (page: Page, lang: Lang) => page.getByRole("dialog").filter({has: page.getByRole("status", {name: JOBS[lang].progressLabel})});
const show = (page: Page, lang: Lang) => page.getByRole("button", {name: P(lang, "dialogs.jobRunning.show")});
const keepGoing = (page: Page, lang: Lang) => page.getByRole("button", {name: JOBS[lang].dialog.background, exact: true});

/** The rules tab of Home with two rules selected. */
async function selectTwo(page: Page, lang: Lang) {
  await page.goto(profilePath(lang, PROFILE.home, "custom-rules"));
  await ruleRow(page, lang, "example121.com").getByRole("button").first().click();
  await ruleRow(page, lang, "example122.com").getByRole("checkbox", {name: R(lang, "row.select", {pattern: "example122.com"})}).check({force: true});
  await expect(bar(page, lang)).toBeVisible();
}

async function stillSelected(page: Page, lang: Lang) {
  for (const pattern of ["example121.com", "example122.com"]) await expect(ruleRow(page, lang, pattern)).toHaveAttribute("data-selected", "true");
}

/** A large job of the tenant that stays running until the case says otherwise. */
function earlierJob(mock: ScreensMock, kind: "rules_batch" | "upload") {
  mock.screens.job = {id: uid("jb", 700), kind, state: "running", progress: 0, total: 5000};
  mock.on("GET /jobs/{id}", () => ({body: mock.screens.job!}));
}

/** The job the next 202 makes runs until `end` is called; then it is done, or failed with `code`. `done` runs once, when it is done. */
function heldJob(mock: ScreensMock, done: () => void = () => {}) {
  let ended: {state: "done"} | {state: "failed"; code: string} | undefined;
  let applied = false;
  mock.on("GET /jobs/{id}", () => {
    const job = mock.screens.job!;
    if (!ended) return {body: {...job, state: "running"}};
    if (ended.state === "done" && !applied) {
      applied = true;
      done();
    }
    mock.screens.job =
      ended.state === "done"
        ? {...job, state: "done", progress: job.total, result: {created: 0, updated: job.total, skipped: 0, conflict: 0, flagged: 0, items: []}}
        : {...job, state: "failed", error: {code: ended.code}};
    return {body: mock.screens.job};
  });
  return {
    end: () => (ended = {state: "done"}),
    fail: (code: string) => (ended = {state: "failed", code}),
  };
}

/** A move inside the app, which keeps what the page holds (a reload would not). */
const move = (page: Page, path: string) => page.evaluate((to) => (window as unknown as {next: {router: {push: (p: string) => void}}}).next.router.push(to), path);

const manyRules = {
  name: "many.json",
  mimeType: "application/json",
  buffer: Buffer.from(JSON.stringify({format: "ctrlz-rules", version: 1, rules: Array.from({length: 1200}, (_, i) => ({pattern: `bulk${i}.test`, action: "block"}))})),
};

for (const {lang, dir} of LANGS) {
  for (const viewport of WIDTHS) {
    test.describe(`${lang} (${dir}) ${viewport.width}`, () => {
      test.use({viewport});

      // ---- T-401-screens-1 ----

      test("T-401-screens-1: a Disable that ran out is not on the list row or in the profile's header", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        // What a page that read the profile while the pause was on, or an old API, still holds.
        homeProfile(mock).disabled_until = new Date(Date.now() - 60 * 60_000).toISOString();
        await page.goto(profilesPath(lang));
        // Gaming is disabled until 2099: the word is there for a pause that is on.
        await expect(profileRow(page, lang, "Gaming")).toContainText(P(lang, "list.disabled"));
        await expect(profileRow(page, lang, "Home")).not.toContainText(P(lang, "list.disabled"));
        await page.goto(profilePath(lang, PROFILE.home, "filters"));
        await expect(profileHeader(page)).toContainText(opening(lang, "frame.subtitle", "when"));
        await expect(profileHeader(page)).not.toContainText(opening(lang, "frame.disabledUntil", "when"));
      });

      for (const place of ["list", "header"] as const) {
        test(`T-401-screens-1: on a page left open the ${place} stops saying disabled when the pause ends, by the clock alone`, async ({page, context, baseURL}) => {
          const mock = await openProfiles(context, baseURL, {rules: 20});
          await page.clock.install();
          homeProfile(mock).disabled_until = new Date(Date.now() + 5 * 60_000).toISOString();
          await page.goto(place === "list" ? profilesPath(lang) : profilePath(lang, PROFILE.home, "filters"));
          const said = place === "list" ? profileRow(page, lang, "Home") : profileHeader(page);
          const word = place === "list" ? P(lang, "list.disabled") : opening(lang, "frame.disabledUntil", "when");
          await expect(said).toContainText(word);
          const reads = () => mock.calls.filter((c) => c.method === "GET" && c.path.startsWith("/profiles")).map((c) => c.path);
          // Every first read is waited for by name before any is counted. The header says the word as soon as the one profile is here, while the list
          // (for the switcher) and the filters of the tab are only being sent then; at a phone width no sidebar has asked for the list before.
          const first = place === "list" ? ["/profiles"] : ["/profiles", `/profiles/${PROFILE.home}`, `/profiles/${PROFILE.home}/filters`];
          await expect.poll(reads).toEqual(expect.arrayContaining(first));
          const before = reads();
          await page.clock.runFor(6 * 60_000);
          await expect(said).not.toContainText(word);
          // A profile's pages read their one profile again once a minute, for the notice of a change that did not reach DNS (p2 9.3, T-403).
          // None of those answers can have taken the word away: the mock's pause ends on the real clock, which has not run five minutes, so
          // each still says it is on. Nothing else is read again, and the list page reads nothing at all.
          expect(Date.parse(homeProfile(mock).disabled_until!)).toBeGreaterThan(Date.now());
          const noticePoll = place === "header" ? `/profiles/${PROFILE.home}` : undefined;
          const others = (paths: string[]) => paths.filter((p) => p !== noticePoll);
          expect(others(reads())).toEqual(others(before));
        });
      }

      // ---- T-401-screens-2 ----

      test.describe("an earlier large job is running", () => {
        test.use({allowConsole: [/status of 409/]});

        const refused = {status: 409, body: errorBody("job_running")};

        test("T-401-screens-2: Delete and Disable keep the selection, say nothing was sent and open the job only when asked, under its own title", async ({page, context, baseURL}) => {
          const mock = await openProfiles(context, baseURL, {rules: 200, handlers: {"POST /profiles/{id}/rules:batch": refused}});
          earlierJob(mock, "upload");
          await selectTwo(page, lang);

          await barButton(page, lang, "delete").click();
          const confirm = page.getByRole("alertdialog").filter({hasText: R(lang, "batch.deleteText")});
          await confirm.getByRole("button", {name: R(lang, "batch.deleteConfirm")}).click();
          await expect(confirm.getByTestId("job-running")).toContainText(P(lang, "dialogs.jobRunning.text"));
          await expect(anyJobDialog(page, lang)).toHaveCount(0);
          await confirm.getByRole("button", {name: COMMON[lang].cancel}).click();
          await expect(confirm).toBeHidden();
          await stillSelected(page, lang);

          await barButton(page, lang, "disable").click();
          await expect(page.getByTestId("job-running")).toContainText(P(lang, "dialogs.jobRunning.text"));
          await expect(anyJobDialog(page, lang)).toHaveCount(0);
          await stillSelected(page, lang);

          await show(page, lang).click();
          // The running job is an upload: the dialog is not headed by the change that was refused.
          const job = jobDialog(page, lang, JOBS[lang].kind.upload);
          await expect(job).toContainText(JOBS[lang].dialog.resumeTitle);
          await expect(jobDialog(page, lang, R(lang, "batch.disableTitle"))).toHaveCount(0);
          // Once it has ended the dialog no longer says that the earlier job is not finished.
          mock.screens.job = {...mock.screens.job!, state: "done", result: {created: 3, updated: 0, skipped: 0, conflict: 0, flagged: 0, items: []}};
          await expect(job).toContainText(JOBS[lang].state.done, {timeout: 15_000});
          await expect(job).not.toContainText(JOBS[lang].dialog.resumeTitle);
          await job.getByRole("button", {name: JOBS[lang].dialog.close, exact: true}).last().click();
          await stillSelected(page, lang);
        });

        test("T-401-screens-2: group Edit keeps what was typed, and Move keeps its form", async ({page, context, baseURL}) => {
          const mock = await openProfiles(context, baseURL, {rules: 200, handlers: {"POST /profiles/{id}/rules:batch": refused}});
          earlierJob(mock, "upload");
          await selectTwo(page, lang);

          await barButton(page, lang, "edit").click();
          const edit = page.getByRole("dialog").filter({has: page.getByRole("button", {name: R(lang, "batchEdit.apply")})});
          await edit.getByRole("radiogroup", {name: R(lang, "batchEdit.modeLabel", {field: R(lang, "dialog.comment")})}).getByRole("radio", {name: R(lang, "batchEdit.set")}).click();
          const comment = edit.getByRole("textbox", {name: R(lang, "dialog.comment")});
          await comment.fill("kept words");
          await edit.getByRole("button", {name: R(lang, "batchEdit.apply")}).click();
          await expect(edit.getByTestId("job-running")).toBeVisible();
          await expect(comment).toHaveValue("kept words");
          await expect(anyJobDialog(page, lang)).toHaveCount(0);
          await edit.getByRole("button", {name: COMMON[lang].cancel}).click();
          await expect(edit).toBeHidden();
          await stillSelected(page, lang);

          await barButton(page, lang, "move").click();
          const transfer = page.getByRole("dialog").filter({has: page.getByRole("radiogroup")});
          await transfer.getByRole("button", {name: R(lang, "transfer.moveDo")}).click();
          await expect(transfer.getByTestId("job-running")).toBeVisible();
          await expect(transfer.getByRole("button", {name: R(lang, "transfer.moveDo")})).toBeEnabled();
          await stillSelected(page, lang);
        });

        test("T-401-screens-2: Upload keeps the chosen file, and the running job opens under its own title when asked", async ({page, context, baseURL}) => {
          const mock = await openProfiles(context, baseURL, {rules: 20, handlers: {"POST /profiles/{id}/folders/{folder_id}:upload": refused}});
          earlierJob(mock, "rules_batch");
          await page.goto(`${folderPath(lang, PROFILE.home, FOLDER.streaming)}?ruleDialog=upload`);
          const title = R(lang, "upload.title", {name: "Streaming"});
          const dialog = page.getByRole("dialog", {name: title});
          await dialog.locator("input[type=file]").setInputFiles(manyRules);
          await dialog.getByRole("button", {name: R(lang, "upload.do"), exact: true}).click();
          await expect(dialog.getByTestId("job-running")).toBeVisible();
          await expect(dialog.getByText("many.json")).toBeVisible();
          await expect(dialog.getByRole("button", {name: R(lang, "upload.do"), exact: true})).toBeEnabled();
          await expect(anyJobDialog(page, lang)).toHaveCount(0);
          await show(page, lang).click();
          await expect(jobDialog(page, lang, JOBS[lang].kind.rules_batch)).toContainText(JOBS[lang].dialog.resumeTitle);
          await expect(jobDialog(page, lang, title)).toHaveCount(0);
        });

        test("T-401-screens-2: a job that ended before it was asked for is said to have ended", async ({page, context, baseURL}) => {
          // Refused, and by the time the person asks there is no active job any more.
          await openProfiles(context, baseURL, {rules: 200, handlers: {"POST /profiles/{id}/rules:batch": refused}});
          await selectTwo(page, lang);
          await barButton(page, lang, "disable").click();
          await show(page, lang).click();
          const job = jobDialog(page, lang, JOBS[lang].dialog.title);
          await expect(job).toContainText(JOBS[lang].dialog.ended);
          await expect(job).not.toContainText(JOBS[lang].result.none);
          await expect(job).not.toContainText(JOBS[lang].dialog.resumeTitle);
          await job.getByRole("button", {name: JOBS[lang].dialog.close, exact: true}).last().click();
          await stillSelected(page, lang);
        });
      });

      // ---- T-401-screens-3 ----

      test("T-401-screens-3: a batch whose dialog was closed reads the rules again when it ends, and says what it did", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 1500});
        const job = heldJob(mock, () => {
          const rows = mock.screens.rules.get(PROFILE.home)!;
          const made = {...rows[0]!, id: uid("ru", 990_001), pattern: "after-job.test", key: "after-job.test"};
          delete made.folder_id;
          mock.screens.rules.set(PROFILE.home, [made, ...rows]);
        });
        await selectTwo(page, lang);
        await bar(page, lang).getByRole("button", {name: new RegExp(COMMON[lang].selection.selectAll)}).first().click();
        await barButton(page, lang, "disable").click();
        const dialog = jobDialog(page, lang, R(lang, "batch.disableTitle"));
        await expect(dialog).toContainText(JOBS[lang].state.running);
        await keepGoing(page, lang).click();
        await expect(dialog).toBeHidden();
        await expect(ruleRow(page, lang, "after-job.test")).toHaveCount(0);
        job.end();
        await expect(ruleRow(page, lang, "after-job.test")).toHaveCount(1, {timeout: 15_000});
        await expect(page.getByText(R(lang, "batch.disableTitle"), {exact: true})).toBeVisible();
      });

      test("T-401-screens-3: a batch that fails after its dialog and its screen were left is told, and the word stays until it is dismissed", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 1500});
        const job = heldJob(mock);
        await selectTwo(page, lang);
        await bar(page, lang).getByRole("button", {name: new RegExp(COMMON[lang].selection.selectAll)}).first().click();
        await barButton(page, lang, "delete").click();
        await page.getByRole("alertdialog").getByRole("button", {name: R(lang, "batch.deleteConfirm")}).click();
        await expect(jobDialog(page, lang, R(lang, "batch.deleteJob"))).toBeVisible();
        await keepGoing(page, lang).click();
        await expect(anyJobDialog(page, lang)).toHaveCount(0);
        await move(page, `/${lang}/endpoints`);
        await page.waitForURL(/\/endpoints/);
        job.fail("profile_locked");
        const told = page.getByText(`${R(lang, "batch.deleteJob")}: ${text(lang, "errors", "profile_locked")}`);
        await expect(told).toBeVisible({timeout: 15_000});
        await expect(page.getByText(JOBS[lang].error.title)).toBeVisible();
        // A toast goes after 4 seconds unless it is told to stay.
        await page.waitForTimeout(5_000);
        await expect(told).toBeVisible();
      });

      // The store of followed jobs is memory: without the question at load, a job still running over a reload would fail in silence.
      test("T-401-screens-3: a large job that fails after a reload is still told, with no dialog opened for it", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        mock.screens.job = {id: uid("jb", 702), kind: "rules_batch", state: "running", progress: 0, total: 5000};
        const job = heldJob(mock);
        await page.goto(profilesPath(lang));
        await page.reload();
        await expect(screen(page, "profiles-list")).toBeVisible();
        await expect.poll(() => mock.calls.filter((c) => c.method === "GET" && c.path === `/jobs/${uid("jb", 702)}`).length).toBeGreaterThan(0);
        await expect(page.getByRole("dialog")).toHaveCount(0);
        job.fail("profile_locked");
        await expect(page.getByText(`${JOBS[lang].kind.rules_batch}: ${text(lang, "errors", "profile_locked")}`)).toBeVisible({timeout: 15_000});
      });

      // What a later tab does for an upload comes from what this browser kept of it (jobMemory.ts): the server's job names no folder.
      test("T-401-screens-4: an upload from a new file that fails after a reload keeps its title and takes its folder away", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        const job = heldJob(mock);
        await page.goto(`${profilePath(lang, PROFILE.home, "custom-rules")}?ruleDialog=upload-new`);
        const upload = page.getByRole("dialog", {name: R(lang, "upload.titleNew")});
        await upload.locator("input[type=file]").setInputFiles(manyRules);
        await upload.getByRole("button", {name: R(lang, "upload.do"), exact: true}).click();
        await expect(anyJobDialog(page, lang)).toContainText(JOBS[lang].state.running);
        await keepGoing(page, lang).click();
        const made = () => mock.screens.folders.get(PROFILE.home)!.filter((f) => f.name === "many");
        const deletes = () => mock.calls.filter((c) => c.method === "DELETE" && c.path.includes("/folders/")).length;
        const before = jobReads(mock.calls);
        await page.reload();
        await expect.poll(() => jobReads(mock.calls)).toBeGreaterThan(before);
        expect(made()).toHaveLength(1);
        job.fail("profile_locked");
        await expect(page.getByText(`${R(lang, "upload.titleNew")}: ${text(lang, "errors", "profile_locked")}`, {exact: true})).toBeVisible({timeout: 15_000});
        await expect.poll(deletes).toBe(1);
        expect(made()).toHaveLength(0);
      });

      test("T-401-screens-4: a failed upload that this browser knows nothing of says an empty folder may remain", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        mock.screens.job = {id: uid("jb", 703), kind: "upload", state: "running", progress: 0, total: 5000};
        const job = heldJob(mock);
        await page.goto(profilesPath(lang));
        await expect.poll(() => jobReads(mock.calls)).toBeGreaterThan(0);
        job.fail("profile_locked");
        const told = `${JOBS[lang].kind.upload}: ${text(lang, "errors", "profile_locked")} ${JOBS[lang].error.folderMayRemain}`;
        await expect(page.getByText(told, {exact: true})).toBeVisible({timeout: 15_000});
        expect(mock.calls.filter((c) => c.method === "DELETE")).toHaveLength(0);
      });

      test("T-401-screens-3: a job that fails while no tab is open is told by the next one, once", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        heldJob(mock);
        await page.goto(`${folderPath(lang, PROFILE.home, FOLDER.streaming)}?ruleDialog=upload`);
        const upload = page.getByRole("dialog", {name: R(lang, "upload.title", {name: "Streaming"})});
        await upload.locator("input[type=file]").setInputFiles(manyRules);
        await upload.getByRole("button", {name: R(lang, "upload.do"), exact: true}).click();
        await expect(anyJobDialog(page, lang)).toContainText(JOBS[lang].state.running);
        await keepGoing(page, lang).click();
        await page.close();
        // It fails with nothing open, so `GET /jobs/active` names no job to the tab that comes next.
        mock.screens.job = {...mock.screens.job!, state: "failed", error: {code: "profile_locked"}};
        mock.on("GET /jobs/{id}", () => ({body: mock.screens.job!}));
        const next = await context.newPage();
        await next.goto(profilesPath(lang));
        const told = next.getByText(`${JOBS[lang].kind.upload}: ${text(lang, "errors", "profile_locked")}`, {exact: true});
        await expect(told).toBeVisible({timeout: 15_000});
        const reads = jobReads(mock.calls);
        await next.reload();
        await expect(screen(next, "profiles-list")).toBeVisible();
        await next.waitForTimeout(3_000);
        await expect(told).toHaveCount(0);
        expect(jobReads(mock.calls)).toBe(reads);
      });

      // Mutation caught: the kept jobs are followed only when `GET /jobs/active` answers, so a reload during an overload tells nothing.
      test("T-401-screens-3: a kept job's failure is told when the question for the running job fails", async ({page, context, baseURL, guard}) => {
        guard.allowConsole(/status of 500/);
        const mock = await openProfiles(context, baseURL, {rules: 20});
        const job = heldJob(mock);
        await page.goto(`${folderPath(lang, PROFILE.home, FOLDER.streaming)}?ruleDialog=upload`);
        const upload = page.getByRole("dialog", {name: R(lang, "upload.title", {name: "Streaming"})});
        await upload.locator("input[type=file]").setInputFiles(manyRules);
        await upload.getByRole("button", {name: R(lang, "upload.do"), exact: true}).click();
        await expect(anyJobDialog(page, lang)).toContainText(JOBS[lang].state.running);
        await keepGoing(page, lang).click();
        mock.on("GET /jobs/active", () => ({status: 500, body: errorBody("internal")}));
        await page.reload();
        // Failed only now: the page before the reload must not be the one that tells it.
        job.fail("profile_locked");
        await expect(page.getByText(`${JOBS[lang].kind.upload}: ${text(lang, "errors", "profile_locked")}`, {exact: true})).toBeVisible({timeout: 30_000});
      });

      test("T-401-screens-3: two tabs that follow one job tell its failure once between them", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        const id = uid("jb", 704);
        mock.screens.job = {id, kind: "rules_batch", state: "running", progress: 0, total: 5000};
        const job = heldJob(mock);
        const other = await context.newPage();
        const tabs = [page, other];
        for (const tab of tabs) {
          const running = tab.waitForResponse((r) => r.url().endsWith(`/jobs/${id}`));
          await tab.goto(profilesPath(lang));
          await running;
        }
        // Both tabs must read the failure, or one that told it alone would prove nothing.
        const read = tabs.map((tab) => tab.waitForResponse(async (r) => r.url().endsWith(`/jobs/${id}`) && ((await r.json()) as {state: string}).state === "failed"));
        job.fail("profile_locked");
        await Promise.all(read);
        const told = async () => {
          let count = 0;
          for (const tab of tabs) count += await tab.getByText(`${JOBS[lang].kind.rules_batch}: ${text(lang, "errors", "profile_locked")}`).count();
          return count;
        };
        await expect.poll(told).toBe(1);
        await page.waitForTimeout(1_000);
        expect(await told()).toBe(1);
      });

      test("T-401-screens-4: a failed large upload takes away the folder that was made for its file", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        const job = heldJob(mock);
        await page.goto(`${profilePath(lang, PROFILE.home, "custom-rules")}?ruleDialog=upload-new`);
        const upload = page.getByRole("dialog", {name: R(lang, "upload.titleNew")});
        await upload.locator("input[type=file]").setInputFiles(manyRules);
        await upload.getByRole("button", {name: R(lang, "upload.do"), exact: true}).click();
        await expect(anyJobDialog(page, lang)).toContainText(JOBS[lang].state.running);
        await keepGoing(page, lang).click();
        const made = () => mock.screens.folders.get(PROFILE.home)!.filter((f) => f.name === "many");
        const deletes = () => mock.calls.filter((c) => c.method === "DELETE" && c.path.includes("/folders/")).length;
        // While the job runs the folder stays: the file may still be written into it.
        expect(made()).toHaveLength(1);
        expect(deletes()).toBe(0);
        job.fail("profile_locked");
        await expect.poll(deletes, {timeout: 15_000}).toBe(1);
        expect(made()).toHaveLength(0);
      });

      test("T-401-screens-3: a large upload closes its dialog for the job's, and a failure after that one is closed is told", async ({page, context, baseURL}) => {
        const mock = await openProfiles(context, baseURL, {rules: 20});
        const job = heldJob(mock);
        await page.goto(`${folderPath(lang, PROFILE.home, FOLDER.streaming)}?ruleDialog=upload`);
        const title = R(lang, "upload.title", {name: "Streaming"});
        const upload = page.getByRole("dialog", {name: title});
        await upload.locator("input[type=file]").setInputFiles(manyRules);
        await upload.getByRole("button", {name: R(lang, "upload.do"), exact: true}).click();
        await expect(anyJobDialog(page, lang)).toContainText(JOBS[lang].state.running);
        await expect(page).not.toHaveURL(/ruleDialog/);
        await keepGoing(page, lang).click();
        await expect(page.getByRole("dialog")).toHaveCount(0);
        await expect(screen(page, "profile-folder")).toBeVisible();
        job.fail("profile_locked");
        await expect(page.getByText(`${title}: ${text(lang, "errors", "profile_locked")}`)).toBeVisible({timeout: 15_000});
      });
    });
  }
}
