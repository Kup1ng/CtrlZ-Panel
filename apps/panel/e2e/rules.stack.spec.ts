import {randomBytes} from "node:crypto";
import {readFileSync} from "node:fs";

import type {APIRequestContext, Locator, Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enCommon from "../../../packages/i18n/messages/en/common.json";
import {profilePath, profilesPath, text} from "./profiles-support.ts";

// Stack mode (spec 17.1, 17.7; spec p2 10.6 "Stack mode"), the Rules and folders screens (S4) against the real API behind Caddy at
// https://panel.localhost. One flow goes through everything p2 10.6 names on one profile, by the screens: create Kids from its type, add a rule,
// upload into a folder and export it back, lock, see a write refused with 423, unlock, delete. Two short cases beside it hold a rule across a
// reload and the controls of a locked profile. Every test owns a profile with a name of its own, and an `afterEach` hook takes it away through the
// API, after a failed step and after a timeout alike, so the seeded user is left as it was found.
//
// Written under D69 and NOT run: the stack runs only on GitHub Actions after the merge, where `scripts/ci-web.sh` step 10f starts it with
// CTRLZ_WEB_STACK=1 after the seed of `scripts/e2e-seed.mjs`.
//
//   E2E_MODE=stack E2E_PHONE=... E2E_PASSWORD=... pnpm exec playwright test e2e/rules.stack.spec.ts
//
// The credentials come from the environment and are never printed. The lock password is made up for each run and lives in this process only.

test.skip(process.env.E2E_MODE !== "stack", "needs the Compose stack and a seeded user");

// A write the real API refuses with 423 is made from the page in no case below (the writes are disabled), but the API checks are made with
// `context.request`, which Chrome does not log.
test.beforeEach(({guard}) => guard.allowConsole(/status of 401/));

const R = (path: string, values: Record<string, string | number> = {}) => text("en", "rules", path, values);
const base = (id: string) => `/en/profiles/${id}/custom-rules`;

async function signIn(request: APIRequestContext) {
  const response = await request.post("/api/v1/auth/login/password", {data: {phone: process.env.E2E_PHONE, password: process.env.E2E_PASSWORD, remember_me: false}});
  expect(response.status(), "sign in").toBe(200);
}

type Made = {id: string; name: string};

const PREFIX = "E2E rules ";
const uniqueName = () => `${PREFIX}${randomBytes(4).toString("hex")}`;

// The lock password of the running test, made up for each one. The hook needs it for a profile that a failed test left locked.
let lockPassword = "";

test.beforeEach(() => {
  lockPassword = randomBytes(9).toString("base64url");
});

test.afterEach(async ({context}) => {
  const answer = await context.request.get("/api/v1/profiles");
  // A test that never signed in made nothing.
  if (answer.status() !== 200) return;
  const {items} = (await answer.json()) as {items: Made[]};
  for (const p of items.filter((x) => x.name.startsWith(PREFIX))) {
    let status = (await context.request.delete(`/api/v1/profiles/${p.id}`)).status();
    if (status === 423) {
      await context.request.post(`/api/v1/profiles/${p.id}/unlock`, {data: {password: lockPassword}});
      status = (await context.request.delete(`/api/v1/profiles/${p.id}`)).status();
    }
    expect(status, "delete the profile of the test").toBe(204);
  }
});

/** A custom profile with a name no other run has. */
async function makeProfile(request: APIRequestContext): Promise<Made> {
  const name = uniqueName();
  const response = await request.post("/api/v1/profiles", {data: {name, kind: "custom"}});
  expect(response.status(), "create the profile").toBe(201);
  const body = (await response.json()) as {profile: {id: string}};
  return {id: body.profile.id, name};
}

const rulesList = (page: Page, name: string) => page.getByRole("list", {name: R("list.listLabel", {name})});
const dialogOf = (page: Page, title: string) => page.getByRole("dialog", {name: title});
const P = (path: string, values: Record<string, string | number> = {}) => text("en", "profiles", path, values);
const lockSwitch = (page: Page) => page.locator('[data-option="lock"]').getByRole("switch", {name: R("options.rows.lock.name")});
const pressSwitch = (toggle: Locator) => toggle.locator("xpath=ancestor::*[contains(@class,'switch')][1]").locator(".switch__control").click();

/** Adds one Block rule with the Add dialog of the Rules tab. */
async function addRule(page: Page, profile: string, pattern: string) {
  await page.getByRole("button", {name: R("list.addAria", {name: profile})}).first().click();
  const dialog = dialogOf(page, R("dialog.add"));
  const box = dialog.getByRole("textbox", {name: R("dialog.domains")});
  await box.fill(pattern);
  await box.press("Enter");
  await dialog.getByRole("button", {name: /^Add /}).last().click();
  await expect(dialog).toBeHidden();
  await expect(rulesList(page, profile).getByRole("listitem").filter({hasText: pattern})).toBeVisible();
}

/** A direct link draws its dialog before the page is hydrated, and what is typed or pressed before that is lost: the network is left to go quiet. */
async function open(page: Page, path: string) {
  await page.goto(path);
  await expect(page.locator(".shell-page")).toBeVisible();
  await page.waitForLoadState("networkidle");
}

test("add a rule: the dialog writes it, and it is still there after a reload", async ({page, context}) => {
  test.setTimeout(90_000);
  await signIn(context.request);
  const made = await makeProfile(context.request);
  await open(page, base(made.id));
  await expect(page.getByText(R("list.emptyTitle"))).toBeVisible();
  await addRule(page, made.name, "stack-one.test");
  await page.reload();
  await expect(rulesList(page, made.name).getByRole("listitem").filter({hasText: "stack-one.test"})).toBeVisible();
  // The switch writes the rule at once and the server keeps it.
  const toggle = rulesList(page, made.name).getByRole("switch", {name: R("row.switch", {pattern: "stack-one.test"})});
  await toggle.click({force: true});
  await expect(toggle).not.toBeChecked();
  await page.reload();
  await expect(rulesList(page, made.name).getByRole("switch", {name: R("row.switch", {pattern: "stack-one.test"})})).not.toBeChecked();
});

test("a Kids profile from its type: a rule, a folder with an uploaded file and its export, the lock and a refused write, unlock and delete", async ({page, context}) => {
  // One flow through many screens; a first run on a loaded runner is slow.
  test.setTimeout(180_000);
  await signIn(context.request);
  const name = uniqueName();

  // Create from the type, in the dialog of the list.
  await open(page, `${profilesPath("en")}?profileDialog=add`);
  const add = page.getByRole("dialog", {name: P("dialogs.add.title"), exact: true});
  await add.getByRole("textbox", {name: P("dialogs.add.name")}).fill(name);
  await add.getByRole("radio", {name: new RegExp(`^${P("kinds.kids.name")}`)}).check({force: true});
  const answer = page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/v1/profiles");
  await add.getByRole("button", {name: P("dialogs.add.submit"), exact: true}).click();
  const response = await answer;
  expect(response.status(), "create Kids").toBe(201);
  const {id} = ((await response.json()) as {profile: {id: string}}).profile;
  await expect(add).toBeHidden();
  // The type is applied by the server: its options and filters are there with nothing else pressed.
  expect(await (await context.request.get(`/api/v1/profiles/${id}/options`)).json()).toMatchObject({safe_search: true, restricted_youtube: true});
  const {filters} = (await (await context.request.get(`/api/v1/profiles/${id}/filters`)).json()) as {filters: {filter_id: string; enabled: boolean}[]};
  expect(filters.filter((f) => f.enabled).map((f) => f.filter_id)).toEqual(expect.arrayContaining(["adult", "gambling", "dating", "drugs"]));

  // A rule, by the Add dialog.
  await open(page, base(id));
  await addRule(page, name, "kids-one.test");

  // A folder, and a file uploaded into it.
  await open(page, `${base(id)}?ruleDialog=folder`);
  const make = dialogOf(page, R("folderDialog.add"));
  await make.getByRole("textbox", {name: R("folderDialog.name")}).fill("Stack folder");
  await make.getByRole("button", {name: enCommon.create}).click();
  await expect(make).toBeHidden();
  const folders = page.getByRole("list", {name: R("folder.listLabel")});
  await folders.getByRole("listitem").filter({hasText: "Stack folder"}).getByRole("link").first().click();
  await page.waitForURL(/custom-rules\/[0-9a-f-]{36}$/);
  await page.getByRole("button", {name: R("folderPage.uploadAria", {name: "Stack folder"})}).click();
  const upload = dialogOf(page, R("upload.title", {name: "Stack folder"}));
  const rules = [
    {pattern: "up-one.test", action: "block"},
    {pattern: "up-two.test", action: "bypass", comment: "from file"},
  ];
  await upload.locator("input[type=file]").setInputFiles({name: "rules.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({format: "ctrlz-rules", version: 1, rules}))});
  await upload.getByRole("button", {name: R("upload.do"), exact: true}).click();
  await expect(upload.getByText(R("upload.done"))).toBeVisible();
  await upload.getByRole("button", {name: enCommon.done}).click();
  await expect(upload).toBeHidden();
  const inside = rulesList(page, "Stack folder");
  await expect(inside.getByRole("listitem")).toHaveCount(2);
  await expect(inside.getByRole("listitem").filter({hasText: "up-two.test"})).toContainText("from file");

  // Export Rules gives the folder's document back: the same rules, in the format the upload took.
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", {name: R("folderPage.exportAria", {name: "Stack folder"})}).click()]);
  const exported = JSON.parse(readFileSync(await download.path(), "utf8")) as {format: string; version: number; rules: {pattern: string; action: string; comment?: string}[]};
  expect({format: exported.format, version: exported.version}).toEqual({format: "ctrlz-rules", version: 1});
  expect(exported.rules.map((r) => ({pattern: r.pattern, action: r.action, ...(r.comment ? {comment: r.comment} : {})})).sort((x, y) => x.pattern.localeCompare(y.pattern))).toEqual(rules);

  // Lock it in Options. The sign-in of this user (password only) opened the reauth window (D88), so no second dialog asks.
  await open(page, profilePath("en", id, "options"));
  await pressSwitch(lockSwitch(page));
  const lock = dialogOf(page, P("lock.dialog.lockTitle", {name}));
  await lock.getByLabel(P("lock.dialog.password")).fill(lockPassword);
  await lock.getByRole("button", {name: P("lock.dialog.lock"), exact: true}).click();
  await expect(page.locator(".profile-frame__lock")).toBeVisible();

  // The API is the gate: a write behind the screen's back is 423.
  const refused = await context.request.post(`/api/v1/profiles/${id}/rules`, {data: {patterns: ["refused.test"], action: "block"}});
  expect(refused.status(), "a write to a locked profile").toBe(423);
  expect(((await refused.json()) as {code?: string}).code).toBe("profile_locked");

  // Unlock in the same place.
  await pressSwitch(lockSwitch(page));
  const unlock = dialogOf(page, P("lock.dialog.unlockTitle", {name}));
  await unlock.getByLabel(P("lock.dialog.password")).fill(lockPassword);
  await unlock.getByRole("button", {name: P("lock.dialog.unlock"), exact: true}).click();
  await expect(page.locator(".profile-frame__lock")).toHaveCount(0);

  // Delete it by the screen. The list comes back without it.
  await open(page, `${profilePath("en", id, "options")}?profileDialog=delete`);
  const gone = page.getByRole("alertdialog", {name: P("dialogs.delete.title", {name})});
  await gone.getByRole("button", {name: P("dialogs.delete.submit"), exact: true}).click();
  await expect(page).toHaveURL(/\/en\/profiles$/);
  expect((await context.request.get(`/api/v1/profiles/${id}`)).status(), "the deleted profile").toBe(404);
});

test("a locked profile shows its rules, disables every write, and the API refuses one with 423; unlocked, it works again", async ({page, context}) => {
  test.setTimeout(90_000);
  await signIn(context.request);
  const made = await makeProfile(context.request);
  const created = await context.request.post(`/api/v1/profiles/${made.id}/rules`, {data: {patterns: ["kept.test"], action: "block"}});
  expect(created.status(), "a rule to look at").toBe(201);
  // A lock needs a live reauth. This user's sign-in already opened the window (D88: password only, no authenticator), and the reauth stays here so the test holds for an account that signed in with less.
  expect((await context.request.post("/api/v1/auth/reauth", {data: {password: process.env.E2E_PASSWORD}})).status(), "reauth").toBe(204);
  const lock = await context.request.post(`/api/v1/profiles/${made.id}/lock`, {data: {password: lockPassword, message: "stack"}});
  expect(lock.status(), "lock").toBeLessThan(300);
  await open(page, base(made.id));
  await expect(page.locator(".profile-frame__lock")).toBeVisible();
  await expect(rulesList(page, made.name).getByRole("listitem").filter({hasText: "kept.test"})).toBeVisible();
  await expect(page.getByRole("button", {name: R("list.addAria", {name: made.name})}).first()).toBeDisabled();
  await expect(rulesList(page, made.name).getByRole("switch").first()).toBeDisabled();
  const refused = await context.request.post(`/api/v1/profiles/${made.id}/rules`, {data: {patterns: ["refused.test"], action: "block"}});
  expect(refused.status(), "a write to a locked profile").toBe(423);

  const unlock = await context.request.post(`/api/v1/profiles/${made.id}/unlock`, {data: {password: lockPassword}});
  expect(unlock.status(), "unlock").toBeLessThan(300);
  await page.reload();
  await expect(page.locator(".profile-frame__lock")).toHaveCount(0);
  await expect(page.getByRole("button", {name: R("list.addAria", {name: made.name})}).first()).toBeEnabled();
  await expect(rulesList(page, made.name).getByRole("switch").first()).toBeEnabled();
});
