import {spawnSync} from "node:child_process";
import {mkdtempSync, readFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, resolve} from "node:path";

import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectNoSecretResidue} from "@ctrlz/ui/testing/secretResidue.ts";
import {composeArgs, nextCode, recordAdminSecret, strongPassword, withoutSecrets} from "@ctrlz/ui/testing/stack.ts";

import {adm, errText, nodesText, shellText, typeCode} from "./admin-support.ts";

// Stack mode (T-458): the first sign-in of an administrator in a real browser against the real admin API, step by step as
// content/<lang>/tech/first-login.mdx tells it, in Persian, which is the default. admin-auth.spec.ts walks the same pages against a mock,
// and admin.stack.spec.ts starts from an admin that the seed had already finished over the API.
//
// The admin is one of this file's own (scripts/e2e-seed.mjs --own-admin), so the seeded one, its password and its spent TOTP steps are left
// as the other stack specs expect them. The row stays behind: no product route deletes an admin and no stack spec counts them.
//
//   E2E_MODE=stack E2E_SEED_FILE=<private dir>/seed.json E2E_COMPOSE_ENV=<env file of the stack> pnpm exec playwright test e2e/admin-first-login.stack.spec.ts

test.skip(process.env.E2E_MODE !== "stack", "needs the Compose stack and a seeded admin");

const NAME = "e2e-first-admin";

function composeEnv(): string {
  const file = process.env.E2E_COMPOSE_ENV;
  if (!file) throw new Error("E2E_COMPOSE_ENV names the env file of the e2e stack (scripts/ci-web.sh step 10f)");
  return file;
}

/** A one-time password from the product's own reset, handed over in a private file and never on a command line. */
function issueOneTimePassword(): string {
  const dir = mkdtempSync(join(tmpdir(), "ctrlz-e2e-first-"));
  try {
    const run = spawnSync(process.execPath, [resolve("../../scripts/e2e-seed.mjs"), "--own-admin", NAME, "--out", dir, "--env-file", composeEnv()], {encoding: "utf8"});
    // The script's errors name a step and an exit status, never a value.
    expect(run.status, run.stderr).toBe(0);
    return readFileSync(join(dir, "one-time-password"), "utf8");
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
}

let made = false;

// The attempts of this file count against the network that every spec of the stack signs in from. `unlock` clears those counts, so the
// files that run next meet the limits as the seed left them. A hook, so that a failed or timed-out walk is cleared up too.
test.afterEach(() => {
  if (!made) return;
  made = false;
  const run = spawnSync("docker", composeArgs(["run", "-T", "--rm", "--no-deps", "admin-cli", "ctrlz-admin", "unlock", "--user", NAME], composeEnv()), {encoding: "utf8"});
  expect(run.status, "the login counts are cleared, exit " + run.status).toBe(0);
});

const heading = (page: Page, name: string) => page.getByRole("heading", {level: 1, name});

const submit = (page: Page) => page.getByRole("button", {name: adm("fa", "login.submit"), exact: true});

async function fillSignIn(page: Page, password: string) {
  await expect(submit(page)).toBeEnabled();
  await page.locator('input[name="username"]').fill(NAME);
  await page.locator('input[name="password"]').fill(password);
}

test("the first administrator signs in as the guide says, and the one-time password opens nothing afterwards", async ({page, context, guard}) => {
  // Three codes wait for a 30 second step of their own, and the one-off containers take a while to start.
  test.setTimeout(270_000);
  // The refused sign-in and the /me of a visitor with no session are the 401 answers under test, which Chrome logs.
  guard.allowConsole(/status of 401/);

  const oneTime = issueOneTimePassword();
  made = true;
  const password = strongPassword();
  // The log scan of the front tier (ci-web.sh 10f1) looks for these as it does for the seed's.
  // A failed fill prints what it was filling, and the log of this job is public: withoutSecrets cuts them out.
  const secrets: string[] = [];
  const keep = (value: string) => {
    secrets.push(value);
    recordAdminSecret(value);
  };
  keep(oneTime);
  keep(password);

  await withoutSecrets(secrets, async () => {
    // Guide step 1: the admin address itself, with no path and no language.
    await page.goto("/");
    await page.waitForURL(/\/fa\/login(\?|$)/);
    await expect(heading(page, adm("fa", "login.title"))).toBeVisible();

    // Step 2: the name and the one-time password, the code left empty.
    await fillSignIn(page, oneTime);
    await submit(page).click();

    // Step 3: the one-time password once more, then the new one.
    await page.waitForURL("**/fa/setup");
    await expect(heading(page, adm("fa", "setup.password.title"))).toBeVisible();
    await page.locator('input[name="current_password"]').fill(oneTime);
    await page.locator('input[name="new_password"]').fill(password);
    await page.getByRole("button", {name: adm("fa", "setup.password.submit")}).click();

    // Step 4: the authenticator. The key is read off the page, as the person who types it into the app does.
    await expect(heading(page, adm("fa", "setup.totp.title"))).toBeVisible();
    await expect(page.getByTestId("totp-qr")).toBeVisible();
    const secret = (await page.getByTestId("totp-secret").innerText()).replace(/\s/g, "");
    keep(secret);
    // No recovery codes for an admin: the page says how the way back works instead.
    await expect(page.getByText("sudo ctrlz admin reset-totp --user NAME", {exact: true})).toBeVisible();
    // The sixth digit sends the code, so no button is pressed.
    await typeCode(page, "totp_code", await nextCode(secret));

    // Step 5: the last page, and the first one after it.
    await expect(heading(page, adm("fa", "setup.done.title"))).toBeVisible();
    await page.getByRole("link", {name: adm("fa", "setup.done.go")}).click();
    await page.waitForURL("**/fa/overview");
    await expect(heading(page, nodesText("fa", "pages.overview.title"))).toBeVisible();
    await expectNoSecretResidue(page, secrets, "the first sign-in");

    // Out, and in again with the new password and a new code.
    await page.getByRole("button", {name: adm("fa", "userMenu.label", {name: NAME})}).first().click();
    await page.getByRole("menuitem", {name: adm("fa", "userMenu.logout")}).click();
    await page.getByRole("alertdialog").getByRole("button", {name: shellText("fa", "logout.confirm"), exact: true}).click();
    await page.waitForURL("**/fa/login");
    expect((await context.cookies()).map((c) => c.name)).not.toContain("__Host-ctrlz_admin");
    await fillSignIn(page, password);
    await typeCode(page, "totp_code", await nextCode(secret));
    await page.waitForURL("**/fa/overview");
    await expect(heading(page, nodesText("fa", "pages.overview.title"))).toBeVisible();

    // A second person who has only the one-time password, which may still lie in the file on the server.
    const stranger = await (await guard.newContext()).newPage();
    await stranger.goto("/fa/login");
    await fillSignIn(stranger, oneTime);
    await submit(stranger).click();
    await expect(stranger.getByText(errText("fa", "invalid_credentials"))).toBeVisible();
    await expect(stranger).toHaveURL(/\/fa\/login$/);
    // That refusal would come for any password, since an enrolled admin sent no code. With a good code it is the password that is refused.
    const refused = await stranger.request.post("/api/v1/auth/login", {data: {username: NAME, password: oneTime, totp_code: await nextCode(secret)}});
    expect(refused.status()).toBe(401);
    expect(((await refused.json()) as {code?: string}).code).toBe("invalid_credentials");
    expect((await stranger.request.get("/api/v1/me")).status()).toBe(401);
    for (const path of ["/fa/setup", "/fa/overview"]) {
      await stranger.goto(path);
      await stranger.waitForURL(/\/fa\/login(\?|$)/);
    }
  });
});
