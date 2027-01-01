import {spawnSync} from "node:child_process";
import {createHmac, randomInt} from "node:crypto";
import {appendFileSync, readFileSync} from "node:fs";
import {join, resolve} from "node:path";


// The `playwright` fixture of the runner. @playwright/test exports no type of that name, so it is read from the fixture list.
export type Playwright = PlaywrightWorkerArgs["playwright"];
import type {APIRequestContext, PlaywrightWorkerArgs} from "@playwright/test";

// No `expect` of the runner here: the pure parts of this file are held by a unit test of vitest, which cannot load the Playwright runner.
function must(ok: boolean, what: string): void {
  if (!ok) throw new Error(what);
}

// What the stack specs of the P7 pages (apps/admin/e2e/p7.stack.spec.ts, apps/panel/e2e/p7.stack.spec.ts) share: the seed of scripts/e2e-seed.mjs, a TOTP code that no
// earlier code of the run has spent, an admin signed in through the API, a user made by the admin and signed in on the panel, and the two ways into the stack's
// own database that no route offers (a statement as the superuser, and the record that the host tool of the backups sends). The specs of P1 keep their own copies of
// the TOTP helpers; they are not rewritten here.
//
// This is a module of the e2e runner and nothing at run time: it is not part of any app bundle.

export const ADMIN_ORIGIN = "https://admin.localhost";
export const PANEL_ORIGIN = "https://panel.localhost";

/** What scripts/e2e-seed.mjs gives the stack so that an Endpoint has Resolvers values: its DNS zone and the addresses of the pair, primary first. */
export const STACK_ZONE = "dns.ctrlz.test";
export const STACK_DNS = ["192.0.2.1", "192.0.2.2"] as const;

export type StackSeed = {admin: {username: string; password: string; totp_secret: string}; user: {phone: string; password: string}};

/** The seed that step 10f of scripts/ci-web.sh made (E2E_SEED_FILE). */
export function readSeed(): StackSeed {
  const file = process.env.E2E_SEED_FILE;
  if (!file) throw new Error("E2E_SEED_FILE names the seed written by scripts/e2e-seed.mjs");
  return JSON.parse(readFileSync(file, "utf8")) as StackSeed;
}

/**
 * Writes a token that a stack spec sends through Caddy and Next (a share link's, in a path; an API token, as a bearer) beside the noop file, for
 * the log scan of step 10f1 (scripts/ci-web-leak-patterns.mjs). The folder is private to the run and is removed with it (scripts/ci-web.sh).
 */
export function recordBearer(token: string, dir = process.env.E2E_NOOP_DIR ?? resolve("../../deploy/compose/e2e-out")): void {
  appendFileSync(join(dir, "bearer-tokens.txt"), `${token}\n`, {mode: 0o600});
}

/**
 * Writes a secret of an admin that a stack spec made itself (a password, a TOTP key) for the same scan. A file of its own, because the scan takes
 * the lines of bearer-tokens.txt as the proof that the share and API tokens of the run are watched.
 */
export function recordAdminSecret(secret: string, dir = process.env.E2E_NOOP_DIR ?? resolve("../../deploy/compose/e2e-out")): void {
  appendFileSync(join(dir, "admin-secrets.txt"), `${secret}\n`, {mode: 0o600});
}

/** How much of a secret is enough to know a cut-off copy of it: Playwright shortens long addresses in its call logs. */
const SECRET_HEAD = 8;

/** `text` with every secret, and every cut-off start of one, replaced. */
export function hideSecrets(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of secrets) {
    if (!secret) continue;
    out = out.split(secret).join("<secret>");
    if (secret.length <= SECRET_HEAD) continue;
    const head = secret.slice(0, SECRET_HEAD).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(`${head}[A-Za-z0-9_-]*`, "g"), "<secret>");
  }
  return out;
}

/**
 * Runs a part of a stack spec that holds a live secret in an address or a header. Playwright's own errors quote both (the URL of a failed
 * navigation, the request headers of a failed API call), and the log of a webstack job is public, so what is thrown on has them cut out (rule 8).
 */
export async function withoutSecrets<T>(secrets: readonly string[], run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (caught) {
    const error = caught instanceof Error ? caught : new Error(String(caught));
    const hidden = new Error(hideSecrets(error.message, secrets));
    // The stack keeps the line of the failure; it starts with the message, so it is cut the same way.
    hidden.stack = hideSecrets(error.stack ?? error.message, secrets);
    throw hidden;
  }
}

/** RFC 6238, SHA-1, 6 digits, 30 seconds: what the authenticator app does. */
export function totp(secretBase32: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secretBase32.replace(/=+$/, "").replace(/\s/g, "").toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1]! & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

// A code is good for one 30 second step (AUTH 10.2: a spent step is `totp_step_reused`). The first code of a worker waits for the step after the one
// this module was loaded in, since the process before it may have spent that one, and every later code waits for a step of its own. Playwright loads the module once for
// all files of a worker, so the count holds across them as long as every spec takes its codes here.
let lastStep = Math.floor(Date.now() / 30_000);

/** Waits for a step that no code of this worker has used, and returns that step's code. A test that calls it sets a timeout with room for the wait. */
export async function nextCode(secretBase32: string): Promise<string> {
  while (Math.floor(Date.now() / 30_000) <= lastStep) await new Promise((done) => setTimeout(done, 500));
  lastStep = Math.floor(Date.now() / 30_000);
  return totp(secretBase32);
}

/** The admin of the seed, signed in with a password and a code over the API. The window of a fresh code is open for two hours after it (D88). */
export async function adminSession(playwright: Playwright, seed: StackSeed): Promise<APIRequestContext> {
  const api = await playwright.request.newContext({baseURL: ADMIN_ORIGIN, ignoreHTTPSErrors: true});
  const login = await api.post("/api/v1/auth/login", {data: {username: seed.admin.username, password: seed.admin.password, totp_code: await nextCode(seed.admin.totp_secret)}});
  must(login.status() === 200, `the admin signs in: status ${login.status()}`);
  return api;
}

/** A password the strength check accepts: 20 random characters from four classes (the same shape as the seed's). */
export function strongPassword(): string {
  const classes = ["abcdefghjkmnpqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "-_.!"];
  const pool = classes.join("");
  const chars = classes.map((c) => c[randomInt(c.length)]!);
  while (chars.length < 20) chars.push(pool[randomInt(pool.length)]!);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}

/** An Iranian mobile number in the local form, random per call: no SMS leaves the stack (the gateway is `noop`). */
export const randomPhone = () => `0912${String(randomInt(0, 10_000_000)).padStart(7, "0")}`;

export type MadeUser = {tenantId: string; userId: string; phone: string; oneTime: string; password?: string};

/** A user made by the admin (POST /users). The one-time password is in the answer once, and stays on the object for the spec's own sign-in. */
export async function createUser(admin: APIRequestContext, extra: {plan_id?: string} = {}): Promise<MadeUser> {
  const phone = randomPhone();
  const made = await admin.post("/api/v1/users", {data: {phone, locale: "en", ...extra}});
  must(made.status() === 201, `the admin makes a user: status ${made.status()}`);
  const body = (await made.json()) as {tenant_id: string; user_id: string; one_time_password: string};
  return {tenantId: body.tenant_id, userId: body.user_id, phone, oneTime: body.one_time_password};
}

/**
 * Signs the made user in on the panel with the one-time password and gives the account a password of its own, as the seed does. The context keeps the cookies, so a page
 * of the same browser context is signed in too. `made.password` is set for a later sign-in.
 */
export async function signInMadeUser(panel: APIRequestContext, made: MadeUser): Promise<void> {
  const login = await panel.post("/api/v1/auth/login/password", {data: {phone: made.phone, password: made.oneTime}});
  must(login.status() === 200, `the made user signs in with the one-time password: status ${login.status()}`);
  must(((await login.json()) as {status?: string}).status === "authenticated", "the one-time login is authenticated");
  made.password = strongPassword();
  const set = await panel.post("/api/v1/account/password", {data: {new_password: made.password}});
  must(set.status() === 204, `the made user sets a password: status ${set.status()}`);
}

// The way into the stack's own services, as scripts/e2e-seed.mjs and the admin stack spec reach them: `docker compose` of the project `ctrlz-e2e`, with the env file
// ci-web.sh made (E2E_COMPOSE_ENV). Nothing of the output is printed: it may hold a value (fixed rule 8), so a failure is reported as an exit class.
const COMPOSE_FILES = ["docker-compose.yml", "e2e.yml", "e2e-stack.yml"];

/** The argument vector of one `docker compose` call on the stack. `dir` is deploy/compose; from apps/<app>, where every run starts, it is two folders up. */
export function composeArgs(args: string[], envFile: string, dir = resolve("../../deploy/compose")): string[] {
  return ["compose", "-p", "ctrlz-e2e", "--env-file", envFile, ...COMPOSE_FILES.flatMap((f) => ["-f", resolve(dir, f)]), ...args];
}

/** The argument vector that runs one statement in the stack's Postgres as its superuser, over the container's socket. */
export function psqlArgs(sql: string, envFile: string, dir?: string): string[] {
  return composeArgs(
    ["exec", "-T", "postgres", "gosu", "postgres", "psql", "-U", "postgres", "-d", "ctrlz", "--no-psqlrc", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", sql],
    envFile,
    dir,
  );
}

/** The argument vector of `ctrlz-admin ops-record` in the admin container: the way the host tool of the backups reaches the database (p7-admin-ops 9.1). */
export function opsRecordArgs(envFile: string, dir?: string): string[] {
  return composeArgs(["exec", "-T", "admin", "ctrlz-admin", "ops-record"], envFile, dir);
}

type Run = (command: string, args: string[], options: {encoding: "utf8"; input?: string}) => {status: number | null; stdout?: string};

function envFileOrThrow(): string {
  const file = process.env.E2E_COMPOSE_ENV;
  if (!file) throw new Error("E2E_COMPOSE_ENV names the env file of the e2e stack (scripts/ci-web.sh step 10f)");
  return file;
}

/** Runs one statement as the superuser and returns what psql printed (rows only, unaligned). For what no route makes: a claim row, which a press of a claim link on a public address makes. */
export function runPsql(sql: string, run: Run = spawnSync as unknown as Run): string {
  const done = run("docker", psqlArgs(sql, envFileOrThrow()), {encoding: "utf8"});
  must(done.status === 0, `psql through the stack, exit ${done.status}`);
  return done.stdout ?? "";
}

/** Sends one closed record of internal/opsrec to `ctrlz-admin ops-record` on standard input, never on the command line. The closed shape refuses anything else with an exit status. */
export function runOpsRecord(record: object, run: Run = spawnSync as unknown as Run): void {
  const done = run("docker", opsRecordArgs(envFileOrThrow()), {encoding: "utf8", input: JSON.stringify(record)});
  must(done.status === 0, `ops-record through the stack, exit ${done.status}`);
}

/** The second of a time as the record of opsrec writes it: UTC, no fraction. */
export const opsTime = (at: Date) => at.toISOString().replace(/\.\d{3}Z$/, "Z");
