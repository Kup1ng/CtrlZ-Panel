#!/usr/bin/env node
// The API half of scripts/compose-restore-e2e.sh (T-353): it makes the data that the restore must bring back, the changes after
// the target that the restore must keep, and it asks the restored stack. Every step goes through the real admin and panel APIs, so
// the sealed values, the audit rows and the config log are what a running server writes and not rows a test invented.
//
//   node scripts/restore-e2e-api.mjs seed   --dir D --ca F --otp F   before the target: an admin with TOTP, three users, endpoints
//   node scripts/restore-e2e-api.mjs after  --dir D --ca F           after the target: suspend, reissue, delete, create
//   node scripts/restore-e2e-api.mjs verify --dir D --ca F           after `restore full --to`: who can still sign in
//   node scripts/restore-e2e-api.mjs id     --dir D --name N         one id of the state file, for the shell's SQL
//   node scripts/restore-e2e-api.mjs enrol  --dir D --ca F           before `ctrlz rekey`: user a sets up TOTP
//   node scripts/restore-e2e-api.mjs signin --dir D --ca F [--totp no]  after it: user a (with TOTP unless no) and the admin sign in
//
//   node scripts/restore-e2e-api.mjs more   --dir D --ca F [--name N]  one more endpoint ("damaged" unless N is given)
//
// State between the calls is in D/state.json (0600). Nothing secret is printed (fixed rule 8): messages name a step and a status.
import {randomUUID} from "node:crypto";
import {chmodSync, readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {setTimeout as sleep} from "node:timers/promises";

import {client, expectStatus, generatePassword, generatePhone, stepOf, totp, waitForApi} from "./e2e-seed.mjs";

const ADMIN_URL = "https://admin.localhost";
const PANEL_URL = "https://panel.localhost";
const ADMIN_USERNAME = "e2e-admin";

const flag = (name) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
};

const dir = flag("--dir");
const statePath = () => join(dir, "state.json");
const load = () => JSON.parse(readFileSync(statePath(), "utf8"));
function save(state) {
  writeFileSync(statePath(), JSON.stringify(state), {mode: 0o600});
  chmodSync(statePath(), 0o600);
}

// A TOTP step is spent once (AUTH 5), also across restores: the replay keeps the greater step. So each use waits for a new one.
async function code(state) {
  while (stepOf() <= (state.admin.step ?? 0)) await sleep(500);
  state.admin.step = stepOf();
  return totp(state.admin.totp);
}

async function adminSession(state, ca) {
  const admin = client(ADMIN_URL, ca);
  await waitForApi(admin, "the admin API");
  const login = await expectStatus("admin login", await admin.call("POST", "/auth/login", {username: ADMIN_USERNAME, password: state.admin.password, totp_code: await code(state)}), 200);
  if (login.json?.state !== "ready") throw new Error("admin login: not ready");
  await expectStatus("totp fresh", await admin.call("POST", "/auth/totp/fresh", {code: await code(state)}), 200);
  return admin;
}

async function panelSession(phone, password, ca) {
  const panel = client(PANEL_URL, ca);
  const login = await expectStatus("user login", await panel.call("POST", "/auth/login/password", {phone, password}), 200);
  if (login.json?.status !== "authenticated") throw new Error("user login: not authenticated");
  return panel;
}

async function createEndpoint(panel, name) {
  const types = await expectStatus("endpoint types", await panel.call("GET", "/endpoint-types"), 200);
  let profiles = (await expectStatus("profiles", await panel.call("GET", "/profiles"), 200)).json.items;
  if (profiles.length === 0) {
    const made = await expectStatus("create profile", await panel.call("POST", "/profiles", {name: "e2e", kind: "custom"}), 201);
    profiles = [made.json.profile];
  }
  const body = {type: types.json.types[0].key, names: [name], profile_id: profiles[0].id, confirm_destinations: true};
  const made = await expectStatus(`create endpoint ${name}`, await panel.call("POST", "/endpoints", body, {"Idempotency-Key": randomUUID()}), 201);
  return made.json.endpoints[0].id;
}

async function newUser(admin, label) {
  const phone = generatePhone();
  const made = await expectStatus(`create user ${label}`, await admin.call("POST", "/users", {phone, locale: "en"}), 201);
  return {phone, tenant: made.json.tenant_id, user: made.json.user_id, oneTime: made.json.one_time_password};
}

// A user sets a password of their own, so the account is one that the facts carry with its own hash.
async function ownPassword(user, ca) {
  const panel = await panelSession(user.phone, user.oneTime, ca);
  user.password = generatePassword();
  await expectStatus("user password", await panel.call("POST", "/account/password", {new_password: user.password}), 204);
  return panel;
}

async function seed(ca) {
  const m = /one-time password:\s*(\S+)/.exec(readFileSync(flag("--otp"), "utf8"));
  if (!m) throw new Error("the bootstrap file holds no one-time password");
  const state = {admin: {password: generatePassword()}, users: {}, endpoints: {}};

  const admin = client(ADMIN_URL, ca);
  await waitForApi(admin, "the admin API");
  const login = await expectStatus("admin login", await admin.call("POST", "/auth/login", {username: ADMIN_USERNAME, password: m[1]}), 200);
  if (login.json?.state !== "setup_required") throw new Error("the first login should require setup");
  await expectStatus("admin password", await admin.call("POST", "/me/password", {current_password: m[1], new_password: state.admin.password}), 204);
  const setup = await expectStatus("totp setup", await admin.call("POST", "/me/totp/setup", {}), 200);
  state.admin.totp = setup.json.secret;
  await expectStatus("totp confirm", await admin.call("POST", "/me/totp/confirm", {code: await code(state)}), 204);
  await expectStatus("totp fresh", await admin.call("POST", "/auth/totp/fresh", {code: await code(state)}), 200);

  // Three tenants: the rehearsal's tenant restore needs a second one to judge that only one changed (check 8).
  for (const label of ["a", "b", "c"]) state.users[label] = await newUser(admin, label);
  const a = await ownPassword(state.users.a, ca);
  state.endpoints.keep = await createEndpoint(a, "keep");
  state.endpoints.del = await createEndpoint(a, "del");
  const b = await ownPassword(state.users.b, ca);
  state.endpoints.other = await createEndpoint(b, "other");
  save(state);
}

// Everything here happens after the target time. The restore goes to the target, so what these changes made of the data is lost,
// and what they ended or narrowed must hold all the same (p7-admin-ops 9.7).
async function after(ca) {
  const state = load();
  const admin = await adminSession(state, ca);
  const {b, c} = state.users;
  await expectStatus("suspend tenant b", await admin.call("POST", `/tenants/${b.tenant}:suspend`, {reason: "test"}), 200);
  const path = `/tenants/${c.tenant}/users/${c.user}/one-time-password`;
  const proof = await expectStatus("reissue step-up", await admin.call("POST", "/auth/totp/fresh", {code: await code(state), for: {method: "POST", path}}), 201);
  const issued = await expectStatus("reissue for c", await admin.call("POST", path, {}, {"X-Ctrlz-Step-Up": proof.json.token}), 200);
  c.newOneTime = issued.json.one_time_password;

  const a = await panelSession(state.users.a.phone, state.users.a.password, ca);
  await expectStatus("delete endpoint", await a.call("POST", `/endpoints/${state.endpoints.del}:delete`, {}), 204);
  state.endpoints.late = await createEndpoint(a, "late");
  save(state);
}

// One more endpoint between two steps of the script. "damaged" is made on the timeline of the first restore and before the database
// is damaged: the restore to the end of the WAL must have it, and the restore to the target must not. "stolen" is made after the
// --last line of the theft case, so no restore from that line may have it.
async function more(ca) {
  const state = load();
  const name = flag("--name") ?? "damaged";
  const a = await panelSession(state.users.a.phone, state.users.a.password, ca);
  state.endpoints[name] = await createEndpoint(a, name);
  save(state);
}

async function loginAnswer(phone, password, ca) {
  const panel = client(PANEL_URL, ca);
  await waitForApi(panel, "the panel API");
  return panel.call("POST", "/auth/login/password", {phone, password});
}

// Who can sign in after the restore: the untouched user can, the one suspended after the target cannot, and the password that
// the admin replaced after the target stays replaced.
async function verify(ca) {
  const state = load();
  const {a, b, c} = state.users;
  await expectStatus("user a login", await loginAnswer(a.phone, a.password, ca), 200);
  const suspended = await loginAnswer(b.phone, b.password, ca);
  if (suspended.json?.code !== "account_suspended") throw new Error(`user b, suspended after the target: HTTP ${suspended.status} ${suspended.json?.code ?? ""}`);
  const old = await loginAnswer(c.phone, c.oneTime, ca);
  if (old.json?.code !== "invalid_credentials") throw new Error(`user c, the replaced one-time password: HTTP ${old.status} ${old.json?.code ?? ""}`);
  await expectStatus("user c, the reissued password", await loginAnswer(c.phone, c.newOneTime, ca), 200);
  await adminSession(state, ca);
  save(state);
}

// A seed sealed under the user_totp key that `ctrlz rekey user_totp` will re-encrypt (p7-admin-ops 10.10.9).
async function enrol(ca) {
  const state = load();
  const {a} = state.users;
  const panel = await panelSession(a.phone, a.password, ca);
  const setup = await expectStatus("user totp setup", await panel.call("POST", "/account/totp/setup", {}), 200);
  a.totp = setup.json.secret;
  await expectStatus("user totp confirm", await panel.call("POST", "/account/totp/confirm", {code: await userCode(a), saved: true}), 200);
  save(state);
}

async function userCode(user) {
  while (stepOf() <= (user.step ?? 0)) await sleep(500);
  user.step = stepOf();
  return totp(user.totp);
}

// The sign-ins that need the keys as they are now: the user's seed opens (or, after it was declared lost, TOTP is off), and the
// admin's seed opens.
async function signin(ca) {
  const state = load();
  const {a} = state.users;
  const answer = await loginAnswer(a.phone, a.password, ca);
  await expectStatus("user a password", answer, 200);
  if (flag("--totp") === "no") {
    if (answer.json?.status !== "authenticated") throw new Error(`user a without TOTP: ${answer.json?.status ?? ""}`);
  } else {
    if (answer.json?.status !== "mfa_required") throw new Error(`user a with TOTP: ${answer.json?.status ?? ""}`);
    const panel = client(PANEL_URL, ca);
    const again = await expectStatus("user a password again", await panel.call("POST", "/auth/login/password", {phone: a.phone, password: a.password}), 200);
    await expectStatus("user a second factor", await panel.call("POST", "/auth/login/totp", {ticket: again.json.ticket, totp_code: await userCode(a)}), 200);
  }
  await adminSession(state, ca);
  save(state);
}

async function main() {
  const [, , command] = process.argv;
  if (!dir) throw new Error("--dir is required");
  if (command === "id") {
    const id = load().endpoints[flag("--name")] ?? load().users[flag("--name")]?.tenant;
    if (!/^[0-9a-f-]{36}$/.test(id ?? "")) throw new Error("no such id");
    console.log(id);
    return;
  }
  const ca = readFileSync(flag("--ca"));
  if (command === "seed") return seed(ca);
  if (command === "after") return after(ca);
  if (command === "more") return more(ca);
  if (command === "verify") return verify(ca);
  if (command === "enrol") return enrol(ca);
  if (command === "signin") return signin(ca);
  throw new Error("usage: restore-e2e-api.mjs seed|after|more|verify|id|enrol|signin --dir D");
}

try {
  await main();
} catch (e) {
  console.error(`restore-e2e-api: ${e instanceof Error ? e.message : "failed"}`);
  process.exit(1);
}
