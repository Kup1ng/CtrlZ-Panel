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
// For `restore tenant` (p7-admin-ops 9.9), two customers x and y:
//
//   node scripts/restore-e2e-api.mjs customers --dir D --ca F               x and y, made alike
//   node scripts/restore-e2e-api.mjs view      --dir D --ca F --name N --out F  what the API answers N, in one fixed order
//   node scripts/restore-e2e-api.mjs lose      --dir D --ca F [--name N]    after the target: x (or N) removes things and adds one
//   node scripts/restore-e2e-api.mjs lose-again --dir D --ca F --name N     after a later target: N removes more of what is left
//   node scripts/restore-e2e-api.mjs back      --dir D --ca F --before F    after `--only`: x has what it lost, against its view before
//   node scripts/restore-e2e-api.mjs erase     --dir D --ca F               x deletes its own account
//   node scripts/restore-e2e-api.mjs returned  --dir D --ca F               after --undo-erasure: back, and no old password opens it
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

async function createProfile(panel, name) {
  const made = await expectStatus(`create profile ${name}`, await panel.call("POST", "/profiles", {name, kind: "custom"}), 201);
  return made.json.profile.id;
}

// The endpoint uses the profile given; with none, the customer's first one, which is made when there is none.
async function createEndpoint(panel, name, profile) {
  const types = await expectStatus("endpoint types", await panel.call("GET", "/endpoint-types"), 200);
  let use = profile;
  if (!use) {
    const profiles = (await expectStatus("profiles", await panel.call("GET", "/profiles"), 200)).json.items;
    use = profiles.length === 0 ? await createProfile(panel, "e2e") : profiles[0].id;
  }
  const body = {type: types.json.types[0].key, names: [name], profile_id: use, confirm_destinations: true};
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

async function addRules(panel, profile, patterns, folder) {
  const body = {patterns, action: "block", ...(folder ? {folder_id: folder} : {})};
  const made = await expectStatus("add rules", await panel.call("POST", `/profiles/${profile}/rules`, body), 201);
  return made.json.rules.map((r) => r.id);
}

// Two customers for `restore tenant`, made alike with the same names and patterns, so that a statement that lost the tenant would
// reach y as well as x. Each has a profile "keep" (a folder with two rules, one rule beside it) and a profile "gone" (one rule),
// and an endpoint on each: what x later removes is one of everything `--only` can name.
async function customers(ca) {
  const state = load();
  const admin = await adminSession(state, ca);
  state.profiles = {};
  for (const label of ["x", "y"]) {
    const user = await newUser(admin, label);
    state.users[label] = user;
    const panel = await ownPassword(user, ca);
    const keep = await createProfile(panel, "keep");
    const gone = await createProfile(panel, "gone");
    const folder = await expectStatus("create folder", await panel.call("POST", `/profiles/${keep}/folders`, {name: "work", kind: "standard"}), 201);
    await addRules(panel, keep, ["one.e2e.example", "two.e2e.example"], folder.json.id);
    [user.rootRule] = await addRules(panel, keep, ["three.e2e.example"]);
    await addRules(panel, gone, ["four.e2e.example"]);
    user.folder = folder.json.id;
    Object.assign(state.profiles, {[`${label}keep`]: keep, [`${label}gone`]: gone});
    state.endpoints[`${label}laptop`] = await createEndpoint(panel, "laptop", keep);
    state.endpoints[`${label}phone`] = await createEndpoint(panel, "phone", gone);
  }
  save(state);
}

const byId = (items) => [...items].sort((a, b) => a.id.localeCompare(b.id));

// The object keys in one order, so that two answers that say the same are the same bytes.
const ordered = (value) =>
  Array.isArray(value)
    ? value.map(ordered)
    : value && typeof value === "object"
      ? Object.fromEntries(Object.keys(value).sort().map((k) => [k, ordered(value[k])]))
      : value;

// What the API answers a customer of the things `restore tenant` deals in: the profiles with their folders and rules, and the
// endpoints.
async function answers(user, ca) {
  const panel = await panelSession(user.phone, user.password, ca);
  const get = async (what, path) => (await expectStatus(what, await panel.call("GET", path), 200)).json;
  const profiles = byId((await get("profiles", "/profiles")).items);
  for (const profile of profiles) {
    profile.folders = byId((await get("folders", `/profiles/${profile.id}/folders`)).folders);
    const page = await get("rules", `/profiles/${profile.id}/rules`);
    if (page.next_cursor) throw new Error("rules: more than one page");
    profile.rules = byId(page.items);
  }
  const endpoints = await get("endpoints", "/endpoints");
  return ordered({profiles, endpoints: {...endpoints, items: byId(endpoints.items)}});
}

// Written to a file of the work directory, which only root reads: the answer holds resolver ids.
async function view(ca) {
  const state = load();
  const answer = await answers(state.users[flag("--name")], ca);
  writeFileSync(flag("--out"), JSON.stringify(answer), {mode: 0o600});
  save(state);
}

// After the target: x (or N) removes an endpoint, the profile that endpoint used, a folder with its rules and a rule, and adds one
// rule, which the restore of the removed things must leave in place. y does the same as x: the copy only inserts and leaves a row that
// is still there, so a restore of x that lost the tenant shows in y only by bringing back something that y had removed.
async function lose(ca) {
  const state = load();
  const label = flag("--name") ?? "x";
  const user = state.users[label];
  const keep = state.profiles[`${label}keep`];
  const gone = state.profiles[`${label}gone`];
  const panel = await panelSession(user.phone, user.password, ca);
  await expectStatus("delete the endpoint", await panel.call("POST", `/endpoints/${state.endpoints[`${label}phone`]}:delete`, {}), 204);
  await expectStatus("delete the profile", await panel.call("DELETE", `/profiles/${gone}`), 204);
  await expectStatus("delete the folder", await panel.call("DELETE", `/profiles/${keep}/folders/${user.folder}`), 204);
  await expectStatus("delete the rule", await panel.call("DELETE", `/profiles/${keep}/rules/${user.rootRule}`), 204);
  [user.added] = await addRules(panel, keep, ["after.e2e.example"]);
  save(state);
}

// The same after the later target of --undo-erasure, for a customer that has lost once already: the other endpoint and the rule that
// the first loss added were there at that target and go now. A new endpoint and rule, made after it, take their place, so the
// comparison of the rows still has one of each to look at.
async function loseAgain(ca) {
  const state = load();
  const label = flag("--name");
  const user = state.users[label];
  const keep = state.profiles[`${label}keep`];
  const panel = await panelSession(user.phone, user.password, ca);
  await expectStatus("delete the other endpoint", await panel.call("POST", `/endpoints/${state.endpoints[`${label}laptop`]}:delete`, {}), 204);
  await expectStatus("delete the added rule", await panel.call("DELETE", `/profiles/${keep}/rules/${user.added}`), 204);
  await addRules(panel, keep, ["later.e2e.example"]);
  await createEndpoint(panel, "tablet", keep);
  save(state);
}

// The names of what differs, never the values: an answer holds resolver ids.
function same(what, got, want) {
  if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error(`${what} differs`);
}

// x after `restore tenant --only`: the removed profile, folder and rules are as they were, the rule added after the target is
// still there, the endpoint that was kept is as it was, and the removed one is back under another identity, switched off, which
// its owner can switch on.
async function back(ca) {
  const state = load();
  const user = state.users.x;
  const {xkeep: keep, xgone: gone} = state.profiles;
  const before = JSON.parse(readFileSync(flag("--before"), "utf8"));
  const now = await answers(user, ca);
  const profile = (answer, id) => {
    const found = answer.profiles.find((p) => p.id === id);
    if (!found) throw new Error("a profile of x is missing");
    return found;
  };
  const names = (p) => p.folders.map((f) => `${f.id} ${f.name}`);
  const rules = (list) => list.map((r) => `${r.id} ${r.pattern} ${r.folder_id ?? ""}`).sort();
  same("the number of profiles", now.profiles.length, before.profiles.length);
  same("the folders of keep", names(profile(now, keep)), names(profile(before, keep)));
  const added = profile(now, keep).rules.filter((r) => r.id === user.added);
  if (added.length !== 1) throw new Error("the rule added after the target is gone");
  same("the rules of keep", rules(profile(now, keep).rules), rules([...profile(before, keep).rules, ...added]));
  same("the rules of gone", rules(profile(now, gone).rules), rules(profile(before, gone).rules));

  const endpoint = (answer, id) => {
    const found = answer.endpoints.items.find((e) => e.id === id);
    if (!found) throw new Error("an endpoint of x is missing");
    return found;
  };
  const {xlaptop, xphone} = state.endpoints;
  const untimed = (e) => {
    const copy = {...e};
    delete copy.updated_at;
    return copy;
  };
  same("the endpoint that was kept", untimed(endpoint(now, xlaptop)), untimed(endpoint(before, xlaptop)));
  const phone = endpoint(now, xphone);
  if (phone.admin_state !== "hard_disabled") throw new Error(`the restored endpoint is ${phone.admin_state}`);
  if (phone.resolver_id === endpoint(before, xphone).resolver_id) throw new Error("the restored endpoint has its old resolver id");
  same("the profile of the restored endpoint", phone.profile_id, gone);
  const panel = await panelSession(user.phone, user.password, ca);
  await expectStatus("switch the restored endpoint on", await panel.call("PATCH", `/endpoints/${xphone}`, {admin_state: "enabled"}), 200);
  save(state);
}

// x ends its own account, which asks for its factors again first.
async function erase(ca) {
  const state = load();
  const user = state.users.x;
  const panel = await panelSession(user.phone, user.password, ca);
  await expectStatus("reauth", await panel.call("POST", "/auth/reauth", {password: user.password}), 204);
  await expectStatus("delete the account", await panel.call("POST", "/account:delete", {phone: user.phone, password: user.password, keep_analytics: true}), 204);
  save(state);
}

// After --undo-erasure: the admin has the account again, and the password of before opens nothing, since no proof of a person is
// brought back.
async function returned(ca) {
  const state = load();
  const user = state.users.x;
  const admin = await adminSession(state, ca);
  await expectStatus("the account that came back", await admin.call("GET", `/tenants/${user.tenant}`), 200);
  const old = await loginAnswer(user.phone, user.password, ca);
  if (old.json?.code !== "invalid_credentials") throw new Error(`the old password after --undo-erasure: HTTP ${old.status} ${old.json?.code ?? ""}`);
  save(state);
}

async function main() {
  const [, , command] = process.argv;
  if (!dir) throw new Error("--dir is required");
  if (command === "id") {
    const name = flag("--name");
    const id = load().endpoints[name] ?? load().profiles?.[name] ?? load().users[name]?.tenant;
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
  const tenantSteps = {customers, view, lose, "lose-again": loseAgain, back, erase, returned};
  if (Object.hasOwn(tenantSteps, command)) return tenantSteps[command](ca);
  throw new Error("usage: restore-e2e-api.mjs seed|after|more|verify|id|enrol|signin|customers|view|lose|lose-again|back|erase|returned --dir D");
}

try {
  await main();
} catch (e) {
  console.error(`restore-e2e-api: ${e instanceof Error ? e.message : "failed"}`);
  process.exit(1);
}
