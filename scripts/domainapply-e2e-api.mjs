#!/usr/bin/env node
// The admin's half of scripts/compose-domainapply-e2e.sh (T-344, T-346). The hosts and the certificates that domain-apply reads
// are written by the real admin API, so the run proves what an admin's own steps leave behind: a chain the upload route checked and
// a key it sealed to the intake key, not rows a test invented. Every call goes through Caddy to the admin host of the moment.
//
//   node scripts/domainapply-e2e-api.mjs enrol   --state S --host H --port P --ca F --otp F --username N   first login of a reset admin
//   node scripts/domainapply-e2e-api.mjs hosts   --state S --host H --port P --ca F --panel H --admin H --zone Z
//   node scripts/domainapply-e2e-api.mjs pending --state S --host H --port P --ca F                       prints apply_pending
//   node scripts/domainapply-e2e-api.mjs upload  --state S --host H --port P --ca F --kind K --chain F --key F   prints the row's id
//   node scripts/domainapply-e2e-api.mjs retire  --state S --host H --port P --ca F --id I [--id I ...]
//
// --ca may be given more than once. The password, the TOTP secret, the session and the last TOTP step are carried between the calls
// in S (mode 0600): one sign-in serves the run, since the admin API counts sign-ins per network (spec 10.2). Nothing secret is
// printed: stdout holds only the value named above, a failure names the step and the status (fixed rule 8).
import {chmodSync, readFileSync, writeFileSync} from "node:fs";
import {setTimeout as sleep} from "node:timers/promises";

import {client, expectStatus, generatePassword, stepOf, totp} from "./e2e-seed.mjs";

const flags = (name) => process.argv.flatMap((arg, i) => (arg === name ? [process.argv[i + 1]] : []));
const flag = (name) => {
  const [value] = flags(name);
  if (value === undefined) throw new Error(`${name} is missing`);
  return value;
};

// A TOTP step is spent once (AUTH 5), so every proof waits for a step after the last one this run used.
async function code(state) {
  while (stepOf() <= state.step) await sleep(500);
  state.step = stepOf();
  return totp(state.totp);
}

// A GET that needs no session charges no sign-in throttle. The answer may be an error for a while: the container was just
// started again, or Caddy does not serve this host yet.
async function waitForAdmin(admin) {
  for (let i = 0; i < 90; i++) {
    try {
      const r = await admin.call("GET", "/me");
      if (r.status < 500) return r;
    } catch {
      // Not listening, or the certificate is not yet one of --ca.
    }
    await sleep(1000);
  }
  throw new Error("the admin site did not answer within 90 s with a certificate of --ca");
}

async function session(admin, state) {
  if ((await waitForAdmin(admin)).status === 200) return;
  const body = {username: state.username, password: state.password, totp_code: await code(state)};
  const login = await expectStatus("admin login", await admin.call("POST", "/auth/login", body), 200);
  if (login.json?.state !== "ready") throw new Error("admin login: not ready");
}

// A D88 step-up operation takes a token made for exactly this request and good for one use.
async function stepUp(admin, state, method, path) {
  const body = {code: await code(state), for: {method, path}};
  const proof = await expectStatus(`step-up for ${method} ${path}`, await admin.call("POST", "/auth/totp/fresh", body), 201);
  if (typeof proof.json?.token !== "string") throw new Error(`step-up for ${method} ${path}: no token in the answer`);
  return {"X-Ctrlz-Step-Up": proof.json.token};
}

// The first sign-in after `ctrlz-admin reset-password`: a password of the run's own, then the authenticator.
async function enrol(admin) {
  const found = /one-time password:\s*(\S+)/.exec(readFileSync(flag("--otp"), "utf8"));
  if (!found) throw new Error("the password file holds no one-time password");
  const state = {username: flag("--username"), password: generatePassword(), totp: "", step: 0};
  await waitForAdmin(admin);
  const first = await expectStatus("first login", await admin.call("POST", "/auth/login", {username: state.username, password: found[1]}), 200);
  if (first.json?.state !== "setup_required") throw new Error("first login: it did not ask for setup");
  await expectStatus("new password", await admin.call("POST", "/me/password", {current_password: found[1], new_password: state.password}), 204);
  const setup = await expectStatus("totp setup", await admin.call("POST", "/me/totp/setup", {}), 200);
  state.totp = setup.json.secret;
  await expectStatus("totp confirm", await admin.call("POST", "/me/totp/confirm", {code: await code(state)}), 204);
  return state;
}

const commands = {
  async hosts(admin, state) {
    const proof = await stepUp(admin, state, "PUT", "/settings/domain");
    const body = {dns_zone: flag("--zone"), panel_host: flag("--panel"), admin_host: flag("--admin")};
    await expectStatus("save the domain", await admin.call("PUT", "/settings/domain", body, proof), 200);
  },
  async pending(admin) {
    const view = await expectStatus("read the domain", await admin.call("GET", "/settings/domain"), 200);
    console.log(String(view.json.apply_pending));
  },
  async upload(admin, state) {
    const kind = flag("--kind");
    const body = {kind, chain_pem: readFileSync(flag("--chain"), "utf8"), key_pem: readFileSync(flag("--key"), "utf8")};
    const proof = await stepUp(admin, state, "POST", "/certificates");
    const made = await expectStatus(`upload a ${kind} certificate`, await admin.call("POST", "/certificates", body, proof), 201);
    // The run's panel pairs name the claim host too, so the claim host must take them.
    if (made.json.claim_host_missing) throw new Error("upload: the certificate is said to miss the claim host");
    console.log(made.json.id);
  },
  async retire(admin, state) {
    await expectStatus("totp fresh", await admin.call("POST", "/auth/totp/fresh", {code: await code(state)}), 200);
    for (const id of flags("--id")) await expectStatus("retire a certificate", await admin.call("POST", `/certificates/${id}:retire`), 204);
  },
};

async function main() {
  const command = process.argv[2];
  const statePath = flag("--state");
  let state;
  if (command !== "enrol") {
    try {
      state = JSON.parse(readFileSync(statePath, "utf8"));
    } catch {
      // A parse error of Node quotes the text, and this text holds the password.
      throw new Error("the state file cannot be read");
    }
  }
  const jar = new Map(state?.cookies ?? []);
  // The origin as a browser writes it, the port in it unless it is 443.
  const {origin} = new URL(`https://${flag("--host")}:${flag("--port")}`);
  const admin = client(origin, flags("--ca").map((file) => readFileSync(file)), {jar});
  const save = (value) => {
    writeFileSync(statePath, JSON.stringify({...value, cookies: [...jar]}), {mode: 0o600});
    chmodSync(statePath, 0o600);
  };
  if (command === "enrol") {
    save(await enrol(admin));
    return;
  }
  if (!Object.hasOwn(commands, command)) throw new Error(`unknown command ${command}`);
  await session(admin, state);
  try {
    await commands[command](admin, state);
  } finally {
    // A spent TOTP step is remembered also when the command failed.
    save(state);
  }
}

try {
  await main();
} catch (e) {
  // The message names a step and a status, never a value.
  console.error(`domainapply-e2e-api: ${e instanceof Error ? e.message : "failed"}`);
  process.exit(1);
}
