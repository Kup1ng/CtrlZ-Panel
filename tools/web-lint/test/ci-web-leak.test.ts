import {spawnSync} from "node:child_process";
import {existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";

import {describe, expect, it} from "vitest";

import {asToken, leakPatterns, phoneTail, TOKEN_HEAD} from "../../../scripts/ci-web-leak-patterns.mjs";

// Step 10f1 of scripts/ci-web.sh looks for these values in the logs of the front tier (merge-r4-8). The step itself needs the stack; what it looks
// for is decided here, so a spelling of the phone or a recorded code that the scan misses cannot go unseen.
const seed = {user: {phone: "09121234567", password: "user-secret-pass"}, admin: {password: "admin-secret-pass", totp_secret: "JBSWY3DPEHPK3PXP"}};
const noop = [
  JSON.stringify({to: "+989121234567", template: "otp", values: {code: "482913"}}),
  JSON.stringify({to: "+989121234567", template: "otp", values: {code: "AB12CD34", locale: "en"}}),
  "",
].join("\n");

describe("the phone", () => {
  it("is searched by its last ten digits, which are in the local form, the +98 form the API stores and a %2B98 URL", () => {
    expect(phoneTail("09121234567")).toBe("9121234567");
    expect(phoneTail("+989121234567")).toBe("9121234567");
    const {fixed} = leakPatterns(seed, noop);
    expect(fixed).toContain("9121234567");
    for (const spelling of ["09121234567", "+989121234567", "%2B989121234567"]) expect(spelling).toContain("9121234567");
  });
});

describe("leakPatterns", () => {
  const {fixed, regex, records} = leakPatterns(seed, noop);

  it("holds the seed's secrets and the header names", () => {
    for (const value of ["user-secret-pass", "admin-secret-pass", "JBSWY3DPEHPK3PXP", "Authorization", "Cookie"]) expect(fixed).toContain(value);
  });

  it("holds every code the noop driver recorded, and not a short value such as a locale", () => {
    expect(records).toBe(2);
    expect(regex).toHaveLength(2);
    expect(regex.some((p: string) => new RegExp(p).test('GET /x?code=482913 HTTP'))).toBe(true);
    expect(regex.some((p: string) => new RegExp(p).test("signup AB12CD34"))).toBe(true);
    expect(regex.some((p: string) => new RegExp(p).test("locale en"))).toBe(false);
  });

  it("matches a code as a whole token, so a timestamp or a longer number that contains it is not a hit", () => {
    const code = new RegExp(asToken("482913"));
    expect(code.test('{"ts":1732412123.482913,"msg":"x"}')).toBe(false);
    expect(code.test("took 14829135 bytes")).toBe(false);
    expect(code.test('"msg":"482913"')).toBe(true);
    expect(code.test("482913")).toBe(true);
  });

  it("escapes what a value holds, so a code with a dot or a bracket cannot widen the pattern", () => {
    expect(new RegExp(asToken("a.b+c")).test("a.b+c")).toBe(true);
    expect(new RegExp(asToken("a.b+c")).test("aXbbc")).toBe(false);
  });

  it("counts no record for an empty file, which the command line refuses", () => {
    expect(leakPatterns(seed, "\n").records).toBe(0);
  });

  // D67: an invite is never texted, so its token is in no noop record. The stack spec writes it to a file and the scan looks for the token itself.
  it("holds each invite token, whole and by its head, and counts them (none is a scan that cannot see the invite link)", () => {
    const link = (`${"Ctrlz-invite-fixture"}_Aa-09`).repeat(6).slice(0, 140);
    const found = leakPatterns(seed, noop, `${link}\n\n${link.toLowerCase()}\n`);
    expect(found.tokens).toBe(2);
    expect(found.fixed).toContain(link);
    expect(found.fixed).toContain(link.slice(0, TOKEN_HEAD));
    expect(TOKEN_HEAD).toBe(40);
    expect(leakPatterns(seed, noop).tokens).toBe(0);
    // The scan's other patterns stay.
    expect(found.fixed).toContain("user-secret-pass");
    expect(found.regex).toHaveLength(2);
  });
});

// The share link of the stack run is a path (/s/<token>) and the API token a bearer: the two things R21 and rule 8 keep out of the front tier's logs
// that neither the seed nor the SMS file knows.
describe("the share and API tokens of the run", () => {
  // Built from parts, so that no secret scan reads a fixture as a credential. A share token is 43 characters, an API token "ctz_" and 64.
  const share = "Share-fixture_".repeat(4).slice(0, 43);
  const api = `ctz_${"Api-fixture_".repeat(6).slice(0, 64)}`;

  // Catches: the second file ignored, and only the whole value searched.
  it("finds a log line that holds one, whole or cut after forty characters", () => {
    const found = leakPatterns(seed, noop, "", `${share}\n${api}\n`);
    expect(found.bearers).toBe(2);
    expect(found.tokens).toBe(0);
    const hit = (line: string) => found.fixed.some((value) => line.includes(value));
    expect(hit(`{"uri":"/en/s/${share}"}`)).toBe(true);
    expect(hit(`GET /en/s/${share.slice(0, TOKEN_HEAD)}`)).toBe(true);
    expect(hit(`bearer ${api.slice(0, TOKEN_HEAD)}`)).toBe(true);
    expect(hit('{"uri":"/en/s/","status":200}')).toBe(false);
  });

  // Catches: the command line passing a run whose bearer file is missing or empty, which would scan for nothing of the two.
  it("is refused by the command line when the file is missing or empty", () => {
    const script = fileURLToPath(new URL("../../../scripts/ci-web-leak-patterns.mjs", import.meta.url));
    const dir = mkdtempSync(join(tmpdir(), "ctrlz-leak-"));
    try {
      const file = (name: string, text: string) => {
        writeFileSync(join(dir, name), text);
        return join(dir, name);
      };
      const args = [file("seed.json", JSON.stringify(seed)), file("noop.jsonl", noop), join(dir, "fixed"), join(dir, "regex"), file("invite.txt", "i".repeat(140))];
      // No admin secrets: the file is absent until a spec makes an admin of its own.
      const run = (bearer: string) => spawnSync(process.execPath, [script, ...args, bearer, join(dir, "no-admin.txt")], {encoding: "utf8"});
      for (const bearer of [join(dir, "absent.txt"), file("empty.txt", "\n")]) {
        const refused = run(bearer);
        expect(refused.status, bearer).toBe(1);
        expect(refused.stderr).toContain("no share or API token");
        expect(existsSync(join(dir, "fixed"))).toBe(false);
      }
      expect(run(file("bearer.txt", `${share}\n`)).status).toBe(0);
    } finally {
      rmSync(dir, {recursive: true, force: true});
    }
  });

  // Catches: an admin's secrets counted as bearers, so that a run with no share or API token passes; or the third file not read.
  it("is still refused when only the secrets of an admin were recorded, and those are searched for once it passes", () => {
    const admin = "Admin-fixture_".repeat(2);
    const found = leakPatterns(seed, noop, "", "", `${admin}\n`);
    expect(found.bearers).toBe(0);
    expect(found.tokens).toBe(0);
    expect(found.fixed).toContain(admin);

    const script = fileURLToPath(new URL("../../../scripts/ci-web-leak-patterns.mjs", import.meta.url));
    const dir = mkdtempSync(join(tmpdir(), "ctrlz-leak-"));
    try {
      const file = (name: string, text: string) => {
        writeFileSync(join(dir, name), text);
        return join(dir, name);
      };
      const args = [file("seed.json", JSON.stringify(seed)), file("noop.jsonl", noop), join(dir, "fixed"), join(dir, "regex"), file("invite.txt", "i".repeat(140))];
      const adminFile = file("admin.txt", `${admin}\n`);
      const run = (bearer: string) => spawnSync(process.execPath, [script, ...args, bearer, adminFile], {encoding: "utf8"});
      const refused = run(file("empty.txt", ""));
      expect(refused.status).toBe(1);
      expect(refused.stderr).toContain("no share or API token");
      expect(existsSync(join(dir, "fixed"))).toBe(false);
      expect(run(file("bearer.txt", `${share}\n`)).status).toBe(0);
      expect(readFileSync(join(dir, "fixed"), "utf8")).toContain(`${admin}\n`);
    } finally {
      rmSync(dir, {recursive: true, force: true});
    }
  });
});
