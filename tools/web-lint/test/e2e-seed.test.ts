import {readFileSync} from "node:fs";
import {fileURLToPath} from "node:url";

import {describe, expect, it} from "vitest";

import {
  base32Decode,
  COMPOSE_FILES,
  composeArgs,
  describeRun,
  DNS_ZONE,
  fixtureArgs,
  fixtureSql,
  generatePassword,
  generatePhone,
  NODE_ADDRESSES,
  ownAdminSql,
  PROJECT,
  readContainerFile,
  readerImage,
  SMS_TEMPLATES,
  stepOf,
  totp,
} from "../../../scripts/e2e-seed.mjs";
import {STACK_DNS, STACK_ZONE} from "../../../packages/ui/src/testing/stack.ts";

// The parts of scripts/e2e-seed.mjs that run without Docker. The rest of that script (the bootstrap
// container, Caddy's CA, the HTTPS calls) has not been executed: it is listed in deferred_runs.

// RFC 6238, appendix B: the SHA-1 secret "12345678901234567890" and the 8 digit codes.
// Put together here so that a secret scan of the published tree does not read the public test key as a credential.
const RFC_SECRET = ["GEZDGNBV", "GY3TQOJQ"].join("").repeat(2);

describe("totp (RFC 6238)", () => {
  it("matches the test vectors of appendix B, at 8 digits", () => {
    expect(totp(RFC_SECRET, 59_000, {digits: 8})).toBe("94287082");
    expect(totp(RFC_SECRET, 1_111_111_109_000, {digits: 8})).toBe("07081804");
    expect(totp(RFC_SECRET, 1_111_111_111_000, {digits: 8})).toBe("14050471");
    expect(totp(RFC_SECRET, 1_234_567_890_000, {digits: 8})).toBe("89005924");
    expect(totp(RFC_SECRET, 2_000_000_000_000, {digits: 8})).toBe("69279037");
  });
  it("gives the last six digits of the same code at the default width", () => {
    expect(totp(RFC_SECRET, 59_000)).toBe("287082");
  });
  it("changes at the step boundary and not before it", () => {
    expect(totp(RFC_SECRET, 29_999)).toBe(totp(RFC_SECRET, 0));
    expect(stepOf(30_000)).toBe(stepOf(0) + 1);
    expect(totp(RFC_SECRET, 30_000)).not.toBe(totp(RFC_SECRET, 29_999));
  });
  it("decodes base32 and refuses other characters", () => {
    expect(base32Decode("MFRGG===").toString()).toBe("abc");
    expect(() => base32Decode("0189")).toThrow();
  });
});

describe("generated values", () => {
  it("a password has 20 characters, from four classes, and differs per call", () => {
    const a = generatePassword();
    expect(a).toHaveLength(20);
    expect(a).toMatch(/[a-z]/);
    expect(a).toMatch(/[A-Z]/);
    expect(a).toMatch(/[0-9]/);
    expect(a).toMatch(/[-_.!]/);
    expect(generatePassword()).not.toBe(a);
  });
  it("a phone is an Iranian mobile number of 11 digits", () => {
    expect(generatePhone()).toMatch(/^0912\d{7}$/);
  });
});

describe("the compose project", () => {
  it("is not the project of the main stack, so a seed can never touch it", () => {
    expect(PROJECT).toBe("ctrlz-e2e");
    expect(PROJECT).not.toBe("ctrlz");
    expect(COMPOSE_FILES).toEqual(["docker-compose.yml", "e2e.yml", "e2e-stack.yml"]);
  });
});

// wp12-r1-1: the env file of the stack must reach every compose call, or the secrets resolve to the
// default directory and `compose run admin` fails on files that are not there.
describe("composeArgs", () => {
  it("puts --env-file before the files, so Compose reads CTRLZ_SECRETS_DIR from it", () => {
    const args = composeArgs(["run", "admin"], {envFile: "C:/tmp/env"});
    expect(args.slice(0, 5)).toEqual(["compose", "-p", "ctrlz-e2e", "--env-file", "C:/tmp/env"]);
    expect(args.indexOf("--env-file")).toBeLessThan(args.indexOf("-f"));
    expect(args.slice(-2)).toEqual(["run", "admin"]);
  });
  it("names the project and all three files, with or without an env file", () => {
    for (const args of [composeArgs(["ps"]), composeArgs(["ps"], {envFile: "e"})]) {
      expect(args.slice(0, 3)).toEqual(["compose", "-p", "ctrlz-e2e"]);
      expect(args.filter((a) => a === "-f")).toHaveLength(COMPOSE_FILES.length);
    }
    expect(composeArgs(["ps"])).not.toContain("--env-file");
  });
});

describe("describeRun", () => {
  it("says which class of failure it was, and never prints output", () => {
    expect(describeRun({error: {code: "ENOENT"}})).toContain("ENOENT");
    expect(describeRun({signal: "SIGTERM"})).toContain("SIGTERM");
    expect(describeRun({status: 125})).toContain("status 125");
  });
});

// merge-r4-9: the file `ctrlz-admin --out-file` writes is 0600 and owned by uid 65532. A Linux host user gets EACCES, and the seed then reads it
// as root in a throw-away container. Docker Desktop lets the host read it, which is why the first run never saw this.
describe("readContainerFile", () => {
  const eacces = () => Object.assign(new Error("denied"), {code: "EACCES"});
  it("reads the file itself when the host user may", () => {
    const run = () => {
      throw new Error("no container needed");
    };
    expect(readContainerFile("/d", "otp", {read: () => "one-time password: x", run, image: "img"})).toBe("one-time password: x");
  });
  it("reads it through the container on EACCES, with the pinned image", () => {
    const seen: string[] = [];
    const text = readContainerFile("/d", "otp", {
      read: () => {
        throw eacces();
      },
      run: (dir: string, name: string, image: string) => {
        seen.push(dir, name, image);
        return "one-time password: y";
      },
      image: "busybox:pinned",
    });
    expect(text).toBe("one-time password: y");
    expect(seen).toEqual(["/d", "otp", "busybox:pinned"]);
  });
  it("does not hide any other failure behind the container", () => {
    const missing = Object.assign(new Error("gone"), {code: "ENOENT"});
    expect(() =>
      readContainerFile("/d", "otp", {
        read: () => {
          throw missing;
        },
        run: () => "never",
        image: "img",
      }),
    ).toThrow("gone");
  });
  it("takes the reader image from the digest-pinned literal of caddy-init in the Compose file", () => {
    const compose = readFileSync(fileURLToPath(new URL("../../../deploy/compose/docker-compose.yml", import.meta.url)), "utf8");
    expect(readerImage(compose)).toMatch(/^busybox:[0-9.]+@sha256:[0-9a-f]{64}$/);
  });
});

// The noop gateway needs a mapping for every key the router can send, or the text is retried for ever (D1 group d: a deletion and a reset by an administrator
// send two notices the seed did not map). The keys are read from the Go file, so a template added there that the seed does not map fails here and not on a stack run.
describe("the SMS templates of the seed", () => {
  it("are every template of internal/sms/templates.go", () => {
    const go = readFileSync(fileURLToPath(new URL("../../../internal/sms/templates.go", import.meta.url)), "utf8");
    const keys = [...go.matchAll(/^\s*Template\w+\s*=\s*"([a-z_]+)"/gm)].map((m) => m[1]!);
    expect(keys.length).toBeGreaterThanOrEqual(8);
    expect(SMS_TEMPLATES.map(([key]) => key).sort()).toEqual([...keys].sort());
  });
});

// The pair and the zone are what makes a share link and the Resolvers values exist (internal/setup/view.go): without either the API answers
// "not ready", and the specs that once skipped themselves on that now fail.
describe("the location fixture of the seed", () => {
  const base = readFileSync(fileURLToPath(new URL("../../../deploy/compose/dev-locations.sql", import.meta.url)), "utf8");

  // Catches: a node id changed in the file and not in the seed, which leaves the UPDATE matching no row and the pair without an address.
  it("gives an address to each node the file makes, primary first", () => {
    const sql = fixtureSql(base);
    expect(sql.startsWith(base.trimEnd())).toBe(true);
    const pair = /INSERT INTO ctrlz\.node_pairs [^;]*?VALUES\s*\('[0-9a-f-]+', '([0-9a-f-]+)', '([0-9a-f-]+)'\)/.exec(base);
    expect(pair?.slice(1, 3)).toEqual(NODE_ADDRESSES.map(([id]) => id));
    for (const [id, ip] of NODE_ADDRESSES) expect(sql).toContain(`UPDATE ctrlz.nodes SET dns_advertised_ip = '${ip}' WHERE id = '${id}';`);
  });
  // Catches: a psql that goes on after a failed statement, and one that waits for a terminal.
  it("runs psql without a terminal and stops at the first error", () => {
    const args = fixtureArgs({envFile: "e"});
    expect(args.slice(0, 5)).toEqual(["compose", "-p", "ctrlz-e2e", "--env-file", "e"]);
    expect(args).toContain("-T");
    expect(args).toContain("ON_ERROR_STOP=1");
    expect(args).not.toContain("-c");
  });
  // Catches: the specs asserting a zone or an address that the seed no longer sets.
  it("is what the stack specs assert", () => {
    expect(STACK_ZONE).toBe(DNS_ZONE);
    expect([...STACK_DNS]).toEqual(NODE_ADDRESSES.map(([, ip]) => ip));
    expect(DNS_ZONE).toMatch(/^dns\.[a-z0-9-]+\.test$/);
  });
});

describe("the admin of its own that a spec asks for", () => {
  // Catches: a name that could end the quoted literal of the statement, or an upsert that would overwrite the row of another admin.
  it("takes a plain name only and never changes a row that is there", () => {
    expect(ownAdminSql("e2e-first-admin")).toBe("INSERT INTO ctrlz.admin_users (username, password_hash) VALUES ('e2e-first-admin', '-') ON CONFLICT (username) DO NOTHING;");
    for (const bad of ["", "a b", "x';--", "A", "a".repeat(65)]) expect(() => ownAdminSql(bad), bad).toThrow();
  });
});
