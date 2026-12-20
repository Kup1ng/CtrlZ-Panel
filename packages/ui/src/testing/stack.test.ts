import {afterEach, describe, expect, it} from "vitest";

import {composeArgs, opsRecordArgs, opsTime, psqlArgs, randomPhone, runOpsRecord, runPsql, strongPassword, totp} from "./stack.ts";

// The parts of the shared helpers of the P7 stack specs that run without Docker. The calls themselves (a sign-in through Caddy, a statement in the stack's
// Postgres) run only on the stack, in step 10f of scripts/ci-web.sh.

// RFC 6238, appendix B, at the six digit width: the last six digits of the 8 digit vector for the SHA-1 secret "12345678901234567890". Put together here so that a
// secret scan of the published tree does not read the public test key as a credential.
const RFC_SECRET = ["GEZDGNBV", "GY3TQOJQ"].join("").repeat(2);

describe("totp", () => {
  it("matches the test vectors of RFC 6238", () => {
    expect(totp(RFC_SECRET, 59_000)).toBe("287082");
    expect(totp(RFC_SECRET, 1_111_111_109_000)).toBe("081804");
    expect(totp(RFC_SECRET, 2_000_000_000_000)).toBe("279037");
  });
  it("changes at the step boundary and not before it", () => {
    expect(totp(RFC_SECRET, 29_999)).toBe(totp(RFC_SECRET, 0));
    expect(totp(RFC_SECRET, 30_000)).not.toBe(totp(RFC_SECRET, 29_999));
  });
});

describe("generated values", () => {
  it("a password has 20 characters from four classes, and differs per call", () => {
    const a = strongPassword();
    expect(a).toHaveLength(20);
    expect(a).toMatch(/[a-z]/);
    expect(a).toMatch(/[A-Z]/);
    expect(a).toMatch(/[0-9]/);
    expect(a).toMatch(/[-_.!]/);
    expect(strongPassword()).not.toBe(a);
  });
  it("a phone is an Iranian mobile number of 11 digits", () => {
    expect(randomPhone()).toMatch(/^0912\d{7}$/);
  });
  it("a record time is UTC to the second", () => {
    expect(opsTime(new Date("2026-12-18T10:20:30.456Z"))).toBe("2026-12-18T10:20:30Z");
  });
});

describe("the way into the stack", () => {
  it("puts the project and the env file before the three files", () => {
    const args = composeArgs(["ps"], "E", "/d");
    expect(args.slice(0, 5)).toEqual(["compose", "-p", "ctrlz-e2e", "--env-file", "E"]);
    expect(args.filter((a) => a === "-f")).toHaveLength(3);
    expect(args.indexOf("--env-file")).toBeLessThan(args.indexOf("-f"));
    expect(args.slice(-1)).toEqual(["ps"]);
  });
  it("runs psql as the superuser of the ctrlz database in the postgres service, with the statement last", () => {
    const tail = psqlArgs("SELECT 1", "E", "/d").slice(5);
    const at = tail.indexOf("exec");
    expect(tail.slice(at, at + 6)).toEqual(["exec", "-T", "postgres", "gosu", "postgres", "psql"]);
    expect(tail).toContain("ON_ERROR_STOP=1");
    expect(tail.slice(-2)).toEqual(["-c", "SELECT 1"]);
  });
  it("sends a record to ctrlz-admin ops-record in the admin container", () => {
    const args = opsRecordArgs("E", "/d");
    expect(args.slice(args.indexOf("exec"))).toEqual(["exec", "-T", "admin", "ctrlz-admin", "ops-record"]);
  });
});

describe("runPsql and runOpsRecord", () => {
  const before = process.env.E2E_COMPOSE_ENV;
  afterEach(() => {
    if (before === undefined) delete process.env.E2E_COMPOSE_ENV;
    else process.env.E2E_COMPOSE_ENV = before;
  });

  it("refuse to run with no env file, which would resolve the secrets of the default folder", () => {
    delete process.env.E2E_COMPOSE_ENV;
    expect(() => runPsql("SELECT 1", () => ({status: 0}))).toThrow("E2E_COMPOSE_ENV");
    expect(() => runOpsRecord({v: 1}, () => ({status: 0}))).toThrow("E2E_COMPOSE_ENV");
  });
  it("send the record on standard input, never on the command line, and report a failure by its exit status", () => {
    process.env.E2E_COMPOSE_ENV = "E";
    const seen: {args: string[]; input?: string}[] = [];
    runOpsRecord({v: 1, run: {id: "x"}}, (_command, args, options) => {
      seen.push({args, input: options.input});
      return {status: 0};
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.input).toBe('{"v":1,"run":{"id":"x"}}');
    expect(seen[0]!.args.join(" ")).not.toContain('"v"');
    expect(() => runOpsRecord({v: 1}, () => ({status: 1}))).toThrow("exit 1");
    expect(() => runPsql("SELECT 1", () => ({status: 3}))).toThrow("exit 3");
    expect(runPsql("SELECT 1", () => ({status: 0, stdout: "one row"}))).toBe("one row");
  });
});
