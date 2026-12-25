import {spawnSync} from "node:child_process";
import {chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";

import {afterAll, beforeAll, describe, expect, it} from "vitest";

import {judgeRun, listHash, partLine, proveSplit, readCases, type Case} from "../../../scripts/ci-web-parts.mjs";

// The split of the GitHub web run (spec 16.2): step 9 in N parts, each in a job of its own. What must never happen is a case
// that no part runs, a case that two parts run, or a part that runs nothing and is green. scripts/ci-web-parts.mjs judges that,
// and scripts/ci-web.sh calls it; both are run here, the second with stand-ins for pnpm (Playwright) and node.

const root = fileURLToPath(new URL("../../../", import.meta.url));
const cases = (...ids: string[]): Case[] => ids.map((id) => ({id, ran: true, name: `case ${id}`}));

describe("ci-web-parts: the split of the whole list", () => {
  const full = cases("a", "b", "c", "d", "e");

  it("accepts shards that share no case and are together the whole list", () => {
    expect(proveSplit(full, [cases("a", "b"), cases("c"), cases("d", "e")])).toEqual({total: 5, sizes: [2, 1, 2], sha: listHash(["a", "b", "c", "d", "e"])});
  });

  it("refuses a case that no shard holds, one that two hold, one the list lacks and an empty shard", () => {
    expect(() => proveSplit(full, [cases("a", "b"), cases("c", "d")])).toThrow(/1 case\(s\) are in no shard, the first: case e/);
    expect(() => proveSplit(full, [cases("a", "b", "c"), cases("c", "d", "e")])).toThrow(/in shard 1 and in shard 2: case c/);
    expect(() => proveSplit(full, [cases("a", "b", "c"), cases("d", "e", "z")])).toThrow(/the whole list lacks: case z/);
    expect(() => proveSplit(full, [cases("a", "b", "c", "d", "e"), []])).toThrow(/shard 2\/2 holds no case/);
    expect(() => proveSplit([], [[]])).toThrow(/the whole list holds no case/);
  });

  it("names the same whole suite by the same hash whatever the order, and another suite by another", () => {
    expect(listHash(["b", "a"])).toBe(listHash(["a", "b"]));
    expect(listHash(["a", "b"])).not.toBe(listHash(["a", "c"]));
    expect(listHash(["a", "b"])).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("ci-web-parts: what a part ran", () => {
  it("counts the cases that ran among those of the shard", () => {
    const run = [{id: "a", ran: true, name: "a"}, {id: "b", ran: false, name: "b"}];
    expect(judgeRun(cases("a", "b"), run)).toEqual({ran: 1, left: 1});
  });

  it("refuses a run that was not given its shard exactly, and a run in which nothing ran", () => {
    expect(() => judgeRun(cases("a", "b"), cases("a"))).toThrow(/was not given 1 case\(s\) of its shard, the first: case b/);
    expect(() => judgeRun(cases("a"), cases("a", "b"))).toThrow(/1 case\(s\) that are not of its shard, the first: case b/);
    expect(() => judgeRun(cases("a"), [{id: "a", ran: false, name: "a"}])).toThrow(/no case ran/);
    expect(() => judgeRun([], [])).toThrow(/no case ran/);
  });

  it("writes the line of a part in the shape the overlay reads", () => {
    const app = {total: 5, shard: 2, ran: 1, sha: "f".repeat(64)};
    expect(partLine(2, 4, {panel: app, admin: {...app, total: 3}}, 0)).toBe(`part=2/4 panel=5:2:1:${"f".repeat(64)} admin=3:2:1:${"f".repeat(64)} reruns=0`);
  });

  it("refuses a file that is not a list of cases or that names one twice", () => {
    const dir = mkdtempSync(join(tmpdir(), "ci-web-parts-"));
    try {
      for (const [content, want] of [["{}", /not a list of cases/], ['{"cases":[{"id":""}]}', /not a list of cases/], ['{"cases":[{"id":"a"},{"id":"a"}]}', /names a case twice/]] as const) {
        writeFileSync(join(dir, "f.json"), content);
        expect(() => readCases(join(dir, "f.json"))).toThrow(want);
      }
    } finally {
      rmSync(dir, {recursive: true, force: true});
    }
  });

  it("says what is wrong and exits 1 from the command line", () => {
    const r = spawnSync(process.execPath, [`${root}scripts/ci-web-parts.mjs`, "prove", "nowhere", "portal", "1", "4"], {encoding: "utf8"});
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("ci-web-parts: no such app: portal");
  });
});

// scripts/ci-web.sh with CTRLZ_WEB_GITHUB_PART. pnpm is a stand-in that, for Playwright, writes the files that the part reporter
// would write (the whole list, one shard of it, or a run), so what is judged is which steps and runs a part makes and what
// stops it. POSIX sh only: the runner is Linux.
describe.skipIf(process.platform === "win32")("ci-web.sh in a part of the GitHub run", () => {
  let dir = "";

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "ci-web-part-"));
    for (const d of ["scripts", "bin", "tools/web-lint", "apps/panel", "apps/admin", "runner/ctrlz-web"]) mkdirSync(`${dir}/${d}`, {recursive: true});
    writeFileSync(`${dir}/runner/ctrlz-web/installed`, "stub\n");
    for (const f of ["ci-web.sh", "ci-web-parts.mjs"]) writeFileSync(`${dir}/scripts/${f}`, readFileSync(`${root}scripts/${f}`));
    // Ten cases of the panel and six of the admin. FAKE breaks one thing, as a changed Playwright or a lost file would.
    writeFileSync(
      `${dir}/bin/playwright.js`,
      [
        'const fs = require("fs"), path = require("path");',
        "const app = path.basename(process.cwd());",
        'const args = process.argv.slice(2), list = args.includes("--list");',
        'const shard = (args.find((a) => a.startsWith("--shard=")) || "").slice(8);',
        'let ids = Array.from({length: app === "panel" ? 10 : 6}, (_, i) => app + "-" + i);',
        'if (shard) { const [k, n] = shard.split("/").map(Number); ids = ids.filter((_, i) => Math.floor((i * n) / ids.length) === k - 1); }',
        'const fake = process.env.FAKE || "";',
        'if (fake === "overlap" && list && shard === "2/4" && app === "panel") ids.push("panel-0");',
        'if (fake === "lost" && list && shard === "3/4" && app === "admin") ids.pop();',
        'if (fake === "dropped-in-run" && !list && app === "panel") ids.pop();',
        'const ran = !list && !(fake === "nothing-ran" && app === "admin");',
        "if (process.env.E2E_PART_REPORT) fs.writeFileSync(process.env.E2E_PART_REPORT, JSON.stringify({cases: ids.map((id) => ({id, ran, name: id}))}));",
        "",
      ].join("\n"),
    );
    const stub = (name: string, body: string) => {
      writeFileSync(`${dir}/bin/${name}`, `#!/bin/sh\nprintf '%s\\n' "${name} $*" >> "$STUB_LOG"\n${body}\nexit 0\n`);
      chmodSync(`${dir}/bin/${name}`, 0o755);
    };
    stub("pnpm", `case "$*" in "exec playwright test"*) exec "${process.execPath}" "${dir}/bin/playwright.js" "$@" ;; esac`);
    stub("node", `case "$1" in scripts/ci-web-parts.mjs) exec "${process.execPath}" "$@" ;; esac`);
  });
  afterAll(() => rmSync(dir, {recursive: true, force: true}));

  const run = (part: string, env: Record<string, string> = {}) => {
    writeFileSync(`${dir}/log`, "");
    rmSync(`${dir}/line`, {force: true});
    const r = spawnSync("sh", ["scripts/ci-web.sh"], {
      cwd: dir,
      encoding: "utf8",
      env: {
        PATH: `${dir}/bin:${process.env.PATH ?? ""}`,
        HOME: dir,
        STUB_LOG: `${dir}/log`,
        GITHUB_ACTIONS: "true",
        CTRLZ_WEB_GITHUB: "1",
        CTRLZ_WEB_GITHUB_PART: part,
        CTRLZ_WEB_PART_REPORT: `${dir}/line`,
        RUNNER_TEMP: `${dir}/runner`,
        ...env,
      },
    });
    const log = readFileSync(`${dir}/log`, "utf8").split("\n").filter((l) => l !== "");
    const line = existsSync(`${dir}/line`) ? readFileSync(`${dir}/line`, "utf8").trim() : "";
    return {status: r.status, out: r.stdout + r.stderr, log, line};
  };
  const runs = (log: string[]) => log.filter((l) => l.includes("playwright test") && !l.includes("--list"));

  it("runs steps 1 to 8 and no browser test in the static part", () => {
    const r = run("static");
    expect(r.status, r.out).toBe(0);
    for (const seen of ["exec tsc --noEmit", "pnpm eslint .", "--no-bail test", "workspace-concurrency", "check-web-bundle", "check-licences"]) {
      expect(r.log.some((l) => l.includes(seen)), `${seen} did not run`).toBe(true);
    }
    expect(r.log.some((l) => l.includes("playwright test"))).toBe(false);
    expect(r.out).toContain("ci-web: the static part ran steps 1 to 8: step 9 (the browser tests) was NOT run here");
  });

  it("builds, proves the split and runs its shard of both apps in a browser part, and only part 1 makes the header reruns", () => {
    const lines: string[] = [];
    for (const k of [1, 2, 3, 4]) {
      const r = run(`${k}/4`);
      expect(r.status, r.out).toBe(0);
      // The build is this part's own, and no other step of the static part runs.
      expect(r.log.filter((l) => l.startsWith("pnpm") && !l.includes("playwright"))).toEqual(["pnpm --no-bail --filter ./apps/* --workspace-concurrency=1 build"]);
      // Per app: the whole list and four shard lists.
      expect(r.log.filter((l) => l.includes("--list"))).toHaveLength(10);
      expect(runs(r.log).filter((l) => l === `pnpm exec playwright test --shard=${k}/4`)).toHaveLength(2);
      expect(runs(r.log).filter((l) => l.includes("headers.spec.ts"))).toHaveLength(k === 1 ? 4 : 0);
      expect(runs(r.log)).toHaveLength(k === 1 ? 6 : 2);
      expect(r.line).toMatch(new RegExp(`^part=${k}/4 panel=10:[0-9]+:[0-9]+:[0-9a-f]{64} admin=6:[0-9]+:[0-9]+:[0-9a-f]{64} reruns=${k === 1 ? 4 : 0}$`));
      lines.push(r.line);
    }
    // The four parts together are the whole suite of each app.
    for (const at of [1, 2]) expect(lines.reduce((sum, line) => sum + Number(line.split(" ")[at]?.split(":")[1]), 0)).toBe(at === 1 ? 10 : 6);
  });

  it.each([
    ["overlap", /a case is in shard 1 and in shard 2: panel-0/],
    ["lost", /1 case\(s\) are in no shard, the first: admin-4/],
    ["dropped-in-run", /the run was not given 1 case\(s\) of its shard/],
    ["nothing-ran", /no case ran/],
  ])("is red and writes no line when the split or the run is wrong: %s", (fake, want) => {
    const r = run("1/4", {FAKE: fake});
    expect(r.status).toBe(1);
    expect(r.out).toMatch(want);
    expect(r.out).toMatch(/ci-web: {3}step 9:/);
    expect(r.line).toBe("");
  });

  it("refuses a part that is no part, a part with a skip switch and a part without the GitHub switch", () => {
    // Typed here: left to inference the environments widen into one another's names as `undefined`, which tsc refuses.
    const refused: [string, Record<string, string>, RegExp][] = [
      ["5/4", {}, /names part 5 of 4/],
      ["statics", {}, /is static or I\/N/],
      ["static", {CTRLZ_WEB_SKIP_E2E: "1"}, /takes no CTRLZ_WEB_SKIP_/],
      ["static", {CTRLZ_WEB_GITHUB: "0"}, /goes with CTRLZ_WEB_GITHUB=1/],
    ];
    for (const [part, env, want] of refused) {
      const r = run(part, env);
      expect(r.status, part).not.toBe(0);
      expect(r.out).toMatch(want);
      expect(r.log.some((l) => l.includes("playwright")), part).toBe(false);
    }
  });
});
