import {execFileSync} from "node:child_process";
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";

import {afterEach, beforeEach, describe, expect, it} from "vitest";

import {CONSTANT, COPY, SOURCE, generate, sha256} from "../../../scripts/gen-linux-script.mjs";
import {checkLinuxScript} from "../check-linux-script.mjs";

// The script, the copy the panel serves and the hash the wizard shows (p6-ops 9.9, T-367).

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const CHECK = fileURLToPath(new URL("../check-linux-script.mjs", import.meta.url));

describe("this repository", () => {
  // Catches: the script changed and committed without `node scripts/gen-linux-script.mjs`.
  it("has the served copy and the hash of the script as it is", () => expect(checkLinuxScript()).toEqual([]));

  // Catches: the copy taken out of the build, so an image could serve an older script than its page names.
  it("writes both again before next build of the panel", () => {
    const build = (JSON.parse(readFileSync(join(ROOT, "apps/panel/package.json"), "utf8")) as {scripts: {build: string}}).scripts.build;
    expect(build.indexOf("gen-linux-script.mjs")).toBeGreaterThan(-1);
    expect(build.indexOf("gen-linux-script.mjs")).toBeLessThan(build.indexOf("next build"));
  });

  // Catches: the check left out of the web CI, or run only after the build that rewrites what it reads.
  it("is checked by ci-web.sh before the build", () => {
    const ci = readFileSync(join(ROOT, "scripts/ci-web.sh"), "utf8");
    const at = ci.indexOf("node tools/web-lint/check-linux-script.mjs");
    expect(at).toBeGreaterThan(-1);
    // The line that runs the step, not the words "step 6", which the comments of that file use earlier.
    const build = ci.indexOf('step 6 "next build');
    expect(build).toBeGreaterThan(-1);
    expect(at).toBeLessThan(build);
  });
});

describe("checkLinuxScript", () => {
  let root: string;
  const put = (file: string, text: string) => {
    mkdirSync(dirname(join(root, file)), {recursive: true});
    writeFileSync(join(root, file), text);
  };
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "ctrlz-linux-"));
    put(SOURCE, "#!/bin/sh\necho one\n");
    put(COPY, "old\n");
    put(CONSTANT, "old\n");
    generate(root);
  });
  afterEach(() => rmSync(root, {recursive: true, force: true}));

  it("passes for what the generator wrote, and the constant is the hash sha256sum would print", () => {
    expect(checkLinuxScript({root})).toEqual([]);
    expect(readFileSync(join(root, CONSTANT), "utf8")).toContain(`LINUX_SCRIPT_SHA256 = "${sha256("#!/bin/sh\necho one\n")}"`);
  });

  it("names both outputs when the script changed", () => {
    put(SOURCE, "#!/bin/sh\necho two\n");
    const problems = checkLinuxScript({root});
    expect(problems).toHaveLength(2);
    expect(problems[0]).toContain(COPY);
    expect(problems[1]).toContain(CONSTANT);
  });

  it("names the copy alone when only the served file differs, even by one line end", () => {
    put(COPY, "#!/bin/sh\r\necho one\r\n");
    expect(checkLinuxScript({root})).toEqual([expect.stringContaining(COPY)]);
  });

  it("names the constant alone when only the hash is another", () => {
    put(CONSTANT, readFileSync(join(root, CONSTANT), "utf8").replace(/"[0-9a-f]{64}"/, `"${"0".repeat(64)}"`));
    expect(checkLinuxScript({root})).toEqual([expect.stringContaining(CONSTANT)]);
  });

  it("fails on a missing file and never passes by reading nothing", () => {
    rmSync(join(root, COPY));
    expect(checkLinuxScript({root})).toEqual([expect.stringContaining(`${COPY}: cannot be read`)]);
    rmSync(join(root, SOURCE));
    expect(checkLinuxScript({root}).join("\n")).toContain(`${SOURCE}: cannot be read`);
  });

  it("runs as a program", () => {
    expect(execFileSync(process.execPath, [CHECK], {encoding: "utf8"})).toContain("agree");
  });
});
