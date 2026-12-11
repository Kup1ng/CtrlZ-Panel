import {existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";

import {afterEach, beforeEach, describe, expect, it} from "vitest";

import {pruneStandalone} from "../../../scripts/prune-standalone.mjs";

// scripts/prune-standalone.mjs takes sharp and libvips out of the standalone folder after `next build`. The folder here is a small
// copy of what pnpm leaves there: the store with the real packages, and links that point into it.
describe("pruneStandalone", () => {
  let dir: string;
  const put = (path: string, content = "x") => {
    mkdirSync(dirname(join(dir, path)), {recursive: true});
    writeFileSync(join(dir, path), content);
  };

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "prune-"));
  });
  afterEach(() => rmSync(dir, {recursive: true, force: true}));

  it("removes sharp, its native packages and the links to them, and keeps everything else", () => {
    put("node_modules/.pnpm/sharp@0.35.5_x/node_modules/sharp/lib/index.js");
    put("node_modules/.pnpm/@img+sharp-libvips-linux-x64@1.3.4/node_modules/@img/sharp-libvips-linux-x64/lib/libvips-cpp.so.8");
    put("node_modules/.pnpm/@img+colour@1.1.0/node_modules/@img/colour/index.cjs");
    put("node_modules/.pnpm/next@16.4.5_y/node_modules/next/package.json");
    put("node_modules/.pnpm/react@19.3.1/node_modules/react/index.js");
    mkdirSync(join(dir, "node_modules/.pnpm/node_modules"), {recursive: true});
    symlinkSync(join(dir, "node_modules/.pnpm/sharp@0.35.5_x/node_modules/sharp"), join(dir, "node_modules/.pnpm/node_modules/sharp"), "junction");
    symlinkSync(join(dir, "node_modules/.pnpm/sharp@0.35.5_x/node_modules/sharp"), join(dir, "node_modules/.pnpm/next@16.4.5_y/node_modules/sharp"), "junction");

    const removed = pruneStandalone(dir);

    expect(removed.sort()).toEqual([
      "node_modules/.pnpm/@img+colour@1.1.0",
      "node_modules/.pnpm/@img+sharp-libvips-linux-x64@1.3.4",
      "node_modules/.pnpm/next@16.4.5_y/node_modules/sharp",
      "node_modules/.pnpm/node_modules/sharp",
      "node_modules/.pnpm/sharp@0.35.5_x",
    ]);
    expect(existsSync(join(dir, "node_modules/.pnpm/next@16.4.5_y/node_modules/next/package.json"))).toBe(true);
    expect(existsSync(join(dir, "node_modules/.pnpm/react@19.3.1/node_modules/react/index.js"))).toBe(true);
    expect(existsSync(join(dir, "node_modules/.pnpm/sharp@0.35.5_x"))).toBe(false);
  });

  it("is no error when there is no sharp, or no store", () => {
    put("node_modules/next/package.json");
    expect(pruneStandalone(dir)).toEqual([]);
    expect(pruneStandalone(join(dir, "missing"))).toEqual([]);
  });
});
