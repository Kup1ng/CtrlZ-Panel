import {existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";

import {afterEach, describe, expect, it} from "vitest";

import {readContent, renderGenerated} from "../scripts/gen.mjs";

const root = path.resolve(import.meta.dirname, "../../..");
const content = path.join(root, "content");
const generated = path.resolve(import.meta.dirname, "../src/generated");

// The apps import the generated files, so a page added without running the generator would be a page that is not there. The same check as
// `node packages/docs/scripts/gen.mjs --check`, which the build of each app runs first.
describe("the generated files", () => {
  const {files, problems} = renderGenerated(content);

  it("are what the content gives now", () => {
    expect(problems).toEqual([]);
    for (const [name, text] of Object.entries(files)) {
      expect(existsSync(path.join(generated, name)), name).toBe(true);
      expect(readFileSync(path.join(generated, name), "utf8"), `${name}: run node packages/docs/scripts/gen.mjs`).toBe(text);
    }
  });

  it("import every page of the manifest in both languages, and nothing else", () => {
    const {pages} = readContent(content);
    const imports = [...files["pages.generated.ts"]!.matchAll(/import\("([^"]+)"\)/g)].map((m) => m[1]!.replace(/^(\.\.\/)+content\//, ""));
    const wanted = pages.flatMap((p) => ["fa", "en"].map((l) => `${l}/${p.set}/${p.id}.mdx`));
    expect(imports.sort()).toEqual(wanted.sort());
  });

  // Without the declaration of the `.mdx` module every import of a page is a type error (run 48969998195, steps 3 and 6 of ci-web).
  it("reach the declaration of the .mdx module, which names the file it is in", () => {
    const reference = /^\/\/\/ <reference path="([^"]+)" \/>$/m.exec(files["pages.generated.ts"]!);
    expect(reference?.[1]).toBe("../mdx.d.ts");
    const declaration = path.join(generated, reference![1]!);
    expect(existsSync(declaration)).toBe(true);
    expect(readFileSync(declaration, "utf8")).toContain('declare module "*.mdx"');
  });

  // The same for the pictures: the type check of CI runs before any `next build`, so no next-env.d.ts exists to declare `*.svg` (run 48972674794, step 3).
  // The reference is Next's own file, not a declaration of ours, which would clash with it as a second default export once next-env.d.ts is there.
  it("reach the declaration of the image modules that Next ships", () => {
    expect(files["images.generated.ts"]).toContain('/// <reference types="next/image-types/global" />');
    expect(existsSync(path.join(import.meta.dirname, "../src/assets.d.ts"))).toBe(false);
  });

  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, {recursive: true, force: true});
  });

  it("report a page that the manifest lists and the disk does not have, and a page with no title", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "docs-gen-"));
    dirs.push(dir);
    writeFileSync(path.join(dir, "manifest.json"), JSON.stringify([{id: "a", set: "guide", section: "problems", order: 0}, {id: "b", set: "guide", section: "problems", order: 1}]));
    mkdirSync(path.join(dir, "fa/guide"), {recursive: true});
    writeFileSync(path.join(dir, "fa/guide/b.mdx"), "words only\n");
    const found = readContent(dir).problems.join("\n");
    expect(found).toMatch(/fa[\\/]guide[\\/]a\.mdx is in the manifest and does not exist/);
    expect(found).toMatch(/en[\\/]guide[\\/]a\.mdx is in the manifest/);
    expect(found).toMatch(/b\.mdx has no level-one heading/);
  });
});
