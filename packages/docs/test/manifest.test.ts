import {readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {ALLOWED_COMPONENTS} from "../src/allowed.ts";
import {LOCALES, navigation, pageHref, pagesOfSet, parseManifest, SECTIONS, SETS} from "../src/manifest.ts";

const root = path.resolve(import.meta.dirname, "../../..");
const page = (extra: Record<string, unknown> = {}) => ({id: "welcome", set: "guide", section: "getting-started", order: 0, ...extra});

describe("parseManifest", () => {
  it("reads a right file", () => {
    const {pages, problems} = parseManifest([page(), page({id: "windows", section: "set-up-a-device", platform: "windows", order: 1})]);
    expect(problems).toEqual([]);
    expect(pages.map((p) => p.id)).toEqual(["welcome", "windows"]);
    expect(pages[1]!.platform).toBe("windows");
  });

  const refused: [string, unknown, RegExp][] = [
    ["a file that is not a list", {}, /JSON array/],
    ["an entry that is not an object", [1], /must be an object/],
    ["an id with capitals", [page({id: "Welcome"})], /id must be/],
    ["the id of the API reference entries", [page({id: "api"})], /reserved/],
    ["an id with an underscore", [page({id: "a_b"})], /id must be/],
    ["an unknown set", [page({set: "blog"})], /set must be one of/],
    ["a section of the other set", [page({section: "install"})], /not a section of guide/],
    ["a platform on a technical page", [page({set: "tech", section: "install", platform: "windows"})], /only a guide page/],
    ["an order that is not a whole number", [page({order: 1.5})], /order must be/],
    ["a negative order", [page({order: -1})], /order must be/],
    ["a field that is unknown", [page({title: "x"})], /unknown field "title"/],
    ["the same page twice", [page(), page()], /listed twice/],
  ];
  it.each(refused)("refuses %s", (_name, value, finding) => {
    expect(parseManifest(value).problems.join("\n")).toMatch(finding);
  });

  it("allows the same id in the two sets", () => {
    expect(parseManifest([page(), page({set: "tech", section: "install"})]).problems).toEqual([]);
  });
});

describe("navigation", () => {
  const {pages} = parseManifest([
    page({id: "z", section: "problems", order: 0}),
    page({id: "b", order: 2}),
    page({id: "a", order: 2}),
    page({id: "first", order: 0}),
    page({id: "t", set: "tech", section: "install"}),
  ]);
  it("orders by section, then order, then id, and keeps the sets apart", () => {
    expect(pagesOfSet(pages, "guide").map((p) => p.id)).toEqual(["first", "a", "b", "z"]);
    expect(pagesOfSet(pages, "tech").map((p) => p.id)).toEqual(["t"]);
  });
  it("groups by section and leaves out a section with no page", () => {
    expect(navigation(pages, "guide").map((s) => [s.section, s.pages.map((p) => p.id)])).toEqual([
      ["getting-started", ["first", "a", "b"]],
      ["problems", ["z"]],
    ]);
  });
  it("names the route of a page", () => expect(pageHref({set: "guide", id: "welcome"})).toBe("/docs/guide/welcome"));
});

describe("the files of the repository", () => {
  it("has a manifest that reads clean", () => {
    const {problems, pages} = parseManifest(JSON.parse(readFileSync(path.join(root, "content/manifest.json"), "utf8")));
    expect(problems).toEqual([]);
    expect(pages.length).toBeGreaterThan(0);
    for (const set of SETS) expect(pages.some((p) => p.set === set), set).toBe(true);
  });

  it("has a text for every set and every section in both languages, and none for a section that does not exist", () => {
    for (const locale of LOCALES) {
      const messages = JSON.parse(readFileSync(path.join(root, `packages/i18n/messages/${locale}/docs.json`), "utf8")) as {sets: Record<string, string>; sections: Record<string, string>};
      expect(Object.keys(messages.sets).sort(), locale).toEqual([...SETS].sort());
      expect(Object.keys(messages.sections).sort(), locale).toEqual(SETS.flatMap((s) => [...SECTIONS[s]]).sort());
    }
  });

  it("maps exactly the components that check-docs lets a page use", () => {
    const source = readFileSync(path.join(import.meta.dirname, "../src/mdxComponents.tsx"), "utf8");
    const block = /DOC_COMPONENTS = \{([\s\S]*?)\} satisfies/.exec(source)![1]!;
    const mapped = [...block.matchAll(/^ {2}([A-Z][A-Za-z]*),?/gm)].map((m) => m[1]);
    expect(mapped.sort()).toEqual([...ALLOWED_COMPONENTS].sort());
  });
});
