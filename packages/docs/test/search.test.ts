import {mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {gzipSync} from "node:zlib";

import {afterAll, beforeAll, describe, expect, it} from "vitest";

import {buildAll} from "../scripts/index.mjs";
import {apiDocuments, type ApiSearchSource} from "../src/search/api.ts";
import {buildIndex, documentsOf, IndexTooLargeError} from "../src/search/build.ts";
import {hitHref, openIndex, searchHits} from "../src/search/client.ts";
import {MAX_COMPRESSED_BYTES, type SearchDoc} from "../src/search/options.ts";

// p7 11.4. The index is built by the same code the build runs, read back the way the browser reads it, and asked with words typed the way a
// person types them.

const h = (depth: number, text: string, id: string) => `${"#".repeat(depth)} ${text} \\{#${id}\\}`;
const dirs: string[] = [];
const scratch = () => {
  const dir = mkdtempSync(path.join(tmpdir(), "docs-search-"));
  dirs.push(dir);
  return dir;
};
afterAll(() => {
  for (const d of dirs.splice(0)) rmSync(d, {recursive: true, force: true});
});

/** A content tree with two pages in each language, and a wizard folder with one platform. */
function tree() {
  const root = scratch();
  const write = (rel: string, text: string) => {
    mkdirSync(path.dirname(path.join(root, rel)), {recursive: true});
    writeFileSync(path.join(root, rel), text);
  };
  write(
    "content/manifest.json",
    JSON.stringify([
      {id: "welcome", set: "guide", section: "getting-started", order: 0},
      {id: "windows", set: "guide", section: "set-up-a-device", platform: "windows", order: 1},
      {id: "overview", set: "tech", section: "servers-and-ports", order: 0},
    ]),
  );
  // Persian pages: the words are written with Arabic Yeh and Kaf in the query below, and with Persian letters here.
  write("content/fa/guide/welcome.mdx", [h(1, "خوش آمدید", "welcome"), "کتاب راهنما برای کاربر.", h(2, "نصب", "install"), "دستگاه را وصل کنید و می‌خواهم ببینم."].join("\n\n"));
  write("content/en/guide/welcome.mdx", [h(1, "Welcome", "welcome"), "The guide for a user.", h(2, "Install", "install"), "Connect the device."].join("\n\n"));
  write("content/fa/guide/windows.mdx", [h(1, "ویندوز", "windows"), "گام‌ها", h(2, "گام‌ها", "steps"), '<SetupSteps platform="windows" version="11" />'].join("\n\n"));
  write("content/en/guide/windows.mdx", [h(1, "Windows", "windows"), "Steps", h(2, "Steps", "steps"), '<SetupSteps platform="windows" version="11" />'].join("\n\n"));
  write("content/fa/tech/overview.mdx", [h(1, "سرورها", "overview"), "درگاه ۵۳ برای DNS است."].join("\n\n"));
  write("content/en/tech/overview.mdx", [h(1, "Servers", "overview"), "Port 53 is for DNS."].join("\n\n"));
  const guide = {versions: [{id: "11", name: "Windows 11", steps: [{title: "Open the network settings", text: "Open Settings and find Wi-Fi."}]}]};
  write("setup/fa/windows.json", JSON.stringify({versions: [{id: "11", name: "ویندوز", steps: [{title: "تنظیمات شبکه را باز کنید", text: "تنظیمات را باز کنید."}]}]}));
  write("setup/en/windows.json", JSON.stringify(guide));
  return {contentDir: path.join(root, "content"), setupDir: path.join(root, "setup"), outDir: path.join(root, "out")};
}

describe("the build of the indexes", () => {
  let built: ReturnType<typeof buildAll>;
  let dirs_: ReturnType<typeof tree>;
  beforeAll(() => {
    dirs_ = tree();
    built = buildAll(dirs_);
  });

  const indexOf = (set: string, locale: "fa" | "en") => {
    const file = built.files.find((f) => f.set === set && f.locale === locale)!.file;
    return openIndex(JSON.parse(readFileSync(path.join(dirs_.outDir, file), "utf8")), locale);
  };

  it("writes one file for each set and language, named by a hash of its content, and a loader for each", () => {
    expect(built.files.map((f) => `${f.set}-${f.locale}`).sort()).toEqual(["guide-en", "guide-fa", "tech-en", "tech-fa"]);
    for (const f of built.files) expect(f.file).toMatch(new RegExp(`^search-${f.set}-${f.locale}-[0-9a-f]{12}\\.json$`));
    const loaders = readFileSync(path.join(dirs_.outDir, "loaders.ts"), "utf8");
    for (const f of built.files) expect(loaders).toContain(`"${f.set}/${f.locale}": () => import("./${f.file}")`);
  });

  it("finds a Persian page with a word typed on an Arabic keyboard (Arabic Kaf and Yeh)", () => {
    const hits = searchHits(indexOf("guide", "fa"), "\u0643\u062a\u0627\u0628", "fa");
    expect(hits.map((x) => x.key)).toContain("welcome#");
  });

  it("finds a word written with a zero-width joiner by the same word typed with a space, and with Latin digits for Persian ones", () => {
    expect(searchHits(indexOf("guide", "fa"), "\u0645\u06cc \u062e\u0648\u0627\u0647\u0645", "fa").map((x) => x.key)).toContain("welcome#install");
    expect(searchHits(indexOf("tech", "fa"), "53", "fa").map((x) => x.key)).toContain("overview#");
  });

  it("lands on the heading that holds the words, and on the top of the page for the words above the first heading", () => {
    const en = indexOf("guide", "en");
    const hit = searchHits(en, "connect", "en")[0]!;
    expect(hit).toMatchObject({pageId: "welcome", anchor: "install", heading: "Install", title: "Welcome"});
    expect(hitHref("guide", hit)).toBe("/docs/guide/welcome#install");
    expect(hitHref("guide", {pageId: "welcome", anchor: ""})).toBe("/docs/guide/welcome");
  });

  it("finds the words of a wizard file that a platform page shows, which are not in the page itself", () => {
    const hits = searchHits(indexOf("guide", "en"), "wi-fi", "en");
    expect(hits.map((x) => x.pageId)).toContain("windows");
  });

  it("keeps the sets apart, and asks nothing for an empty query", () => {
    expect(searchHits(indexOf("guide", "en"), "dns", "en")).toEqual([]);
    expect(searchHits(indexOf("tech", "en"), "dns", "en").length).toBeGreaterThan(0);
    expect(searchHits(indexOf("tech", "en"), "   ", "en")).toEqual([]);
  });

  it("removes the files of an earlier build, so a stale index is never served", () => {
    const before = readdirSync(dirs_.outDir).filter((n) => n.startsWith("search-"));
    writeFileSync(path.join(dirs_.outDir, "search-guide-fa-000000000000.json"), "{}");
    buildAll(dirs_);
    const after = readdirSync(dirs_.outDir).filter((n) => n.startsWith("search-"));
    expect(after.sort()).toEqual(before.sort());
  });
});

describe("the entries of the API reference (p7 11.5)", () => {
  const source: ApiSearchSource = {
    operations: [
      {id: "listWidgets", method: "GET", path: "/widgets", summary: "List widgets", description: "Lists the widgets of the account."},
      {id: "createWidget", method: "POST", path: "/widgets", summary: "Create a widget", description: "Makes one."},
    ],
    texts: {listWidgets: "ویجت‌های حساب را فهرست می‌کند."},
    title: "API",
    tokens: {title: "Tokens", text: "A read token only reads."},
    errors: {title: "Errors", text: "The code rate_limited means slow down."},
  };

  it("has one entry for each operation and one each for the token section and the error table", () => {
    const docs = apiDocuments(source);
    expect(docs.map((d) => d.id)).toEqual(["api#tokens", "api#errors", "api#listWidgets", "api#createWidget"]);
    expect(docs.find((d) => d.id === "api#listWidgets")).toMatchObject({pageId: "api", anchor: "listWidgets", heading: "GET /widgets"});
  });

  it("holds the Persian text in Persian and the description of the document in English", () => {
    expect(apiDocuments(source).find((d) => d.anchor === "listWidgets")!.text).toContain("فهرست");
    expect(apiDocuments({...source, texts: {}}).find((d) => d.anchor === "listWidgets")!.text).toContain("Lists the widgets");
  });

  it("is found by a path, an id, a code and a word of the text, and opens /docs/api at the anchor", () => {
    const open = openIndex(JSON.parse(buildIndex("api", apiDocuments({...source, texts: {}}), "en").json), "en");
    for (const [query, anchor] of [["/widgets", "listWidgets"], ["createWidget", "createWidget"], ["rate_limited", "errors"], ["read token", "tokens"], ["lists the widgets", "listWidgets"]] as const) {
      const hits = searchHits(open, query, "en");
      expect(hits.map((h) => h.anchor), query).toContain(anchor);
      expect(hitHref("guide", hits.find((h) => h.anchor === anchor)!)).toBe("/docs/api#" + anchor);
    }
  });
});

describe("the guide index with the API reference", () => {
  const repo = path.resolve(import.meta.dirname, "../../..");
  let built: ReturnType<typeof buildAll>;
  let base: ReturnType<typeof tree>;
  beforeAll(() => {
    base = tree();
    built = buildAll({...base, uiDocsDir: path.join(repo, "packages/ui/src/docs"), messagesDir: path.join(repo, "packages/i18n/messages")});
  });
  const open = (set: string, locale: "fa" | "en") => openIndex(JSON.parse(readFileSync(path.join(base.outDir, built.files.find((f) => f.set === set && f.locale === locale)!.file), "utf8")), locale);

  it("finds an operation by its path in both languages and by its Persian text in Persian", () => {
    expect(searchHits(open("guide", "en"), "POST /endpoints", "en").map((h) => h.key)).toContain("api#createEndpoints");
    expect(searchHits(open("guide", "fa"), "createEndpoints", "fa").map((h) => h.key)).toContain("api#createEndpoints");
    // A word of the Persian text of listAnalyticsLogs that no other text holds as its subject.
    expect(searchHits(open("guide", "fa"), "گزارش فعالیت", "fa").map((h) => h.key)).toContain("api#listAnalyticsLogs");
  });

  it("finds the error table by a code, and keeps the API out of the technical index", () => {
    expect(searchHits(open("guide", "en"), "idempotency_key_reused", "en").map((h) => h.key)).toContain("api#errors");
    expect(searchHits(open("tech", "en"), "createEndpoints", "en")).toEqual([]);
  });
});

describe("the size limit", () => {
  const doc = (i: number, text: string): SearchDoc => ({id: `p${i}#`, pageId: `p${i}`, anchor: "", title: `Page ${i}`, heading: `Page ${i}`, text});
  // Random words do not compress, so the index of enough of them is over the limit however gzip does.
  const noise = (n: number) => Array.from({length: n}, () => Math.random().toString(36).slice(2)).join(" ");

  it("refuses an index over 300 KiB compressed, and says which", () => {
    const docs = Array.from({length: 40}, (_, i) => doc(i, noise(4_000)));
    let error: unknown;
    try {
      buildIndex("guide-en", docs, "en");
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(IndexTooLargeError);
    expect((error as Error).message).toMatch(/guide-en/);
    expect((error as IndexTooLargeError).bytes).toBeGreaterThan(MAX_COMPRESSED_BYTES);
  });

  it("accepts a small one, and reports the compressed size it measured", () => {
    const {json, compressed} = buildIndex("guide-en", [doc(1, "a few words")], "en");
    expect(compressed).toBe(gzipSync(json).length);
    expect(compressed).toBeLessThan(MAX_COMPRESSED_BYTES);
  });
});

describe("documentsOf", () => {
  it("makes one document for the top of a page and one for each section with words, and none for a heading with no words", () => {
    const page = {id: "x", set: "guide" as const, section: "problems", order: 0};
    const docs = documentsOf([{page, source: [h(1, "T", "t"), "Intro.", h(2, "A", "a"), h(2, "B", "b"), "Words of B."].join("\n\n")}]);
    expect(docs.map((d) => d.id)).toEqual(["x#", "x#b"]);
  });
});
