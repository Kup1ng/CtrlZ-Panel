import {mkdirSync, mkdtempSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {dirname, join} from "node:path";

import {afterEach, describe, expect, it} from "vitest";

import {bootstrapProblems, checkDocs} from "../check-docs.mjs";

// p7 11.6 and 11.1 (T-454, T-458): the checks of check-docs.mjs that read the tree of files and not one page. They are shown failing on a small tree in a
// temporary folder (checkDocs takes a `root`), each case breaking one thing and asserting the exact finding, so a check that is deleted, or one that stops
// looking, is a red test. The tree of the repository itself is the last case of each part (check-docs.test.ts holds it for checkDocs).

const h = (depth: number, text: string, id: string) => `${"#".repeat(depth)} ${text} \\{#${id}\\}`;
const page = (...parts: string[]) => parts.join("\n\n") + "\n";
const FENCE = "`".repeat(3);

let dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs) rmSync(dir, {recursive: true, force: true});
  dirs = [];
});

/** Writes a tree of `path -> text` into a new temporary folder and returns its root. A path whose text is `null` is left out. */
function write(files: Record<string, string | null>): string {
  const root = mkdtempSync(join(tmpdir(), "ctrlz-docs-tree-"));
  dirs.push(root);
  for (const [path, text] of Object.entries(files)) {
    if (text === null) continue;
    const full = join(root, path);
    mkdirSync(dirname(full), {recursive: true});
    writeFileSync(full, text);
  }
  return root;
}

const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M0 0"/></svg>';
// The Figure stands on line 5 of the page: a heading, a blank line, words, a blank line, the figure.
const GUIDE = page(h(1, "Title", "title"), "Words.", '<Figure name="dns-path" alt="A path" />');
const TECH = page(h(1, "Title", "title"), "Words.");

/** The smallest tree that follows every rule: one page of each set in both languages, one drawing with its licence, one wizard file in both languages. */
const baseline = (): Record<string, string | null> => ({
  "content/manifest.json": JSON.stringify([
    {id: "welcome", set: "guide", section: "getting-started", order: 0},
    {id: "overview", set: "tech", section: "servers-and-ports", order: 0},
  ]),
  "content/images/dns-path.svg": SVG,
  "content/images/licences.json": JSON.stringify({"dns-path": {licence: "own"}}),
  "content/fa/guide/welcome.mdx": GUIDE,
  "content/en/guide/welcome.mdx": GUIDE,
  "content/fa/tech/overview.mdx": TECH,
  "content/en/tech/overview.mdx": TECH,
  "packages/ui/src/setup/content/fa/windows.json": "{}",
  "packages/ui/src/setup/content/en/windows.json": "{}",
});

const run = (over: Record<string, string | null>) => checkDocs({root: write({...baseline(), ...over})}).problems;

describe("checkDocs over a tree of files (spec 11.6)", () => {
  // Mutation caught: a baseline that is already broken (a finding that every case below would then pass by), or a check that reports on a clean tree.
  it("has no finding for the baseline tree, so each case below is about the one thing it breaks", () => {
    expect(run({})).toEqual([]);
  });

  // Mutation caught: the `licences && !licences[values.name]` test of checkSource is deleted.
  it("refuses a Figure whose drawing has no licence entry, in each language that shows it", () => {
    expect(run({"content/images/licences.json": "{}"})).toEqual([
      "content/fa/guide/welcome.mdx:5: the drawing dns-path has no licence entry in content/images/licences.json",
      "content/en/guide/welcome.mdx:5: the drawing dns-path has no licence entry in content/images/licences.json",
    ]);
  });

  // Mutation caught: the "has no drawing" loop over licences.json is deleted.
  it("refuses a licence entry that has no drawing", () => {
    expect(run({"content/images/licences.json": JSON.stringify({"dns-path": {licence: "own"}, ghost: {licence: "own"}})})).toEqual([
      "content/images/licences.json: ghost has no drawing",
    ]);
  });

  // Mutation caught: the check that an entry's licence is a non-empty string is deleted or loosened to "an entry exists".
  it.each([
    ["an empty licence", {licence: ""}],
    ["a licence of spaces", {licence: "  "}],
    ["an entry with no licence", {author: "Ctrl Z"}],
    ["a licence that is not text", {licence: 1}],
  ])("refuses %s", (_name, entry) => {
    expect(run({"content/images/licences.json": JSON.stringify({"dns-path": entry})})).toEqual(["content/images/licences.json: dns-path needs a licence"]);
  });

  // Mutation caught: the scan of the set folders for a file the manifest does not list is deleted.
  it("refuses a page on disk that the manifest does not list, in either set and either language", () => {
    expect(run({"content/fa/guide/extra.mdx": GUIDE})).toEqual(["content/fa/guide/extra.mdx: not in content/manifest.json"]);
    expect(run({"content/en/tech/extra.mdx": TECH})).toEqual(["content/en/tech/extra.mdx: not in content/manifest.json"]);
  });

  // Mutation caught: the scan that matches a file by its name alone and not by its set, so a tech page called like a guide page is taken as listed.
  it("does not take a page of the other set for a listed one", () => {
    // `welcome` is listed for the guide only: the same file name in the tech folder is a file the manifest does not list.
    expect(run({"content/en/tech/welcome.mdx": TECH})).toEqual(["content/en/tech/welcome.mdx: not in content/manifest.json"]);
  });

  // Mutation caught: the `!name.endsWith(".mdx")` refusal is deleted, or `.gitkeep` is no longer the one exception.
  it("refuses a file that is not .mdx in a set folder, and lets a .gitkeep through", () => {
    expect(run({"content/en/tech/notes.txt": "x"})).toEqual(["content/en/tech/notes.txt: only .mdx files are pages"]);
    expect(run({"content/fa/guide/welcome.md": "x"})).toEqual(["content/fa/guide/welcome.md: only .mdx files are pages"]);
    expect(run({"content/en/guide/.gitkeep": ""})).toEqual([]);
  });

  // Mutation caught: the comparison of the file lists of the two wizard folders is deleted.
  it("refuses wizard files that differ between the languages, whichever has the extra or the missing one", () => {
    const where = "packages/ui/src/setup/content";
    expect(run({[`${where}/fa/mac.json`]: "{}"})).toEqual([`${where}/en: the wizard files differ from the Persian ones`]);
    expect(run({[`${where}/en/mac.json`]: "{}"})).toEqual([`${where}/en: the wizard files differ from the Persian ones`]);
    expect(run({[`${where}/en/windows.json`]: null})).toEqual([`${where}/en: the wizard files differ from the Persian ones`]);
  });

  // Mutation caught: the `existsSync` refusal of a manifest page is deleted (the page would then be skipped silently).
  it("refuses a page the manifest lists and a language lacks", () => {
    expect(run({"content/en/tech/overview.mdx": null})).toEqual(["content/en/tech/overview.mdx: in the manifest, and not there"]);
    expect(run({"content/fa/guide/welcome.mdx": null})).toEqual(["content/fa/guide/welcome.mdx: in the manifest, and not there"]);
  });
});

// T-458: the install and first-login pages carry the first-admin command and the first sign-in steps. Parity compares the languages with each other, so a
// deletion made in both passes it; these cases delete in one language and expect the exact finding.
const INSTALL = page(
  h(1, "Install", "install"),
  "Step 7 runs `ctrlz-admin bootstrap` and ends with a refusal. See [the first admin](/docs/tech/first-login).",
);
const COMMAND = "  ctrlz-admin bootstrap --username owner --out-file /out/otp";
const loginPage = (parts: {command?: string[]; signIn?: string[]; heading?: boolean} = {}) =>
  [
    h(1, "First admin", "first-login"),
    h(2, "Make the first admin", "bootstrap"),
    [FENCE, "sudo docker compose run admin \\", ...(parts.command ?? [COMMAND]), FENCE].join("\n"),
    ...(parts.heading === false ? [] : [h(2, "The first sign-in", "first-sign-in")]),
    (parts.signIn ?? ["<Steps>", "", "1. Open the [sign-in page](/login).", "2. Type the name and the one-time password.", "3. Set a new password.", "", "</Steps>"]).join("\n"),
    h(2, "Lost", "lost"),
    "Words.",
  ].join("\n\n") + "\n";

const techTree = (over: Record<string, string | null> = {}) =>
  write({
    "content/fa/tech/install.mdx": INSTALL,
    "content/en/tech/install.mdx": INSTALL,
    "content/fa/tech/first-login.mdx": loginPage(),
    "content/en/tech/first-login.mdx": loginPage(),
    ...over,
  });
const en = (id: string) => `content/en/tech/${id}.mdx`;

describe("bootstrapProblems (T-458)", () => {
  // Mutation caught: a bootstrapProblems that refuses a correct pair of pages, so every case below would pass by refusing anything.
  it("has no finding for the two pages in both languages that carry the command and the steps", () => {
    expect(bootstrapProblems({root: techTree()})).toEqual([]);
  });

  // Mutation caught: the install or first-login page of the repository losing the command, its flags, the first-sign-in steps or the link between them.
  it("has no finding for the pages of the repository", () => {
    expect(bootstrapProblems()).toEqual([]);
  });

// Mutation caught, one for each row: the check of that row's name is deleted or loosened (the --username flag, the --out-file flag, the flags on the
// command's own line, a command in a fenced block, the heading id, the Steps list, three steps, the /login link, the install page's two mentions, a page that is missing).
  // Each case drops one thing from the English page alone, so the finding is the exact line for that file.
  const cases: [string, Record<string, string | null>, string[]][] = [
    ["a command with no --username", {[en("first-login")]: loginPage({command: ["  ctrlz-admin bootstrap --out-file /out/otp"]})}, [`${en("first-login")}: the ctrlz-admin bootstrap command shows no --username`]],
    ["a command with no --out-file", {[en("first-login")]: loginPage({command: ["  ctrlz-admin bootstrap --username owner"]})}, [`${en("first-login")}: the ctrlz-admin bootstrap command shows no --out-file`]],
    [
      "a command whose flags are on another line than the command",
      {[en("first-login")]: loginPage({command: ["  ctrlz-admin bootstrap", "  --username owner --out-file /out/otp"]})},
      [`${en("first-login")}: the ctrlz-admin bootstrap command shows no --username`, `${en("first-login")}: the ctrlz-admin bootstrap command shows no --out-file`],
    ],
    ["no command at all", {[en("first-login")]: loginPage({command: ["  echo hello"]})}, [`${en("first-login")}: no command block runs ctrlz-admin bootstrap`]],
    [
      "the command in a sentence and not in a fenced block",
      {[en("first-login")]: loginPage({command: ["  echo hello"]}) + "\nRun ctrlz-admin bootstrap --username owner --out-file /out/otp by hand.\n"},
      [`${en("first-login")}: no command block runs ctrlz-admin bootstrap`],
    ],
    ["no first sign-in heading", {[en("first-login")]: loginPage({heading: false})}, [`${en("first-login")}: no heading with the id first-sign-in`]],
    [
      "a first sign-in with no Steps",
      {[en("first-login")]: loginPage({signIn: ["1. Open the [sign-in page](/login).", "2. two", "3. three"]})},
      [`${en("first-login")}: the first sign-in has no <Steps> list`],
    ],
    [
      "a first sign-in of two steps",
      {[en("first-login")]: loginPage({signIn: ["<Steps>", "", "1. Open the [sign-in page](/login).", "2. two", "", "</Steps>"]})},
      [`${en("first-login")}: the first sign-in has fewer than 3 numbered steps`],
    ],
    [
      "a first sign-in that does not go to /login",
      {[en("first-login")]: loginPage({signIn: ["<Steps>", "", "1. Open the page.", "2. two", "3. three", "", "</Steps>"]})},
      [`${en("first-login")}: the first sign-in does not link to the sign-in page /login`],
    ],
    ["an install page that does not name the command", {[en("install")]: page(h(1, "Install", "install"), "See [the first admin](/docs/tech/first-login).")}, [`${en("install")}: the install page does not name the command ctrlz-admin bootstrap`]],
    ["an install page that does not point to first-login", {[en("install")]: page(h(1, "Install", "install"), "Step 7 runs `ctrlz-admin bootstrap`.")}, [`${en("install")}: the install page does not point to the first-login page`]],
    ["a first-login page that is not there", {[en("first-login")]: null}, [`${en("first-login")}: the page is missing (T-458)`]],
    ["an install page that is not there", {[en("install")]: null}, [`${en("install")}: the page is missing (T-458)`]],
  ];
  it.each(cases)("refuses %s", (_name, over, findings) => {
    expect(bootstrapProblems({root: techTree(over)})).toEqual(findings);
  });

  // Mutation caught: bootstrapProblems that reads the English pages only, so the same loss in the Persian page passes.
  it("reads the Persian pages too", () => {
    expect(bootstrapProblems({root: techTree({"content/fa/tech/first-login.mdx": loginPage({heading: false})})})).toEqual(["content/fa/tech/first-login.mdx: no heading with the id first-sign-in"]);
  });
});
