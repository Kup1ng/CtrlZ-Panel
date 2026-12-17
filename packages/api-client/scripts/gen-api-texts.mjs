// Spec p7 11.5 (T-457): the Persian text of each operation of /docs/api is a file `content/fa/api/<operationId>.mdx`, and the page loads them from one small
// JSON file that this script writes, the way gen-public-docs.mjs does for the document itself. No renderer and no request at run time.
//
//   node packages/api-client/scripts/gen-api-texts.mjs [--in content/fa/api] [--out packages/ui/src/docs/publicApiTexts.generated.json]
//
// A text is plain paragraphs and `code` spans, which is what the page draws (proseOf in apiDocsModel.ts reads exactly that). The files end in .mdx so they sit
// with the other documentation, but they are not pages of the manifest and are never compiled: that is why the subset is narrow and checked here, and a text that
// leaves it (a heading, a list, a link, an element, an expression, an address) is an error and not a quietly different page. A test
// (packages/ui/src/docs/apiTexts.test.ts) fails when the JSON is not what this script writes from the files, and when an operation has no text or a text has no operation.

import {existsSync, readdirSync, readFileSync, writeFileSync} from "node:fs";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../..");

function arg(name, fallback) {
  const at = process.argv.indexOf(`--${name}`);
  return at > 0 && process.argv[at + 1] ? resolve(process.argv[at + 1]) : fallback;
}

const ID = /^[A-Za-z][A-Za-z0-9]*$/;
// A raw control byte in a text is a broken escape (the \b of a pattern turned into a backspace): refuse it.
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const PERSIAN = /[\u0600-\u06ff]/;

/** What is wrong with one text, as a list of lines; empty when the text is right. */
export function problemsOf(text) {
  const problems = [];
  if (text.trim() === "") return ["is empty"];
  if (CONTROL.test(text)) problems.push("holds a raw control byte");
  if (!PERSIAN.test(text)) problems.push("holds no Persian text");
  // Code spans are literal text in MDX, so what is inside them is judged apart from the prose around them.
  const prose = text.replace(/`[^`\n]*`/g, "x");
  if (prose.includes("`")) problems.push("has a code span that is not closed on its line");
  if (/[<>{}]/.test(prose)) problems.push("holds a character of markup or of an expression (< > { }) outside a code span");
  if (/https?:|\/\/|www\./i.test(text)) problems.push("holds an address (rule 9: nothing here leads off the panel)");
  if (/\]\(|!\[/.test(text)) problems.push("holds a Markdown link or image");
  for (const line of text.split("\n")) {
    if (/^\s*(#|>|[-*+]\s|\d+[.)]\s|\||import\s|export\s|---)/.test(line)) problems.push(`has a line that is a heading, list, quote, table, import or export: ${JSON.stringify(line.slice(0, 40))}`);
  }
  if (/\*\*|__|~~/.test(prose)) problems.push("holds emphasis markup, which the page does not draw");
  return problems;
}

/** The files of `dir` as `{texts: {id: text}, problems: [..]}`. A text is its paragraphs with single blank lines between them, and no break inside a paragraph. */
export function readTexts(dir) {
  const texts = {};
  const problems = [];
  for (const name of readdirSync(dir).sort()) {
    if (name === ".gitkeep") continue;
    if (!name.endsWith(".mdx")) {
      problems.push(`${name}: only .mdx files are texts`);
      continue;
    }
    const id = name.slice(0, -4);
    if (!ID.test(id)) {
      problems.push(`${name}: the name is not an operation id`);
      continue;
    }
    const source = readFileSync(join(dir, name), "utf8").replace(/\r\n/g, "\n");
    const found = problemsOf(source);
    for (const line of found) problems.push(`${name}: ${line}`);
    if (found.length > 0) continue;
    texts[id] = source
      .trim()
      .split(/\n{2,}/)
      .map((paragraph) => paragraph.replace(/\s*\n\s*/g, " ").trim())
      .join("\n\n");
  }
  return {texts, problems};
}

/** The JSON file: `{fa: {operationId: text}}`, keys in order so the file is the same on every machine. */
export function buildTexts(dir) {
  const {texts, problems} = readTexts(dir);
  if (problems.length > 0) throw new Error(`the API texts are wrong:\n${problems.join("\n")}`);
  return {fa: Object.fromEntries(Object.entries(texts).sort(([a], [b]) => (a < b ? -1 : 1)))};
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const input = arg("in", join(root, "content", "fa", "api"));
  const output = arg("out", join(root, "packages", "ui", "src", "docs", "publicApiTexts.generated.json"));
  if (!existsSync(input)) throw new Error(`${input} does not exist`);
  const built = buildTexts(input);
  writeFileSync(output, `${JSON.stringify(built, null, 1)}\n`);
  console.log(`${Object.keys(built.fa).length} texts -> ${output}`);
}
