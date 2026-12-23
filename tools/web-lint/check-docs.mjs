// check-docs (p7 11.2, 11.3, 11.6, 13.2 X10): what a documentation page may say and may not say, and that the two languages say the same.
//
//   node tools/web-lint/check-docs.mjs        exit 1 on a finding
//
// A page is MDX, and MDX can import code, evaluate an expression and write raw HTML, none of which a page may do: the text is a build file that
// anyone who reaches the host can read, it holds nothing that belongs to an installation, and it draws only the components of packages/docs.
// The rules are read from the syntax tree, not from the text, so a heading, a code sample and an attribute are each judged as what they are.
//
// - No `import` or `export`, no `{expression}`, no raw HTML, no JSX element that is not in ALLOWED_COMPONENTS, no attribute a component does not take.
// - No `http:` address, no `https:` address of a real host (a reserved example name is fine), no IPv4 address outside the documentation,
//   private and loopback ranges, no key id, fingerprint or long hex string: an installation's values are shown from the API in the browser.
// - A link goes to a place on the same page, or to a path of the app (a page of the set, or a route that exists). An image is a `<Figure>` of
//   content/images with a licence entry, an alternative text, and an SVG that holds no script and no address.
// - Every heading has an explicit id, ids are unique in a page, and there is one level-one heading, first.
// - SC 8a.8 over every sample and step: the main address before the fallback, no check turned off, no plain-text fallback, and none of the settings
//   of the Never column (Windows AllowFallbackToUdp, Chrome DnsOverHttpsMode automatic, Firefox trr.mode 1 or 2 or a policy with Fallback true).
// - The two languages have the same pages, the same heading ids, the same number of steps and samples, the same figures and platforms, the same
//   notes, warnings and technical blocks, the same keys in each <Values>, and tables and lists of the same size (T-454).
// - Every platform of the wizard has a guide page in both languages, and every platform page shows a wizard file (`platform-sync`).
import {existsSync, readdirSync, readFileSync} from "node:fs";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";

import {createProcessor} from "@mdx-js/mdx";
import remarkGfm from "remark-gfm";

import {ALLOWED_COMPONENTS} from "../../packages/docs/src/allowed.ts";
import {LOCALES, parseManifest} from "../../packages/docs/src/manifest.ts";
import {ADMIN_ROUTES, PANEL_ROUTES} from "../../packages/ui/src/testing/routes.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

const ATTRIBUTES = {
  Note: [],
  Warning: [],
  Steps: [],
  SetupSteps: ["platform", "version"],
  Values: ["keys"],
  Code: ["text", "label"],
  Tech: [],
  Figure: ["name", "alt", "caption"],
};

const ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const EXPLICIT_ID = /\s*\{#([A-Za-z0-9_-]+)\}$/;
// Hosts a page may name: the names that RFC 2606 and RFC 6761 reserve for examples.
const RESERVED_HOST = /(^|\.)(example|test|invalid|localhost)$|(^|\.)example\.(com|net|org)$/;

/** True for an IPv4 address that cannot be an installation's: documentation, private, loopback and the unspecified address. */
function documentationAddress([a, b, c]) {
  return (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a === 10 ||
    a === 127 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 0 && b === 0)
  );
}

/** What a piece of text must not hold. `where` names the place for the message. */
export function textProblems(text, where) {
  const problems = [];
  if (/\bhttp:\/\//i.test(text)) problems.push(`${where}: an http: address`);
  for (const match of text.matchAll(/\bhttps:\/\/([^\s/"'<>)\]]+)/gi)) {
    // The punctuation of the sentence around an address is not part of its host ("sign in at https://admin.example.com, ...").
    const host = match[1].split("@").pop().replace(/[.,;:!?`\u060c\u061b\u061f]+$/, "").replace(/:\d+$/, "").toLowerCase();
    if (!RESERVED_HOST.test(host)) problems.push(`${where}: the address https://${host} is not a reserved example name`);
  }
  for (const match of text.matchAll(/(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)/g)) {
    const parts = match.slice(1, 5).map(Number);
    if (parts.every((n) => n <= 255) && !documentationAddress(parts)) problems.push(`${where}: the address ${match[0]} is not in a documentation, private or loopback range`);
  }
  if (/\b(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{16,}\b/i.test(text)) problems.push(`${where}: a key id, fingerprint or long hex string`);
  if (/\b(?:[0-9a-f]{2}:){7,}[0-9a-f]{2}\b/i.test(text)) problems.push(`${where}: a colon-separated fingerprint`);
  if (/\bSHA256:[A-Za-z0-9+/=]{20,}/.test(text)) problems.push(`${where}: a SHA256 fingerprint`);
  return problems;
}

// The settings of the Never column of the client table (SC 8a.8, 8a.10): each lets a client fall back to plain DNS or leaves the check of the
// server to chance. A sample is refused whatever its words. In prose a sentence that warns against a setting is fine, so only a sentence with
// no negation is refused ("never set network.trr.mode to 2" names the mode to forbid it).
const NEVER_SETTINGS = [
  [/\bAllowFallbackToUdp\b[\s:=]*\$?(?:true|1)\b/i, "Windows AllowFallbackToUdp set to true"],
  [/\bDnsOverHttpsMode\b["'\s:=,]*(?:automatic|opportunistic)\b/i, "DnsOverHttpsMode set to automatic"],
  [/\bnetwork\.trr\.mode\b["'\s:=,]*[12]\b/i, "Firefox network.trr.mode 1 or 2"],
  [/\bFallback["']?\s*:\s*true\b/i, "a Firefox policy with Fallback true"],
  [/\bIncreased Protection\b/i, "Firefox Increased Protection (mode 2)"],
];
// The Persian words are never (`هرگز`), must not (`نباید`), do not (`نکن`) and do not put (`نگذار`).
const NEVER_WARNED = /\b(?:not|never|avoid|unless|without|instead of)\b|n['’]t|هرگز|نباید|نکن|نگذار/i;

function neverSettingProblems(text, where, prose) {
  // A full stop inside a setting name (`network.trr.mode`) does not end a sentence: only a stop followed by a space or the end does.
  const units = prose ? text.replace(/\s+/g, " ").split(/[!?؟]+|\.(?=\s|$)/) : text.split(/\r?\n/);
  const problems = [];
  for (const unit of units) {
    if (prose && NEVER_WARNED.test(unit)) continue;
    for (const [pattern, name] of NEVER_SETTINGS) {
      if (pattern.test(unit)) problems.push(`${where}: ${name}, which is in the Never column (SC 8a.8)`);
    }
  }
  return problems;
}

/**
 * SC 8a.8 over what a page shows a person to type, paste or choose: the main address first wherever two are given, no certificate check
 * turned off, and no plain-text fallback beside an encrypted setting. A sample is judged line by line; `prose` judges a sentence (a line
 * break inside a paragraph is a space, so a sentence wrapped in the source is still one), where a fallback that merely comes after the main one
 * in the wording ("the fallback follows the main address") is fine and only an instruction to do the fallback first is not, and where a
 * warning that names a bad Private DNS mode ("do not set Private DNS to Off") is fine and only an instruction to choose it is not.
 */
export function clientRuleProblems(text, where, {prose = false} = {}) {
  const problems = [];
  if (/(?:\bcurl\b[^\n]*\s(?:-k|--insecure)\b|--no-check-certificate|\bInsecureSkipVerify|\bverify\s*=\s*false|\btls_verify\s*=\s*false)/i.test(text)) {
    problems.push(`${where}: a sample turns the certificate check off (SC 8a.8)`);
  }
  if (/\bDNSOverTLS\s*=\s*(?:no|opportunistic)\b/i.test(text)) problems.push(`${where}: DNSOverTLS must be yes, never no or opportunistic (SC 8a.8)`);
  problems.push(...neverSettingProblems(text, where, prose));
  // A prose sentence is a run up to a full stop, with a line break read as a space.
  const sentences = prose ? text.replace(/\s+/g, " ").split(/[.!?\u061f]+/) : text.split(/\r?\n/);
  for (const sentence of sentences) {
    if (privateModeProblem(sentence, prose)) {
      problems.push(`${where}: a private DNS mode that falls back to plain text (SC 8a.8)`);
      break;
    }
  }
  // The Persian words are whole words: `پشتیبان` is the fallback, and `پشتیبانی` (support) is not. The ZWNJ and the plural ending belong to the word.
  const fallbackWord = /\b(?:fallback|secondary|alternate|dns2)\b|(?<![\p{L}\u200c])پشتیبان(?:\u200c?ها)?(?![\p{L}\u200c])/iu;
  const mainWord = /\b(?:main|primary|preferred|dns1)\b|(?<![\p{L}\u200c])اصلی(?![\p{L}\u200c])/iu;
  // `اصلی` also means "home page" and "main menu", so in Persian prose a sentence counts only when it speaks of an address, a server or DNS.
  const persianContext = /آدرس|نشانی|سرور|DNS|دی\u200c?ان\u200c?اس|resolver/i;
  // In prose the order of the words proves nothing ("the fallback follows the main address"), so the fallback must be put first by a word that says so.
  const sequencing = /\b(?:first|before|then|ahead of|followed by)\b|ابتدا|اول|سپس|قبل/i;
  // "Fallback before main": a line (a sentence, in prose) that names both, with the fallback first.
  for (const unit of sentences) {
    const fallback = fallbackWord.exec(unit);
    const main = mainWord.exec(unit);
    if (!fallback || !main || fallback.index >= main.index) continue;
    if (prose && /[\u0600-\u06ff]/.test(fallback[0] + main[0]) && !persianContext.test(unit)) continue;
    if (!prose || sequencing.test(unit.slice(fallback.index, main.index))) problems.push(`${where}: the fallback address is named before the main one (SC 8a.8)`);
  }
  return problems;
}

/**
 * "Private DNS off" and "set Private DNS to opportunistic" (also the Persian `روی` and `به`): the modes of Android that fall back to plain text.
 * A sample is refused whatever its words. In prose only the choosing is refused. What clears a sentence is read in the clause that holds the mode
 * (a clause ends at a comma, semicolon, colon, dash or bracket): a negation ("do not set") or a condition ("if Private DNS is Off") in an earlier
 * clause does not govern the mode ("When asked, set Private DNS to Off" is an instruction), and a plain statement ("it is set to Off on some
 * phones") warns. A sentence that says "make sure", "must", "so that" or, in Persian, "باید" or an imperative verb is an instruction, not a statement.
 * Persian words are whole words: `استفاده` (use) and `دست` (hand) hold `است` and are no statement.
 */
const WORD_START = String.raw`(?<![\p{L}\u200c])`;
const WORD_END = String.raw`(?![\p{L}\u200c])`;
const persianWord = (alternatives) => new RegExp(`${WORD_START}(?:${alternatives})${WORD_END}`, "u");
const PERSIAN_CONDITION = persianWord("اگر|وقتی|هنگامی|چنانچه");
const PERSIAN_NEGATION = new RegExp(`${persianWord("هرگز|نباید").source}|${WORD_START}ن(?:گذار|کن)(?:ید|ین)?${WORD_END}`, "u");
// String.raw: in an ordinary template literal `\s` is the letter "s", and the verbs of two words (`قرار دهید`) would never match (P7A1-r4-1).
const PERSIAN_IMPERATIVE = String.raw`(?:بگذار|قرار\s+ده|تنظیم\s+کن|انتخاب\s+کن|فعال\s+کن|بزن)`;
const PERSIAN_INSTRUCTION = new RegExp(`${persianWord("باید").source}|${WORD_START}${PERSIAN_IMPERATIVE}(?:ید|ین)?${WORD_END}`, "u");
const PERSIAN_STATEMENT = persianWord("است|هست|باشد|می\u200cشود");
const CLAUSE_BREAK = /[,;:()\u060c\u061b\u2014\u2013]|\s-\s/g;

function privateModeProblem(unit, prose) {
  const found =
    /\bprivate[ -]dns\s+(?:mode\s+)?(?:off|opportunistic|automatic)\b/i.exec(unit) ??
    /\bprivate[ -]dns\b[^.\n]{0,30}?(?:\b(?:to|as)\s+|(?:روی|به)\s+|[=:]\s*)(?:off|opportunistic|automatic)\b/i.exec(unit) ??
    /\bprivate[ -]dns\s+(?:is|are|be|stays?|remains?)\s+(?:set\s+)?(?:to\s+)?(?:off|opportunistic|automatic)\b/i.exec(unit);
  if (!found) return false;
  if (!prose) return true;
  const modeEnd = found.index + found[0].length;
  let start = 0;
  for (const m of unit.slice(0, found.index).matchAll(CLAUSE_BREAK)) start = m.index + m[0].length;
  const next = unit.slice(modeEnd).search(new RegExp(CLAUSE_BREAK.source));
  const clause = unit.slice(start, next === -1 ? unit.length : modeEnd + next);
  const before = unit.slice(start, modeEnd);
  const negated = /\b(?:not|never|avoid|if|when|whenever|unless|while|because|since|without)\b|n['\u2019]t/i.test(before) || PERSIAN_NEGATION.test(clause) || PERSIAN_CONDITION.test(before);
  if (negated) return false;
  const instructed = /\b(?:make sure|ensure|must|should|needs? to|be sure|so that|in order (?:that|to))\b/i.test(unit) || PERSIAN_INSTRUCTION.test(unit);
  if (!instructed && (/\b(?:is|are|was|were|has been|have been)\b/i.test(before) || PERSIAN_STATEMENT.test(clause))) return false;
  return true;
}

/** The syntax tree of a source, or the message of the error that MDX gives. */
function parse(source) {
  const processor = createProcessor({format: "mdx", remarkPlugins: [remarkGfm]});
  try {
    return {tree: processor.parse(source)};
  } catch (error) {
    return {error: String(error && error.message ? error.message : error)};
  }
}

const attributeText = (attr) => (typeof attr.value === "string" ? attr.value : null);

function textOf(node) {
  if (typeof node.value === "string") return node.value;
  return (node.children ?? []).map(textOf).join("");
}

/**
 * Reads one page. Returns what is in it (for the parity of two languages) and what is wrong.
 * @param {string} source
 * @param {{file: string, images?: Set<string>, licences?: Record<string, unknown>}} options  `images` are the names in content/images; the links are judged
 *   afterwards by `linkProblems`, which gets the routes.
 */
export function checkSource(source, {file, images, licences}) {
  const problems = [];
  const info = {headings: [], steps: [], samples: 0, setup: [], figures: [], links: [], words: 0, numbered: [], notes: 0, warnings: 0, techs: 0, values: [], tables: [], bullets: []};
  const problem = (node, text) => problems.push(`${file}${node?.position ? `:${node.position.start.line}` : ""}: ${text}`);

  const {tree, error} = parse(source);
  if (!tree) {
    problems.push(`${file}: MDX does not read it: ${error}`);
    return {problems, info};
  }

  const ids = new Set();
  const walk = (node, ancestors) => {
    switch (node.type) {
      case "mdxjsEsm":
        problem(node, "import and export are not allowed in a page");
        return;
      case "mdxFlowExpression":
      case "mdxTextExpression":
        problem(node, "an {expression} is not allowed in a page (escape a brace as \\{)");
        return;
      case "html":
        problem(node, "raw HTML is not allowed: use Markdown or a component");
        return;
      case "image":
      case "imageReference":
        problem(node, "an image is a <Figure> of content/images, never a Markdown image");
        return;
      case "heading": {
        const last = node.children[node.children.length - 1];
        const match = last && last.type === "text" ? EXPLICIT_ID.exec(last.value) : null;
        if (!match) problem(node, "a heading needs an explicit id at its end: ## Title \\{#the-id\\}");
        else {
          const id = match[1];
          if (!ID.test(id)) problem(node, `the heading id "${id}" must be lower-case words joined by hyphens`);
          if (ids.has(id)) problem(node, `the heading id "${id}" is used twice in this page`);
          ids.add(id);
          info.headings.push({depth: node.depth, id});
        }
        if (node.depth > 4) problem(node, "headings go to level four");
        // The children are read like any other text: an {expression}, a raw element, an image or a link in a title is as refused as in a paragraph.
        problems.push(...clientRuleProblems(textOf(node).replace(EXPLICIT_ID, ""), `${file}:${node.position?.start.line ?? 0}`, {prose: true}));
        break;
      }
      case "paragraph":
      case "tableCell":
        // A step, a paragraph or a cell is read whole, so a sentence that is cut by inline code or a link is still one sentence.
        problems.push(...clientRuleProblems(textOf(node), `${file}:${node.position?.start.line ?? 0}`, {prose: true}));
        break;
      case "table":
        // The rows count the header too: a row dropped from one language is a fact dropped from it.
        info.tables.push(node.children.length);
        break;
      case "list":
        // An ordered list inside <Steps> is counted as steps; a bullet list is counted here by its items. An ordered list elsewhere is a list a
        // reader follows too, so it is kept apart from the bullets and judged as numbered.
        if (!node.ordered) info.bullets.push(node.children.length);
        else if (!ancestors.some((a) => a.name === "Steps")) info.numbered.push(node.children.length);
        break;
      case "link":
      case "definition": {
        const url = node.url ?? "";
        info.links.push(url);
        if (!(url.startsWith("#") || (url.startsWith("/") && !url.startsWith("//")))) problem(node, `the link ${url || "(empty)"} leaves the panel: a link goes to a place on this page or a path of the app`);
        break;
      }
      case "mdxJsxFlowElement":
      case "mdxJsxTextElement": {
        const name = node.name;
        if (name === null) {
          problem(node, "a fragment <> is not allowed");
          return;
        }
        if (!ALLOWED_COMPONENTS.includes(name)) {
          problem(node, /^[a-z]/.test(name) ? `raw HTML <${name}> is not allowed: use Markdown or a component` : `<${name}> is not a component of the documentation (${ALLOWED_COMPONENTS.join(", ")})`);
          return;
        }
        const taken = ATTRIBUTES[name];
        const values = {};
        for (const attr of node.attributes) {
          if (attr.type !== "mdxJsxAttribute" || attributeText(attr) === null) {
            problem(node, `<${name}> takes only text attributes, written name="text"`);
            continue;
          }
          if (!taken.includes(attr.name)) problem(node, `<${name}> has no attribute "${attr.name}"`);
          values[attr.name] = attr.value;
          problems.push(...textProblems(attr.value, `${file}:${node.position?.start.line ?? 0} <${name} ${attr.name}>`));
          problems.push(...clientRuleProblems(attr.value, `${file}:${node.position?.start.line ?? 0}`));
        }
        if (name === "Note") info.notes += 1;
        if (name === "Warning") info.warnings += 1;
        if (name === "Tech") info.techs += 1;
        if (name === "Steps") {
          const lists = node.children.filter((c) => c.type === "list");
          if (lists.length !== 1 || !lists[0].ordered || node.children.length !== 1) problem(node, "<Steps> holds one numbered list and nothing else");
          else info.steps.push(lists[0].children.length);
        }
        if (name === "Code") {
          info.samples += 1;
          if (!values.text) problem(node, "<Code> needs a text attribute");
        }
        if (name === "SetupSteps") {
          if (!values.platform) problem(node, "<SetupSteps> needs a platform");
          else info.setup.push(`${values.platform}${values.version ? `@${values.version}` : ""}`);
        }
        if (name === "Values" && !values.keys) problem(node, "<Values> needs keys");
        if (name === "Values" && values.keys) {
          // The component draws the keys in the order written, so this attribute is the order a reader sees (SC 8a.8).
          const keys = values.keys.split(/\s+/).filter(Boolean);
          info.values.push(keys);
          if (keys.includes("dns1") && keys.includes("dns2") && keys.indexOf("dns2") < keys.indexOf("dns1")) problem(node, "<Values> names dns2 before dns1: the main address comes first (SC 8a.8)");
        }
        if (name === "Figure") {
          if (!values.name || !values.alt || !values.alt.trim()) problem(node, "<Figure> needs a name and an alternative text");
          else {
            info.figures.push(values.name);
            if (images && !images.has(values.name)) problem(node, `<Figure> names ${values.name}, which is not in content/images`);
            if (licences && !licences[values.name]) problem(node, `the drawing ${values.name} has no licence entry in content/images/licences.json`);
          }
        }
        break;
      }
      case "code":
        info.samples += 1;
        problems.push(...textProblems(node.value, `${file}:${node.position?.start.line ?? 0}`));
        problems.push(...clientRuleProblems(node.value, `${file}:${node.position?.start.line ?? 0}`));
        return;
      case "inlineCode":
      case "text": {
        // A title is not the body of a page: a page of a title alone stays empty.
        if (!ancestors.some((a) => a.type === "heading")) info.words += node.value.split(/\s+/).filter(Boolean).length;
        problems.push(...textProblems(node.value, `${file}:${node.position?.start.line ?? 0}`));
        break;
      }
      default:
    }
    for (const child of node.children ?? []) walk(child, [...ancestors, node]);
  };
  walk(tree, []);

  const first = info.headings[0];
  const levelOnes = info.headings.filter((h) => h.depth === 1).length;
  if (info.headings.length > 0 && (first.depth !== 1 || levelOnes !== 1)) problems.push(`${file}: a page has one level-one heading, and it comes first`);
  if (info.headings.length === 0) problems.push(`${file}: a page needs a level-one heading`);
  // A title with nothing under it is not a page.
  if (info.words === 0 && info.samples === 0 && info.setup.length === 0 && info.figures.length === 0) problems.push(`${file}: the page is empty`);

  return {problems, info};
}

/** The links of a page that lead nowhere. `pages` maps `<set>/<id>` to the heading ids of that page in the same language; `ownSet` is the set of the page. */
export function linkProblems(file, info, ownIds, pages, routes, ownSet) {
  const problems = [];
  const routeMatches = routes.map((route) => new RegExp(`^${route.replace(/\[\.\.\.[^\]]+\]/g, ".+").replace(/\[[^\]]+\]/g, "[^/]+")}$`));
  for (const url of info.links) {
    if (url.startsWith("#")) {
      if (!ownIds.has(url.slice(1))) problems.push(`${file}: the link ${url} names no heading of this page`);
      continue;
    }
    const [path, fragment] = url.split("#");
    const page = /^\/docs\/(guide|tech)\/([a-z0-9-]+)$/.exec(path);
    if (page) {
      // The guide is served by the panel and the technical set by the admin app, on other hosts: a link across the two is a not-found page.
      if (page[1] !== ownSet) {
        problems.push(`${file}: the link ${url} leads to a page of the ${page[1]} set, which this app does not serve`);
        continue;
      }
      const ids = pages.get(`${page[1]}/${page[2]}`);
      if (!ids) problems.push(`${file}: the link ${url} leads to a page that is not in the manifest`);
      else if (fragment && !ids.has(fragment)) problems.push(`${file}: the link ${url} names no heading of that page`);
      continue;
    }
    if (!routeMatches.some((re) => re.test(path))) problems.push(`${file}: the link ${url} is not a page of the app`);
  }
  return problems;
}

/** One drawing of content/images: ours, with no script and no address. */
export function checkSvg(file, text) {
  const problems = [];
  if (!/^\s*<svg[\s>]/.test(text)) problems.push(`${file}: not an SVG file`);
  if (/<script|<foreignObject|<image\b|<use\b[^>]*href|\son\w+\s*=/i.test(text)) problems.push(`${file}: an SVG of the documentation holds no script, image or reference`);
  // The namespace of the format is the one address it may carry.
  const stripped = text.replace(/xmlns(?::\w+)?="[^"]*"/g, "");
  problems.push(...textProblems(stripped, file));
  if (/\b(?:https?:)?\/\/\S/.test(stripped.replace(/<!--[\s\S]*?-->/g, ""))) problems.push(`${file}: an SVG of the documentation holds no address`);
  return problems;
}

/** What differs between two languages of the same page. */
export function parityProblems(id, fa, en) {
  const problems = [];
  const same = (what, a, b) => {
    if (JSON.stringify(a) !== JSON.stringify(b)) problems.push(`${id}: ${what} differs between fa and en: ${JSON.stringify(a)} against ${JSON.stringify(b)}`);
  };
  same("the headings (depth and id, in order)", fa.headings, en.headings);
  same("the step counts", fa.steps, en.steps);
  same("the number of samples", fa.samples, en.samples);
  same("the wizard files shown", fa.setup, en.setup);
  same("the figures", fa.figures, en.figures);
  // Link order is not compared: the two languages may order a sentence differently, and only the set of places a page leads to is the fact.
  same("the links", [...fa.links].sort(), [...en.links].sort());
  same("the number of notes", fa.notes, en.notes);
  same("the number of warnings", fa.warnings, en.warnings);
  same("the number of technical blocks", fa.techs, en.techs);
  same("the keys of each <Values> (in order)", fa.values, en.values);
  same("the tables (rows of each)", fa.tables, en.tables);
  same("the bullet lists (items of each)", fa.bullets, en.bullets);
  same("the numbered lists outside steps (items of each)", fa.numbered, en.numbered);
  return problems;
}

/**
 * The platforms of the wizard and the pages of the guide must name each other (p7 11.3). Self-arming: while no page names a platform (the
 * pages of a platform are written after the machinery), it reports nothing, and the first platform page turns the check on for all of them.
 * @returns {{armed: boolean, problems: string[]}}
 */
export function platformSyncProblems({pages, setupIds, setupShown}) {
  const problems = [];
  const platformPages = pages.filter((p) => p.platform);
  if (platformPages.length === 0) return {armed: false, problems};
  for (const platform of setupIds) {
    if (!platformPages.some((p) => p.platform === platform)) problems.push(`the wizard file ${platform} has no guide page: add a page with "platform": "${platform}" to the manifest`);
  }
  for (const page of platformPages) {
    if (!setupIds.includes(page.platform)) problems.push(`${page.id}: its platform ${page.platform} is not a file of the wizard`);
    for (const locale of LOCALES) {
      const shown = setupShown(locale, page);
      if (!shown.some((s) => s.split("@")[0] === page.platform)) problems.push(`${locale}/${page.set}/${page.id}: a platform page must show <SetupSteps platform="${page.platform}" />`);
    }
  }
  return {armed: true, problems};
}

/** The whole content tree: every rule above over every page, and the files that are not pages. */
export function checkDocs({root = ROOT} = {}) {
  const contentDir = join(root, "content");
  const setupDir = join(root, "packages/ui/src/setup/content");
  const problems = [];
  const {pages, problems: manifestProblems} = parseManifest(JSON.parse(readFileSync(join(contentDir, "manifest.json"), "utf8")));
  problems.push(...manifestProblems.map((p) => `content/manifest.json: ${p}`));

  const imageDir = join(contentDir, "images");
  const images = new Set();
  let licences = {};
  if (existsSync(imageDir)) {
    licences = JSON.parse(readFileSync(join(imageDir, "licences.json"), "utf8"));
    for (const name of readdirSync(imageDir)) {
      if (name === "licences.json") continue;
      if (!name.endsWith(".svg")) {
        problems.push(`content/images/${name}: only SVG drawings of our own are kept (a raster image would carry an inline preview, which the policy refuses)`);
        continue;
      }
      images.add(name.slice(0, -4));
      problems.push(...checkSvg(`content/images/${name}`, readFileSync(join(imageDir, name), "utf8")));
    }
    for (const [name, entry] of Object.entries(licences)) {
      if (!images.has(name)) problems.push(`content/images/licences.json: ${name} has no drawing`);
      if (!entry || typeof entry.licence !== "string" || !entry.licence.trim()) problems.push(`content/images/licences.json: ${name} needs a licence`);
    }
  }

  // Files in content/ that the manifest does not list.
  const listed = new Set(pages.map((p) => `${p.set}/${p.id}.mdx`));
  for (const locale of LOCALES) {
    for (const set of ["guide", "tech"]) {
      const dir = join(contentDir, locale, set);
      if (!existsSync(dir)) continue;
      for (const name of readdirSync(dir)) {
        if (name.endsWith(".mdx") && !listed.has(`${set}/${name}`)) problems.push(`content/${locale}/${set}/${name}: not in content/manifest.json`);
        if (!name.endsWith(".mdx") && name !== ".gitkeep") problems.push(`content/${locale}/${set}/${name}: only .mdx files are pages`);
      }
    }
  }

  const infos = new Map();
  const shown = new Map();
  for (const page of pages) {
    for (const locale of LOCALES) {
      const file = `content/${locale}/${page.set}/${page.id}.mdx`;
      const path = join(root, file);
      if (!existsSync(path)) {
        problems.push(`${file}: in the manifest, and not there`);
        continue;
      }
      const routes = (page.set === "guide" ? PANEL_ROUTES : ADMIN_ROUTES).filter((r) => r !== "/[...rest]");
      const {problems: p, info} = checkSource(readFileSync(path, "utf8"), {file, images, licences});
      problems.push(...p);
      infos.set(`${locale}/${page.set}/${page.id}`, {file, info, routes});
      shown.set(`${locale}/${page.set}/${page.id}`, info.setup);
    }
  }

  for (const locale of LOCALES) {
    const ids = new Map();
    for (const page of pages) {
      const got = infos.get(`${locale}/${page.set}/${page.id}`);
      if (got) ids.set(`${page.set}/${page.id}`, new Set(got.info.headings.map((h) => h.id)));
    }
    for (const page of pages) {
      const got = infos.get(`${locale}/${page.set}/${page.id}`);
      if (got) problems.push(...linkProblems(got.file, got.info, ids.get(`${page.set}/${page.id}`), ids, got.routes, page.set));
    }
  }
  for (const page of pages) {
    const fa = infos.get(`fa/${page.set}/${page.id}`);
    const en = infos.get(`en/${page.set}/${page.id}`);
    if (fa && en) problems.push(...parityProblems(`${page.set}/${page.id}`, fa.info, en.info));
  }

  const setupIds = existsSync(join(setupDir, "fa")) ? readdirSync(join(setupDir, "fa")).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort() : [];
  for (const locale of LOCALES) {
    const other = existsSync(join(setupDir, locale)) ? readdirSync(join(setupDir, locale)).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort() : [];
    if (JSON.stringify(other) !== JSON.stringify(setupIds)) problems.push(`packages/ui/src/setup/content/${locale}: the wizard files differ from the Persian ones`);
  }
  const sync = platformSyncProblems({pages, setupIds, setupShown: (locale, page) => shown.get(`${locale}/${page.set}/${page.id}`) ?? []});
  problems.push(...sync.problems);
  return {problems, pages: pages.length, platformSyncArmed: sync.armed};
}

/**
 * The first admin and the first sign-in must be on the technical pages (T-458, p7 11.1 and 11.9, and 10.10.4 item 7 after ADMINVERBS). Parity only compares the two
 * languages with each other, so a deletion made in both would pass it; this reads the two pages the operator needs on the day of the install and refuses when
 * the way in is gone: the install page names `--admin-username` and points to the first-login page, and the first-login page names the same flag, shows the
 * command that reads the one-time password (`sudo cat /etc/ctrlz/bootstrap-password`) in a fenced block, and has a first sign-in section of numbered steps that
 * goes to /login. That the flag belongs to the install in the code is held by internal/lint/techdocs_flags_test.go. Read as text, not as MDX: the rule is
 * about words the operator copies, and a fence is a line.
 */
export function bootstrapProblems({root = ROOT} = {}) {
  const problems = [];
  for (const locale of LOCALES) {
    const read = (id) => {
      const file = `content/${locale}/tech/${id}.mdx`;
      const path = join(root, file);
      if (!existsSync(path)) {
        problems.push(`${file}: the page is missing (T-458)`);
        return null;
      }
      return {file, lines: readFileSync(path, "utf8").split(/\r?\n/)};
    };

    const install = read("install");
    if (install) {
      if (!install.lines.some((line) => line.includes("--admin-username"))) problems.push(`${install.file}: the install page does not name the flag --admin-username`);
      if (!install.lines.some((line) => line.includes("](/docs/tech/first-login"))) problems.push(`${install.file}: the install page does not point to the first-login page`);
    }

    const login = read("first-login");
    if (!login) continue;
    if (!login.lines.some((line) => line.includes("--admin-username"))) problems.push(`${login.file}: the first-login page does not name the flag --admin-username`);
    let fenced = false;
    let command = null;
    for (const line of login.lines) {
      if (line.startsWith("```")) {
        fenced = !fenced;
        continue;
      }
      if (fenced && command === null && /\bsudo cat \/etc\/ctrlz\/bootstrap-password\b/.test(line)) command = line;
    }
    if (command === null) problems.push(`${login.file}: no command block reads /etc/ctrlz/bootstrap-password`);

    const start = login.lines.findIndex((line) => /^#{2,4} .*\\\{#first-sign-in\\\}\s*$/.test(line));
    if (start < 0) {
      problems.push(`${login.file}: no heading with the id first-sign-in`);
      continue;
    }
    let end = login.lines.findIndex((line, index) => index > start && /^#{1,2} /.test(line));
    if (end < 0) end = login.lines.length;
    const section = login.lines.slice(start + 1, end);
    if (!section.some((line) => line.trim() === "<Steps>")) problems.push(`${login.file}: the first sign-in has no <Steps> list`);
    else if (section.filter((line) => /^\d+\. /.test(line)).length < 3) problems.push(`${login.file}: the first sign-in has fewer than 3 numbered steps`);
    if (!section.some((line) => line.includes("](/login)"))) problems.push(`${login.file}: the first sign-in does not link to the sign-in page /login`);
  }
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const {problems: found, pages, platformSyncArmed} = checkDocs();
  const problems = [...found, ...bootstrapProblems()];
  if (problems.length > 0) {
    console.error(`check-docs: ${problems.length} finding(s)\n${problems.join("\n")}`);
    process.exit(1);
  }
  console.log(`check-docs: ${pages} pages in both languages${platformSyncArmed ? "" : " (platform-sync waits for the first platform page)"}`);
}
