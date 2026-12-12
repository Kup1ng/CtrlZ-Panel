// Reading the text of an MDX page without compiling it: its title, its headings and the text of each section. The generator, the search
// index and the checks use this, so the three agree on what a page says. The checks in tools/web-lint read the real syntax tree as well; this
// is the light reader, and it relies on the rules those checks enforce (no HTML, no import, headings with explicit ids).
//
// A heading carries its id at the end of the line, written `## Title \{#the-id\}`. MDX would read an unescaped brace as the start of an
// expression, so both braces are escaped (the closing one is optional here, and a lone one is harmless in MDX); remark/headingIds.mjs
// turns the escaped text into the id of the element.

export type Heading = {depth: number; text: string; /** `null` when the heading has no explicit id: check-docs refuses that. */ id: string | null};

const HEADING = /^(#{1,6})[ \t]+(.*?)[ \t]*$/;
const EXPLICIT_ID = /[ \t]*\\\{#([A-Za-z0-9_-]+)\\?\}$/;
const FENCE = /^[ \t]*(`{3,}|~{3,})/;

/** Splits a heading line into its text and its explicit id. The id is `null` for a heading without one. */
export function splitHeading(line: string): Heading | null {
  const match = HEADING.exec(line);
  if (!match) return null;
  let text = match[2]!;
  let id: string | null = null;
  const explicit = EXPLICIT_ID.exec(text);
  if (explicit) {
    id = explicit[1]!;
    text = text.slice(0, explicit.index);
  }
  return {depth: match[1]!.length, text: text.trim(), id};
}

/** The lines of a source with a mark for those inside a fenced code block, fences included. */
export function lines(source: string): {line: string; code: boolean}[] {
  const out: {line: string; code: boolean}[] = [];
  let fence: string | null = null;
  for (const line of source.split(/\r?\n/)) {
    const open = FENCE.exec(line);
    if (fence === null) {
      if (open) {
        fence = open[1]!;
        out.push({line, code: true});
      } else out.push({line, code: false});
    } else {
      out.push({line, code: true});
      // A fence closes with at least as many of the same mark and nothing after it.
      if (open && open[1]![0] === fence[0] && open[1]!.length >= fence.length && line.trim() === open[1]) fence = null;
    }
  }
  return out;
}

/** Every heading outside a code block, in order. */
export function headingsOf(source: string): Heading[] {
  const out: Heading[] = [];
  for (const {line, code} of lines(source)) {
    if (code) continue;
    const heading = splitHeading(line);
    if (heading) out.push(heading);
  }
  return out;
}

/** The text of the first level-one heading, the title of the page. */
export function titleOf(source: string): string | null {
  return headingsOf(source).find((h) => h.depth === 1)?.text ?? null;
}

/** One line of Markdown and component syntax as the words a person reads. */
export function plainText(line: string): string {
  return line
    .replace(/<\/?[A-Za-z][^>]*>/g, " ")
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/^[ \t]*(?:>[ \t]*)*(?:[-*+][ \t]+|\d+[.)][ \t]+)?/, "")
    .replace(/[`*_|~]/g, " ")
    .replace(/\\([{}#])/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

export type Section = {
  /** The id of the heading the section starts at; empty for the text above the first one. */
  anchor: string;
  heading: string;
  text: string;
};

/**
 * The page cut at its level-two and level-three headings, so a result can open at the heading that holds the words (p7 11.4). The text
 * above the first of them belongs to the page itself (empty anchor, the title as its heading). Code is kept: a person searches for a
 * command or a file name. `expandSetup` gives the words of a `<SetupSteps>` element, which has no text of its own in the source.
 */
export function sectionsOf(source: string, expandSetup?: (platform: string, version: string | null) => string): Section[] {
  const title = titleOf(source) ?? "";
  const out: Section[] = [{anchor: "", heading: title, text: ""}];
  for (const {line, code} of lines(source)) {
    if (!code) {
      const heading = splitHeading(line);
      if (heading) {
        if (heading.depth >= 2 && heading.depth <= 3 && heading.id !== null) out.push({anchor: heading.id, heading: heading.text, text: ""});
        continue;
      }
    }
    if (FENCE.test(line) && code) continue;
    let text = code ? line.trim() : plainText(line);
    // A platform page shows the steps of the wizard's own file (p7 11.3); the search must find their words too.
    if (!code && expandSetup) {
      for (const step of setupStepsOf(line)) text = `${text} ${expandSetup(step.platform, step.version)}`.trim();
    }
    if (text) {
      const last = out[out.length - 1]!;
      last.text = last.text ? `${last.text} ${text}` : text;
    }
  }
  return out;
}

/** The `<SetupSteps platform="x" version="y" />` elements of a page: the wizard's file a platform page shows. */
export function setupStepsOf(source: string): {platform: string; version: string | null}[] {
  const out: {platform: string; version: string | null}[] = [];
  for (const {line, code} of lines(source)) {
    if (code) continue;
    for (const match of line.matchAll(/<SetupSteps\b([^>]*)>/g)) {
      const attrs = match[1]!;
      const platform = /\bplatform="([^"]+)"/.exec(attrs)?.[1];
      if (platform) out.push({platform, version: /\bversion="([^"]+)"/.exec(attrs)?.[1] ?? null});
    }
  }
  return out;
}
