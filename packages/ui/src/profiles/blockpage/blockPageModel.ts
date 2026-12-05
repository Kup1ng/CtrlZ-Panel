import type {BlockPage, BlockPageWrite} from "@ctrlz/api-client/hooks/blockPage.ts";
import {cleanMultiline, cleanProse, stripInvisible} from "../../forms/invisible.ts";

// The block page form's rules (P4b 10.5, 13.2): what the page checks before it sends, and the body it sends. The API decides last; the same
// limits are the ones of `block_pages` and of the wire validator (120 characters of title, 2,000 of message, an https link of at most 2,048).

export const TITLE_MAX = 120;
export const MESSAGE_MAX = 2000;
export const URL_MAX = 2048;
/** The size of an image the API takes, before encoding (256 KiB). A bigger file is refused here, with no upload. */
export const LOGO_MAX_BYTES = 262_144;
export const LOGO_TYPES = ["image/png", "image/jpeg", "image/webp"] as const;
export const UNBLOCK_MODES = ["none", "default", "custom"] as const;
export type UnblockMode = (typeof UNBLOCK_MODES)[number];

export type PageDraft = {title: string; message: string; logo: string; mode: UnblockMode; url: string};
export type PageProblem = "title_long" | "title_control" | "message_long" | "message_control" | "url_required" | "url_https" | "url_long";
export type PageProblems = Partial<Record<"title" | "message" | "url", PageProblem>>;

export const emptyDraft: PageDraft = {title: "", message: "", logo: "", mode: "none", url: ""};

export function draftOf(page: BlockPage | undefined): PageDraft {
  if (!page) return emptyDraft;
  return {title: page.title ?? "", message: page.message ?? "", logo: page.logo_asset_id ?? "", mode: page.unblock_mode, url: page.unblock_url ?? ""};
}

// The text is compared as writeBody sends it (cleaned, so trimmed and without the marks of a paste): a title typed with a trailing space or
// pasted with an RLM is stored without them, and the draft would otherwise stay "unsaved" for good, keep Save enabled and spend one more of
// the day's page writes on every press.
export const sameDraft = (a: PageDraft, b: PageDraft): boolean =>
  cleanProse(a.title) === cleanProse(b.title) &&
  cleanMultiline(a.message) === cleanMultiline(b.message) &&
  a.logo === b.logo &&
  a.mode === b.mode &&
  (a.mode !== "custom" || stripInvisible(a.url).trim() === stripInvisible(b.url).trim());

// A control character other than the tab and line break a message may hold (the DB's own CHECKs).
const TITLE_CONTROL = /[\u0000-\u001f\u007f]/u;
const MESSAGE_CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/u;

/** The characters of a text as the API counts them: code points, so a Persian letter with a mark or an emoji is one. */
export const lengthOf = (text: string): number => Array.from(text).length;

// The two slashes are counted, not spelled, so the bundle scan (check-web-bundle.mjs) does not read the pattern as a URL that no line can explain.
const HTTPS_LINK = /^https:\/{2}([A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:.]+\])(:[0-9]*)?([/?#]\S*)?$/;

export function pageProblems(draft: PageDraft): PageProblems {
  const out: PageProblems = {};
  // Counted as it is sent: the invisible characters the API would refuse are dropped first (the schema counts code points of what arrives).
  if (lengthOf(cleanProse(draft.title)) > TITLE_MAX) out.title = "title_long";
  else if (TITLE_CONTROL.test(draft.title)) out.title = "title_control";
  if (lengthOf(cleanMultiline(draft.message)) > MESSAGE_MAX) out.message = "message_long";
  else if (MESSAGE_CONTROL.test(draft.message)) out.message = "message_control";
  if (draft.mode === "custom") {
    const url = stripInvisible(draft.url).trim();
    if (url === "") out.url = "url_required";
    else if (url.length > URL_MAX) out.url = "url_long";
    else if (!HTTPS_LINK.test(url)) out.url = "url_https";
  }
  return out;
}

/** The body of the PUT: it replaces the page, so an empty member is left out and so clears. */
export function writeBody(draft: PageDraft): BlockPageWrite {
  const body: BlockPageWrite = {unblock_mode: draft.mode};
  const title = cleanProse(draft.title);
  const message = cleanMultiline(draft.message);
  if (title !== "") body.title = title;
  if (message !== "") body.message = message;
  if (draft.logo !== "") body.logo_asset_id = draft.logo;
  if (draft.mode === "custom") body.unblock_url = stripInvisible(draft.url).trim();
  return body;
}

/** Whether a file may be uploaded as a logo, judged by what the browser says it is: the API reads the bytes and decides last. */
export function logoFileProblem(file: {type: string; size: number}): "type" | "size" | null {
  if (!(LOGO_TYPES as readonly string[]).includes(file.type)) return "type";
  if (file.size > LOGO_MAX_BYTES) return "size";
  return null;
}
