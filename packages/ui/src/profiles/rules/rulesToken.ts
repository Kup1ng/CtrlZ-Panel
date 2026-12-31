import {toAsciiDigits} from "@ctrlz/i18n/digits.ts";

import {addTags, splitTokens} from "./rulesModel.ts";

// A light check of what a person types into the rule's domain field (FE-08), so a pasted address or a name that cannot be valid is told at
// once and not after Add. The server stays the judge (`shared/rules` Parse, spec p2 3.7): this only makes the common mistakes of typing and
// pasting right, and refuses what Parse would certainly refuse. It never refuses a form Parse might accept, so a Geo token (`@IR`, `!#DE`),
// an AS number (`@AS1234`) and a wildcard (`*.example.com`, `ad*.example.com`) pass through as they are.

export type TokenCheck = {ok: true; value: string} | {ok: false; reason: "ip" | "invalid"};

const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
// A label: letters of any script (Persian included), marks, digits, a hyphen, an underscore (service names use it) and the wildcard star.
const LABEL = /^[\p{L}\p{M}\p{N}_*-]+$/u;
// A port is a number, so it may be typed in Persian or Arabic-Indic digits; `\d` alone is ASCII only.
const PORT_DIGITS = "[0-9\\u06f0-\\u06f9\\u0660-\\u0669]{1,5}";
const PORT_TAIL = new RegExp(`^[^:]+:${PORT_DIGITS}$`, "u");
const PORT_TAIL_END = new RegExp(`:${PORT_DIGITS}$`, "u");
const ASCII = /^[\x00-\x7f]*$/;

/** The token a person meant, or why it cannot be a rule. */
export function checkToken(raw: string): TokenCheck {
  let token = raw.trim();
  if (token === "") return {ok: false, reason: "invalid"};
  // A Geo token or an AS number is not a name: the server reads it, and its digits are numbers, so they are written in ASCII.
  if (/^!?[@#]/.test(token)) return {ok: true, value: toAsciiDigits(token)};

  // A pasted address: take the host out of it. The scheme, the path, the query, the fragment, a login and a port are not part of a name.
  const hadScheme = SCHEME.test(token) || token.startsWith("//");
  token = token.replace(SCHEME, "").replace(/^\/\//, "");
  if (hadScheme || /[/?#]/.test(token)) token = token.split(/[/?#]/, 1)[0] ?? "";
  if (hadScheme) token = token.replace(/^[^@]*@/, "");
  if (hadScheme || PORT_TAIL.test(token)) token = token.replace(PORT_TAIL_END, "");

  // An IP literal, with or without brackets, is never a rule (ErrIPLiteral).
  // The test reads the digits as numbers: an address typed with Persian digits is still an address and not an IDN name. The name itself keeps
  // its digits as typed, since Persian digits are valid in an IDN label (IDNA2008) and turning them into ASCII could make a rule for another site.
  const numeric = toAsciiDigits(token);
  if (IPV4.test(numeric) || /^\[?[0-9a-f]*:[0-9a-f:.]*\]?$/i.test(numeric)) return {ok: false, reason: "ip"};

  token = token.toLowerCase();
  // One trailing dot is the same name written as an absolute one.
  if (token.endsWith(".") && !token.endsWith("..")) token = token.slice(0, -1);
  if (token === "" || token.length > 253) return {ok: false, reason: "invalid"};
  for (const label of token.split(".")) {
    if (label === "" || !LABEL.test(label)) return {ok: false, reason: "invalid"};
    // A DNS label has at most 63 octets and no hyphen at either end; the check is for ASCII ones, since an IDN label is the server's to convert.
    if (ASCII.test(label) && (label.length > 63 || label.startsWith("-") || label.endsWith("-"))) return {ok: false, reason: "invalid"};
  }
  return {ok: true, value: token};
}

/**
 * The tags once the text that was typed and not yet made a tag is counted: only the names that pass the check join them, as the box itself does
 * when it commits, so Add never sends what the box refused (the dialog counts and sends these).
 */
export function tagsWithPending(tags: readonly string[], pending: string, max?: number): string[] {
  const good = splitTokens(pending).flatMap((token) => {
    const checked = checkToken(token);
    return checked.ok ? [checked.value] : [];
  });
  return good.length === 0 ? [...tags] : addTags(tags, good.join(" "), max).tags;
}

/**
 * True when the text in the box holds a name that cannot be a rule. Add waits for it to be mended or cleared, because `tagsWithPending` would
 * leave the name out of the request and the person would never be told that no rule was made for it.
 */
export function hasRefusedToken(pending: string): boolean {
  return splitTokens(pending).some((token) => !checkToken(token).ok);
}
