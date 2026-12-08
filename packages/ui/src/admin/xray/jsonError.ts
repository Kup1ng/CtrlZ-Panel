// Where a text stops being JSON, for the editor of an Xray fragment (p4b-proxy 14.1: "line and column of an error"). The message of
// `JSON.parse` gives no position in every engine (V8 words some errors without one), so this reads the text itself, strictly as RFC 8259
// does: no comment, no trailing comma, no single quote. It judges the form only; a repeated key and everything about Xray is the server's.

import {cleanMultiline} from "../../forms/invisible.ts";

const MAX_DEPTH = 64;

/**
 * The offset of the first character that is not JSON, `text.length` when the text stops too soon, or `undefined` when it is whole JSON.
 */
export function jsonErrorOffset(text: string): number | undefined {
  let i = 0;
  const isDigit = (ch: string | undefined) => ch !== undefined && ch >= "0" && ch <= "9";
  const isHex = (ch: string | undefined) => ch !== undefined && /^[0-9a-fA-F]$/.test(ch);
  const ws = () => {
    while (i < text.length && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++;
  };
  const fail = (): never => {
    throw i;
  };
  const literal = (word: string) => {
    for (const ch of word) {
      if (text[i] !== ch) fail();
      i++;
    }
  };
  const string = () => {
    i++;
    for (;;) {
      const ch = text[i];
      if (ch === undefined || ch < " ") fail();
      if (ch === '"') {
        i++;
        return;
      }
      if (ch === "\\") {
        i++;
        const esc = text[i];
        if (esc === "u") {
          i++;
          for (let k = 0; k < 4; k++) {
            if (!isHex(text[i])) fail();
            i++;
          }
        } else if (esc !== undefined && '"\\/bfnrt'.includes(esc)) i++;
        else fail();
      } else i++;
    }
  };
  const digits = () => {
    if (!isDigit(text[i])) fail();
    while (isDigit(text[i])) i++;
  };
  const number = () => {
    if (text[i] === "-") i++;
    if (text[i] === "0") i++;
    else digits();
    if (text[i] === ".") {
      i++;
      digits();
    }
    if (text[i] === "e" || text[i] === "E") {
      i++;
      if (text[i] === "+" || text[i] === "-") i++;
      digits();
    }
  };
  const value = (depth: number): void => {
    if (depth > MAX_DEPTH) fail();
    ws();
    const ch = text[i];
    if (ch === "{") {
      i++;
      ws();
      if (text[i] === "}") {
        i++;
        return;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail();
        string();
        ws();
        if (text[i] !== ":") fail();
        i++;
        value(depth + 1);
        ws();
        if (text[i] === ",") i++;
        else if (text[i] === "}") {
          i++;
          return;
        } else fail();
      }
    } else if (ch === "[") {
      i++;
      ws();
      if (text[i] === "]") {
        i++;
        return;
      }
      for (;;) {
        value(depth + 1);
        ws();
        if (text[i] === ",") i++;
        else if (text[i] === "]") {
          i++;
          return;
        } else fail();
      }
    } else if (ch === '"') string();
    else if (ch === "t") literal("true");
    else if (ch === "f") literal("false");
    else if (ch === "n") literal("null");
    else if (ch === "-" || isDigit(ch)) number();
    else fail();
  };
  try {
    value(0);
    ws();
    if (i < text.length) fail();
    return undefined;
  } catch (at) {
    return typeof at === "number" ? Math.min(at, text.length) : text.length;
  }
}

/** The line and column (both from 1) of the first character that is not JSON, for the editor's message; absent for text that is JSON. */
export function jsonErrorAt(text: string): {line: number; column: number} | undefined {
  const at = jsonErrorOffset(text);
  if (at === undefined) return undefined;
  const lines = text.slice(0, at).split("\n");
  return {line: lines.length, column: (lines[lines.length - 1] ?? "").length + 1};
}

/**
 * Where the text in the box stops being JSON, judged as it will be sent (the invisible marks of a paste dropped, as `cleanMultiline` does for
 * the submit gate) but placed in the text the admin is looking at: the cleaning also trims the start and drops characters inside a line, so a
 * line and column taken on the cleaned text would be off by the blank lines and marks that the box still shows (p4b-proxy 14.1).
 */
export function jsonErrorInBox(box: string): {line: number; column: number} | undefined {
  const cleaned = cleanMultiline(box);
  const offset = jsonErrorOffset(cleaned);
  if (offset === undefined) return undefined;
  // How many characters of the cleaned text the first `n` characters of the box make. The sentinel keeps the cleaning from trimming the end of
  // the prefix; the count never falls as `n` grows, so the box offset of a cleaned offset is found by bisection.
  const made = (n: number) => cleanMultiline(`${box.slice(0, n)}x`).length - 1;
  const firstBoxLength = (count: number) => {
    let low = 0;
    let high = box.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (made(mid) >= count) high = mid;
      else low = mid + 1;
    }
    return low;
  };
  // A character sits at the last box offset that adds it; the end of the text sits just after the last character that was kept.
  const at = offset < cleaned.length ? firstBoxLength(offset + 1) - 1 : firstBoxLength(offset);
  const lines = box.slice(0, at).split("\n");
  return {line: lines.length, column: (lines[lines.length - 1] ?? "").length + 1};
}
