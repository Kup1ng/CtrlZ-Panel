import {describe, expect, it} from "vitest";

import {normalize, type SearchLocale} from "./normalize.ts";

// The golden vectors of p7 13.3 for the search normaliser. A vector is `[input, output]`; both sides are written with escapes, because the
// characters under test are invisible or look alike in an editor.
const VECTORS: Record<SearchLocale, [string, string][]> = {
  fa: [
    // Arabic Yeh U+064A and Kaf U+0643 become the Persian letters U+06CC and U+06A9.
    ["\u0643\u062a\u0627\u0628 \u0639\u0644\u064a", "\u06a9\u062a\u0627\u0628 \u0639\u0644\u06cc"],
    // Persian and Arabic-Indic digits become Latin ones.
    ["\u06f1\u06f2\u06f3 \u0664\u0665\u0666", "123 456"],
    // Tatweel (U+0640) is removed.
    ["\u0633\u0640\u0644\u0640\u0627\u0645", "\u0633\u0644\u0627\u0645"],
    // Vowel marks are removed: fatha, sukun, damma, kasra, shadda, dagger alef.
    ["\u0645\u064e\u062d\u0652\u0645\u064f\u0648\u062f\u0650 \u0627\u0644\u0651\u0670", "\u0645\u062d\u0645\u0648\u062f \u0627\u0644"],
    // A zero-width non-joiner (U+200C) becomes a space.
    ["\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0645\u06cc \u062e\u0648\u0627\u0647\u0645"],
    // A composed alef-madda (U+0622) and a decomposed one (U+0627 U+0653) are one thing, and the madda is not stripped from either.
    ["\u0622\u0645\u0627\u062f\u0647", "\u0622\u0645\u0627\u062f\u0647"],
    ["\u0627\u0653\u0645\u0627\u062f\u0647", "\u0622\u0645\u0627\u062f\u0647"],
    // Latin inside Persian text is lower-cased, and Persian digits become Latin.
    ["DNS \u062f\u0631 Windows \u06f1\u06f1", "dns \u062f\u0631 windows 11"],
    ["", ""],
  ],
  en: [
    ["Plain DNS", "plain dns"],
    ["Port \u06f5\u06f3", "port 53"],
    // Persian text in an English page folds the same way, so a Persian term inside English text can be found.
    ["\u0643\u0627\u0631\u0628\u0631 \u0639\u0644\u064a", "\u06a9\u0627\u0631\u0628\u0631 \u0639\u0644\u06cc"],
    ["DNS-over-HTTPS (DoH)", "dns-over-https (doh)"],
    ["\u200c", " "],
  ],
};

describe.each(Object.entries(VECTORS) as [SearchLocale, [string, string][]][])("normalize, %s", (locale, vectors) => {
  it.each(vectors)("%j gives %j", (input, output) => {
    expect(normalize(input, locale)).toBe(output);
  });

  it("is idempotent: a word folded once and a word typed folded are the same word", () => {
    for (const [input] of vectors) expect(normalize(normalize(input, locale), locale)).toBe(normalize(input, locale));
  });
});

describe("normalize: what a search must find", () => {
  it("matches a query typed on an Arabic keyboard with a word written in Persian", () => {
    expect(normalize("\u0643\u0627\u0631\u0628\u0631\u064a", "fa")).toBe(normalize("\u06a9\u0627\u0631\u0628\u0631\u06cc", "fa"));
  });
  it("matches a Latin-digit query with a Persian-digit word", () => {
    expect(normalize("\u06f7", "fa")).toBe(normalize("7", "fa"));
  });
});
