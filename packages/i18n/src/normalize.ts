import {normalizeFaSearch} from "./digits.ts";

// The one folding of the documentation search (p7 11.4, R59). The index builder and the query box call this same function, so a word is
// stored and looked up in the same spelling. It builds on `normalizeFaSearch` (Arabic Yeh and Kaf to the Persian letters, every digit to
// 0-9) and adds what a search needs and a form field must never do: the stretching mark and the vowel marks are dropped, the
// zero-width non-joiner becomes a space (people type two words and one word with the joiner for the same thing), and case is folded.
//
// Never apply it to a value that is sent anywhere: it changes what the person wrote.

// U+0640 TATWEEL.
const TATWEEL = /\u0640/g;
// Arabic and Persian vowel and Quranic marks: U+0610..U+061A, U+064B..U+065F, U+0670, U+06D6..U+06DC, U+06DF..U+06E4, U+06E7, U+06E8, U+06EA..U+06ED.
const MARKS = /[\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06dc\u06df-\u06e4\u06e7\u06e8\u06ea-\u06ed]/g;
// U+200C ZERO WIDTH NON-JOINER.
const ZWNJ = /\u200c/g;

export type SearchLocale = "fa" | "en";

/**
 * NFKC first, so a letter typed as a presentation form or as a base letter plus mark is one thing before the marks are removed
 * (otherwise a decomposed alef-madda would lose its mark and a composed one would not).
 */
export function normalize(text: string, locale: SearchLocale): string {
  return normalizeFaSearch(text.normalize("NFKC"))
    .replace(TATWEEL, "")
    .replace(MARKS, "")
    .replace(ZWNJ, " ")
    .toLocaleLowerCase(locale);
}
