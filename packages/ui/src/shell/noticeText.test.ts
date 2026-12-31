import {readFileSync} from "node:fs";
import {describe, expect, it} from "vitest";

import {SMS_WORDED_KINDS} from "./noticeText.ts";

// The public configuration is asked only for the kinds in the set, so the set has to say which words need it.

const kinds = (lang: string) =>
  (JSON.parse(readFileSync(new URL(`../../../i18n/messages/${lang}/shell.json`, import.meta.url), "utf8")) as {bell: {kinds: Record<string, {title: string; text: string}>}}).bell.kinds;

describe("SMS_WORDED_KINDS", () => {
  // Mutant: a text gains `{sms, ...}` and its kind is not listed, so it reads as if the service sent text messages.
  it.each(["en", "fa"])("is exactly the kinds whose words depend on SMS (%s)", (lang) => {
    const worded = Object.entries(kinds(lang))
      .filter(([, words]) => /\{\s*sms\s*,/.test(`${words.title} ${words.text}`))
      .map(([kind]) => kind);
    expect(worded.sort()).toEqual([...SMS_WORDED_KINDS].sort());
  });
});
