import {describe, expect, it} from "vitest";

import faAnalytics from "../../../i18n/messages/fa/analytics.json";
import faRules from "../../../i18n/messages/fa/rules.json";
import enAnalytics from "../../../i18n/messages/en/analytics.json";
import enRules from "../../../i18n/messages/en/rules.json";

// p4b-proxy 14.2 and 18: what a browser's reuse of one connection means for the user is written in the help, in both languages, and the
// label of a proxy address that was not given does not call it a refusal (5.7 withholds a page where nothing was refused).
describe.each([
  ["fa", faRules, faAnalytics, {certificate: "گواهی", certain: "0.0.0.0", restart: "دانلود", comesLater: "بعداً می‌آید", refused: "رد شد"}],
  ["en", enRules, enAnalytics, {certificate: "certificate", certain: "0.0.0.0", restart: "download may restart", comesLater: "comes later", refused: "refused"}],
] as const)("connection reuse in %s", (_lang, rules, analytics, words) => {
  const help = rules.options.help;

  // Mutant: the Branded paragraph is dropped, or the line that says the page comes later is back.
  it("Block response says when Branded shows no page", () => {
    const branded = help.block_response.body.split("\n\n")[1] ?? "";
    expect(branded).toContain(words.certificate);
    expect(branded).toContain(words.certain);
    expect(help.block_response.body).not.toContain(words.comesLater);
  });

  // Mutant: one of the two helps says nothing about the connections that are closed.
  it("Safe search and Restricted YouTube say that a download may restart", () => {
    expect(help.safe_search.body).toContain(words.restart);
    expect(help.restricted_youtube.body).toContain(words.restart);
  });

  // Mutant: the old label.
  it("does not word a withheld address as a refusal", () => {
    expect(analytics.domainTest.result.flag.grant_refused).not.toContain(words.refused);
  });
});
