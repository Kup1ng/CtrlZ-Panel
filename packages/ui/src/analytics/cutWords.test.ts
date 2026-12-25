import {readFileSync} from "node:fs";
import {describe, expect, it} from "vitest";

// The words of a cut Endpoint (p4-nodes 7.6a, p5 3.1): a query it got no answer for carries Bypass in the log and in the totals, so every
// place that explains answers has to say "DNS cut" and that support is told if the cut lasts: the node reports a cut only after 90 s, and
// most end sooner, with no alert. These read the real catalogues and guide pages.

const root = new URL("../../../../", import.meta.url);
const file = (path: string) => readFileSync(new URL(path, root), "utf8");

type Words = {
  cut_in_totals: string;
  series: {bypassed: string};
  log: {action: Record<string, string>; reason: Record<string, string>};
  domainTest: {result: {action: Record<string, string>; reasonText: Record<string, string>}};
};

const LANGS = [
  {lang: "en", told: "If the cut lasts, support is told"},
  {lang: "fa", told: "اگر قطعی ادامه پیدا کند پشتیبانی خبردار می‌شود"},
] as const;

describe.each(LANGS)("the words of a cut Endpoint in $lang", ({lang, told}) => {
  const words = JSON.parse(file(`packages/i18n/messages/${lang}/analytics.json`)) as Words;
  const {action, reasonText} = words.domainTest.result;

  // Mutation: one of the labels is worded as the action the row carries, or as the unfiltered answer of the same reference.
  it("has a label of its own, in the log and in Domain Test", () => {
    expect(action.cut).toBe(words.log.action.cut);
    expect([action.none, action.bypass]).not.toContain(action.cut);
    expect([words.log.action.none, words.log.action.bypass]).not.toContain(words.log.action.cut);
    expect(words.log.reason.cut).toBeTruthy();
    expect(words.log.reason.cut).not.toBe(words.log.reason.degraded);
  });

  // Mutation: the sentence of the card claims support is told of every cut, or drops it, or the earlier node's unfiltered answer, which
  // raises no alert, claims it.
  it("says that support is told only where an alert may be raised", () => {
    expect(reasonText.cut).toContain(told);
    // The sentence has to be there: an absent one would pass a "does not claim" check with nothing to read.
    expect(reasonText.degraded).toBeTruthy();
    expect(reasonText.degraded!.toLowerCase()).not.toContain((lang === "en" ? "support is told" : "پشتیبانی خبردار").toLowerCase());
  });

  // Mutation: the note under the totals loses the word of the column the cut queries are counted in, or the fact that support is told.
  it("says under the totals where a cut query is counted", () => {
    expect(words.cut_in_totals).toContain(words.series.bypassed);
    expect(words.cut_in_totals).toContain(told);
  });

  // Mutation: a guide page that explains answers or problems loses its sentence.
  it.each(["activity-log", "domain-test", "statistics", "nothing-loads"])("explains it in the guide page %s", (id) => {
    const paragraph = file(`content/${lang}/guide/${id}.mdx`).split("\n").find((line) => line.includes(told));
    expect(paragraph, `${lang}/${id} says that support is told`).toBeTruthy();
    // The statistics page words its sentence by the column, "bypassed", not by the label of a row.
    if (id !== "statistics") expect(paragraph).toContain(words.log.action.cut);
  });
});
