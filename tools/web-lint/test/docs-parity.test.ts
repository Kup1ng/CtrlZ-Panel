import {describe, expect, it} from "vitest";

import {checkSource, parityProblems, type PageInfo} from "../check-docs.mjs";

// p7 11.6: the two languages of a page say the same thing in the same shape. Each difference that the spec names fails here.

const h = (depth: number, text: string, id: string) => `${"#".repeat(depth)} ${text} \\{#${id}\\}`;
const read = (...parts: string[]): PageInfo =>
  checkSource(parts.join("\n\n") + "\n", {file: "p.mdx", images: new Set(["dns-path"]), licences: {"dns-path": {licence: "own"}}}).info;

const base = () => [
  h(1, "Title", "title"),
  "Words.",
  h(2, "Part", "part"),
  "<Steps>\n\n1. a\n2. b\n\n</Steps>",
  "```\nsample\n```",
  '<Figure name="dns-path" alt="x" />',
  '<SetupSteps platform="windows" version="11" />',
  "See [api](/docs/api) and [home](/).",
  "<Note>\n\nA note.\n\n</Note>",
  "<Warning>\n\nA warning.\n\n</Warning>",
  "<Tech>\n\nA technical block.\n\n</Tech>",
  '<Values keys="dns1 dns2" />',
  "| a | b |\n| - | - |\n| 1 | 2 |",
  "- one\n- two",
  "1. first\n2. second",
];

describe("parityProblems", () => {
  it("is quiet for two pages of the same shape, whatever the words", () => {
    const fa = read(...base());
    const en = read(...base().map((p) => p.replace("Words.", "Other words.")));
    expect(parityProblems("guide/x", fa, en)).toEqual([]);
  });

  const mutate = (index: number, text: string) => base().map((p, i) => (i === index ? text : p));
  const cases: [string, string[], RegExp][] = [
    ["a heading id", mutate(2, h(2, "Part", "other")), /headings/],
    ["a heading level", mutate(2, h(3, "Part", "part")), /headings/],
    ["a step count", mutate(3, "<Steps>\n\n1. a\n2. b\n3. c\n\n</Steps>"), /step counts/],
    ["a sample count", mutate(4, "```\nsample\n```\n\n```\nsecond\n```"), /samples/],
    ["a wizard file shown", mutate(6, '<SetupSteps platform="mac" version="13" />'), /wizard files/],
    ["a figure", mutate(5, ""), /figures/],
    ["a link", mutate(7, "See [api](/docs/api#x) and [home](/)."), /links/],
    // Each case below names the mutation it catches: a page that keeps the construct in one language only, or changes its shape.
    // Catches: the notes count dropped from the info or from the comparison.
    ["a note", mutate(8, ""), /number of notes/],
    // Catches: a <Warning> counted as a <Note>, or not counted.
    ["a warning", mutate(9, ""), /number of warnings/],
    // Catches: the technical block of a page left out of one language.
    ["a technical block", mutate(10, ""), /technical blocks/],
    // Catches: a <Values> whose keys differ (a key dropped, or the order of two keys swapped).
    ["a value key", mutate(11, '<Values keys="dns1" />'), /keys of each <Values>/],
    ["the order of the value keys", mutate(11, '<Values keys="dns2 dns1" />'), /keys of each <Values>/],
    // Catches: a table row dropped from one language.
    ["a table row", mutate(12, "| a | b |\n| - | - |\n| 1 | 2 |\n| 3 | 4 |"), /tables/],
    // Catches: a bullet dropped from one language.
    ["a bullet", mutate(13, "- one"), /bullet lists/],
    // Catches: a bullet list turned into a paragraph.
    ["a bullet list removed", mutate(13, "one two"), /bullet lists/],
    // Catches: a numbered list outside steps that loses an item.
    ["a numbered item", mutate(14, "1. first"), /numbered lists/],
  ];
  // The two cosmetic differences that are not findings (p7 11.6).
  it("ignores the order of the links", () => {
    const fa = read(...base());
    const en = read(...mutate(7, "See [home](/) and [api](/docs/api)."));
    expect(parityProblems("guide/x", fa, en)).toEqual([]);
  });
  it("counts a <Code> as a sample, as it counts a fenced one", () => {
    const fa = read(...base());
    const en = read(...mutate(4, '<Code text="sample" />'));
    expect(en.samples).toBe(1);
    expect(parityProblems("guide/x", fa, en)).toEqual([]);
  });

  it.each(cases)("fails when %s differs", (_name, parts, finding) => {
    const fa = read(...base());
    const en = read(...parts);
    expect(parityProblems("guide/x", fa, en).join("\n")).toMatch(finding);
  });
});
