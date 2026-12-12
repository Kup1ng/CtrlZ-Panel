import {describe, expect, it} from "vitest";

import {checkSource, parityProblems, type PageInfo} from "../check-docs.mjs";

// p7 11.6: the two languages of a page say the same thing in the same shape. Each difference that the spec names fails here.

const h = (depth: number, text: string, id: string) => `${"#".repeat(depth)} ${text} \\{#${id}\\}`;
const read = (...parts: string[]): PageInfo =>
  checkSource(parts.join("\n\n") + "\n", {file: "p.mdx", routes: ["/docs/api"], images: new Set(["dns-path"]), licences: {"dns-path": {licence: "own"}}}).info;

const base = () => [
  h(1, "Title", "title"),
  "Words.",
  h(2, "Part", "part"),
  "<Steps>\n\n1. a\n2. b\n\n</Steps>",
  "```\nsample\n```",
  '<Figure name="dns-path" alt="x" />',
  '<SetupSteps platform="windows" version="11" />',
  "See [api](/docs/api).",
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
    ["a link", mutate(7, "See [api](/docs/api#x)."), /links/],
  ];
  it.each(cases)("fails when %s differs", (_name, parts, finding) => {
    const fa = read(...base());
    const en = read(...parts);
    expect(parityProblems("guide/x", fa, en).join("\n")).toMatch(finding);
  });
});
