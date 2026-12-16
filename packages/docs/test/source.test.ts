import {describe, expect, it} from "vitest";

import {headingsOf, plainText, sectionsOf, setupStepsOf, splitHeading, titleOf} from "../src/source.ts";

// The heading id is written with its braces escaped, as it is in a page.
const h = (depth: number, text: string, id?: string) => `${"#".repeat(depth)} ${text}${id ? ` \\{#${id}\\}` : ""}`;

describe("splitHeading", () => {
  it("takes the explicit id off the title, with one or both braces escaped", () => {
    expect(splitHeading(h(2, "Part one", "part-one"))).toEqual({depth: 2, text: "Part one", id: "part-one"});
    expect(splitHeading("## Part one \\{#part-one}")).toEqual({depth: 2, text: "Part one", id: "part-one"});
  });
  it("gives no id to a heading without one, and nothing for a line that is not a heading", () => {
    expect(splitHeading("## Part")).toEqual({depth: 2, text: "Part", id: null});
    expect(splitHeading("#nospace")).toBeNull();
    expect(splitHeading("text")).toBeNull();
  });
});

describe("headingsOf and titleOf", () => {
  const source = [h(1, "Title", "title"), "text", "```", "# not a heading", "```", h(2, "A", "a"), "~~~", "## nor this", "~~~", h(3, "B", "b")].join("\n");
  it("reads headings outside fenced code only", () => {
    expect(headingsOf(source).map((x) => [x.depth, x.id])).toEqual([[1, "title"], [2, "a"], [3, "b"]]);
  });
  it("takes the first level-one heading as the title", () => {
    expect(titleOf(source)).toBe("Title");
    expect(titleOf("no heading")).toBeNull();
  });
  it("closes a fence only with the same mark, so a shorter or different one inside does not end it early", () => {
    const text = ["````", "```", h(2, "inside", "inside"), "````", h(2, "outside", "outside")].join("\n");
    expect(headingsOf(text).map((x) => x.id)).toEqual(["outside"]);
  });
});

describe("plainText", () => {
  it("keeps the words and drops the syntax", () => {
    expect(plainText("1. A [link](/x) and **bold** with `code` and <Tech>1.2.3.4</Tech>")).toBe("A link and bold with code and 1.2.3.4");
    expect(plainText("> a quote | a cell")).toBe("a quote a cell");
    expect(plainText("![the alt](/a.svg)")).toBe("the alt");
  });
});

describe("sectionsOf", () => {
  const source = [h(1, "Title", "title"), "Intro words.", h(2, "First", "first"), "First words.", "```", "dig example.test", "```", h(3, "Deep", "deep"), h(2, "Second", "second"), "Last words."].join("\n");
  it("cuts at level two and three, keeps the intro under the title, and keeps code", () => {
    expect(sectionsOf(source)).toEqual([
      {anchor: "", heading: "Title", text: "Intro words."},
      {anchor: "first", heading: "First", text: "First words. dig example.test"},
      {anchor: "deep", heading: "Deep", text: ""},
      {anchor: "second", heading: "Second", text: "Last words."},
    ]);
  });
  it("adds the words of a wizard file where a page shows it", () => {
    const text = [h(1, "T", "t"), h(2, "Steps", "steps"), '<SetupSteps platform="windows" version="11" />'].join("\n");
    const sections = sectionsOf(text, (platform, version) => `${platform} ${version} step words`);
    expect(sections[1]!.text).toContain("windows 11 step words");
  });
});

describe("setupStepsOf", () => {
  it("lists the wizard files a page shows, with and without a version, and not inside a sample", () => {
    const source = ['<SetupSteps platform="windows" version="11" />', '<SetupSteps platform="linux" />', "```", '<SetupSteps platform="mac" />', "```"].join("\n");
    expect(setupStepsOf(source)).toEqual([
      {platform: "windows", version: "11"},
      {platform: "linux", version: null},
    ]);
  });
});
