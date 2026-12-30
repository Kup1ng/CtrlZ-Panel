import {readFileSync} from "node:fs";
import path from "node:path";
import {describe, expect, it} from "vitest";

// W-r2-1: a rewrite of shell.css once cut every rule after the logo and the page lost its layout without a single test turning red. Each class a shell component renders has a rule here.
const css = readFileSync(path.resolve(import.meta.dirname, "../../styles/shell.css"), "utf8");
const cssWithoutComments = css.replace(/\/\*[\s\S]*?\*\//g, "");

const classes = [
  "shell-page",
  "shell-account-bar",
  "shell-account-code",
  "shell-account-code__label",
  "shell-account-code__value",
  "page-header",
  "page-header__row",
  "page-header__leading",
  "page-header__icon",
  "page-header__text",
  "page-header__title",
  "page-header__subtitle",
  "page-header__tools",
  "page-header__search-inline",
  "page-header__search-mobile",
  "onboarding",
  "onboarding__head",
  "onboarding__steps",
  "not-found",
  "not-found--standalone",
  "admin-user-trigger",
  "admin-user-placeholder",
  "admin-user-text",
  "admin-user-name",
  "admin-user-fresh",
];

describe("shell.css", () => {
  // W-r3-1: String.raw keeps the escapes (an untagged template turned the dot escape into a bare dot and the word-class escape into a letter w). The class must open a rule of its own, so a BEM child such as page-header__row or a name left in a comment cannot stand in for the parent.
  it.each(classes)("has a rule for .%s", (name) => {
    expect(cssWithoutComments).toMatch(new RegExp(String.raw`(^|[\s,}])\.${name}\s*[{,]`, "m"));
  });

  // DS2-1: the footer under the sidebar list must not change height when `/me` answers, or the last entry slides under it. The e2e test now scrolls
  // inside its poll and no longer sees a late shift, so this holds the guard: the placeholder and the trigger take their height from one declaration,
  // and no other rule for either sets a height of its own.
  it("gives the account menu's placeholder and trigger one fixed height", () => {
    const rules = [...cssWithoutComments.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({
      selectors: (m[1] ?? "").split(",").map((s) => s.trim()),
      body: m[2] ?? "",
    }));
    const height = /(^|[;\s])(block-size|height|min-block-size|max-block-size|min-height|max-height)\s*:/;
    const shared = rules.filter((r) => r.selectors.includes(".admin-user-trigger") && r.selectors.includes(".admin-user-placeholder"));
    expect(shared.filter((r) => /(^|[;\s])block-size\s*:/.test(r.body))).toHaveLength(1);
    const others = rules.filter(
      (r) => !shared.includes(r) && r.selectors.some((s) => /\.admin-user-(trigger|placeholder)(?![\w-])/.test(s)) && height.test(r.body),
    );
    expect(others.map((r) => r.selectors.join(", "))).toEqual([]);
  });

  it("hides the logo name and the bell in the collapsed rail but never the account code", () => {
    expect(css).toMatch(/\.sidebar\[data-state="collapsed"\] \.shell-logo-name/);
    expect(css).not.toMatch(/\.sidebar\[data-state="collapsed"\][^{]*\.shell-account-code/);
  });
});
