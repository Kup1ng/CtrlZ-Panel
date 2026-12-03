import {readFileSync} from "node:fs";
import path from "node:path";
import {describe, expect, it} from "vitest";

// W-r2-1: a rewrite of shell.css once cut every rule after the logo and the page lost its layout without a single test turning red. Each class a shell component renders has a rule here.
const css = readFileSync(path.resolve(import.meta.dirname, "../../styles/shell.css"), "utf8");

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
  "admin-user-text",
  "admin-user-name",
  "admin-user-fresh",
];

describe("shell.css", () => {
  it.each(classes)("has a rule for .%s", (name) => {
    expect(css).toMatch(new RegExp(`\.${name}(?![\w-])`));
  });

  it("hides the logo name and the bell in the collapsed rail but never the account code", () => {
    expect(css).toMatch(/\.sidebar\[data-state="collapsed"\] \.shell-logo-name/);
    expect(css).not.toMatch(/\.sidebar\[data-state="collapsed"\][^{]*\.shell-account-code/);
  });
});
