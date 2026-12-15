// @vitest-environment jsdom
import type {DomainTestResult} from "@ctrlz/api-client/hooks/domainTests.ts";
import {reactAriaLocale} from "@ctrlz/i18n/locale.ts";
import {cleanup, render, screen, within} from "@testing-library/react";
import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {I18nProvider} from "react-aria-components";
import {afterEach, describe, expect, it, vi} from "vitest";

import en from "../../../../i18n/messages/en/analytics.json";
import fa from "../../../../i18n/messages/fa/analytics.json";
import {DomainTestResultCard} from "./DomainTestResultCard.tsx";

// The card in both languages: what it says for each kind of decision, which trace step it marks as the one that decided, and which buttons it
// offers. The texts are the real files, so a key that is missing in one language fails here.

type Lang = "fa" | "en";
const messages = {fa, en};
const wrap = (lang: Lang, node: ReactNode) => (
  <I18nProvider locale={reactAriaLocale[lang]}>
    <NextIntlClientProvider locale={lang} messages={{analytics: messages[lang]}}>
      <div dir={lang === "fa" ? "rtl" : "ltr"}>{node}</div>
    </NextIntlClientProvider>
  </I18nProvider>
);
afterEach(cleanup);

const base: DomainTestResult = {
  rcode: 0,
  rd: true,
  ra: true,
  ad: false,
  cd: false,
  answers: [{type: "A", ttl: 60, data: "203.0.113.35"}],
  action: "block",
  stage: "rule",
  decision_ref: `rule:${"ab".repeat(16)}`,
  slot: 1,
  location: 0,
  flags: ["via_cname", "unknown_future_flag"],
  traffic_cat: 3,
  trace: [
    {level: 1, stage: "rule", slot: 1, hit: false, detail: "no custom rule"},
    {level: 3, stage: "service", slot: 1, hit: true, detail: "service"},
    {level: 4, stage: "filter", slot: 1, hit: false, detail: "a detail from a newer node"},
  ],
  config_seq: 4821,
  catalog_version: 37,
  latency_us: 3400,
};

const card = (result: DomainTestResult, extra: Partial<Parameters<typeof DomainTestResultCard>[0]> = {}) => (
  <DomainTestResultCard domain="ads.example" qtype="A" result={result} profileName="Home" hasSecondProfile={false} onCreateBypass={undefined} onReport={undefined} {...extra} />
);

describe.each(["fa", "en"] as const)("the result card in %s", (lang) => {
  const words = messages[lang].domainTest.result;

  it("says the action and the reason with the name of the profile", () => {
    render(wrap(lang, card({...base, stage: "service", decision_ref: "service:104", action: "bypass"})));
    expect(screen.getByTestId("domain-test-action").textContent).toBe(words.action.bypass);
    expect(screen.getByTestId("domain-test-reason").textContent).toBe(words.reasonText.service.replace("{profile}", "Home"));
  });

  it("falls back to a general phrase while the profile is unknown", () => {
    render(wrap(lang, card({...base}, {profileName: undefined})));
    expect(screen.getByTestId("domain-test-reason").textContent).toContain(words.thisProfile);
  });

  it("marks the step that decided and words a detail it knows, and shows one it does not know as it is", () => {
    render(wrap(lang, card({...base, stage: "service", action: "bypass", decision_ref: "service:104"})));
    const steps = within(screen.getByTestId("domain-test-trace")).getAllByRole("listitem");
    expect(steps).toHaveLength(3);
    expect(steps.map((s) => s.getAttribute("data-decided"))).toEqual([null, "true", null]);
    expect(steps[0]!.textContent).toContain(words.detail.noRule);
    expect(steps[1]!.textContent).toContain(words.decided);
    expect(steps[2]!.textContent).toContain("a detail from a newer node");
  });

  it("lists the answers, the flags it has words for, and both versions", () => {
    render(wrap(lang, card(base)));
    expect(within(screen.getByTestId("domain-test-answers")).getByText("203.0.113.35")).toBeTruthy();
    const flags = screen.getByTestId("domain-test-flags");
    expect(flags.textContent).toContain(words.flag.via_cname);
    expect(flags.textContent).not.toContain("unknown_future_flag");
    const versions = screen.getByTestId("domain-test-versions").textContent ?? "";
    expect(versions).toMatch(/4[,٬]?821|۴[,٬]?۸۲۱/);
    expect(versions).toContain(words.configVersion.replace("{n}", "").trim());
    expect(versions).toContain(words.catalogVersion.replace("{n}", "").trim());
  });

  it("offers the two buttons only when it is given them", () => {
    const create = vi.fn();
    const report = vi.fn();
    const {rerender} = render(wrap(lang, card(base)));
    expect(screen.queryByRole("button")).toBeNull();
    rerender(wrap(lang, card(base, {onCreateBypass: create, onReport: report})));
    expect(screen.getByRole("button", {name: words.createBypass})).toBeTruthy();
    expect(screen.getByRole("button", {name: words.report})).toBeTruthy();
  });

  it("shows an empty answer and a name with no category in words", () => {
    render(wrap(lang, card({...base, answers: [], traffic_cat: 0, flags: [], rd: false, ra: false, action: "none", stage: "default", decision_ref: "default"})));
    expect(screen.getByText(words.answersNone)).toBeTruthy();
    expect(screen.getByText(words.categoryText.uncategorized)).toBeTruthy();
    expect(screen.getByText(words.flagsNone)).toBeTruthy();
  });
});
