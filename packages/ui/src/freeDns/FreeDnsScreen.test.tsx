import type * as ReactQuery from "@tanstack/react-query";
import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it, vi} from "vitest";

import commonEn from "../../../i18n/messages/en/common.json";
import commonFa from "../../../i18n/messages/fa/common.json";
import docsEn from "../../../i18n/messages/en/docs.json";
import docsFa from "../../../i18n/messages/fa/docs.json";

// The page is drawn from what the query says, so the query is the one thing replaced. The heavy parts of the page that have no part in the case
// (the corner menu, the Pro empty state, the copy row with its clipboard) are replaced by plain elements that keep what the case reads: the words
// and the value.
const query = vi.hoisted(() => ({state: {isPending: true, isError: false, isFetching: true, data: undefined as unknown, refetch: () => Promise.resolve()}}));
vi.mock("@tanstack/react-query", async (importOriginal) => ({...(await importOriginal<typeof ReactQuery>()), useQuery: () => query.state}));
vi.mock("../auth/AuthCorner.tsx", () => ({AuthCorner: () => null}));
vi.mock("@ctrlz/i18n/navigation.ts", () => ({Link: ({href, children}: {href: string; children: unknown}) => <a href={href}>{children as never}</a>}));
vi.mock("../feedback/SectionEmpty.tsx", () => ({
  SectionEmpty: ({title, description, action}: {title: string; description: string; action?: unknown}) => (
    <div data-empty>
      <b>{title}</b>
      <p>{description}</p>
      {action as never}
    </div>
  ),
}));
vi.mock("../data/TechCopyRow.tsx", () => ({
  TechCopyRow: ({label, value, hint}: {label: string; value: string; hint?: string}) => (
    <div data-row={label}>
      <span>{label}</span>
      <bdi>{value}</bdi>
      {hint ? <small>{hint}</small> : null}
    </div>
  ),
}));

import {FreeDnsScreen, viewOf} from "./FreeDnsScreen.tsx";

const PAIR = {enabled: true, primary_free_ip: "203.0.113.53", fallback_free_ip: "203.0.113.54"};

function html(locale: "fa" | "en", state: Partial<typeof query.state>) {
  query.state = {isPending: false, isError: false, isFetching: false, data: undefined, refetch: () => Promise.resolve(), ...state};
  const docs = locale === "fa" ? docsFa : docsEn;
  const common = locale === "fa" ? commonFa : commonEn;
  return renderToString(
    <NextIntlClientProvider locale={locale} messages={{common, docs}}>
      <FreeDnsScreen />
    </NextIntlClientProvider>,
  );
}

describe("viewOf", () => {
  it("is loading until the first answer and failed as soon as the read failed", () => {
    expect(viewOf({pending: true, failed: false}).kind).toBe("loading");
    expect(viewOf({pending: false, failed: true}).kind).toBe("failed");
    // A failed read wins over an older answer in the cache: the tab's own five minutes are kept by the read itself, so an error here means they are over.
    expect(viewOf({pending: false, failed: true, data: PAIR}).kind).toBe("failed");
  });

  it("tells off from on-with-no-address from on-with-addresses", () => {
    expect(viewOf({pending: false, failed: false, data: {enabled: false}}).kind).toBe("off");
    // The switch off wins even when addresses are still in the answer.
    expect(viewOf({pending: false, failed: false, data: {enabled: false, primary_free_ip: "203.0.113.53"}}).kind).toBe("off");
    expect(viewOf({pending: false, failed: false, data: {enabled: true}}).kind).toBe("notReady");
    expect(viewOf({pending: false, failed: false, data: PAIR})).toEqual({kind: "on", dns1: "203.0.113.53", dns2: "203.0.113.54"});
  });

  it("puts a lone fallback in the first place, and a lone main there too", () => {
    expect(viewOf({pending: false, failed: false, data: {enabled: true, fallback_free_ip: "203.0.113.54"}})).toEqual({kind: "on", dns1: "203.0.113.54"});
    expect(viewOf({pending: false, failed: false, data: {enabled: true, primary_free_ip: "203.0.113.53"}})).toEqual({kind: "on", dns1: "203.0.113.53"});
  });
});

describe.each([
  ["fa", docsFa],
  ["en", docsEn],
] as const)("the page in %s", (locale, docs) => {
  it("shows the main address as DNS 1 and the fallback as DNS 2, with the platform steps, when it is on", () => {
    const out = html(locale, {data: PAIR});
    expect(out).toContain('data-row="DNS 1"');
    expect(out).toContain('data-row="DNS 2"');
    expect(out.indexOf("203.0.113.53")).toBeGreaterThan(-1);
    expect(out.indexOf("203.0.113.53")).toBeLessThan(out.indexOf("203.0.113.54"));
    expect(out).toContain(docs.freeDns.steps.windows.name);
    expect(out).toContain(docs.freeDns.what.plain);
    expect(out).toContain(docs.freeDns.difference.title);
    expect(out).not.toContain(docs.freeDns.states.off.title);
  });

  it("shows DNS 1 only, with the sentence that says so, when one address is available", () => {
    const out = html(locale, {data: {enabled: true, primary_free_ip: "203.0.113.53"}});
    expect(out).toContain('data-row="DNS 1"');
    expect(out).not.toContain('data-row="DNS 2"');
    expect(out).toContain(docs.freeDns.addresses.onlyOne);
  });

  it("says it is off, with no address and no platform steps", () => {
    const out = html(locale, {data: {enabled: false, primary_free_ip: "203.0.113.53"}});
    expect(out).toContain(docs.freeDns.states.off.title);
    expect(out).not.toContain("203.0.113.53");
    expect(out).not.toContain(docs.freeDns.steps.windows.name);
  });

  it("says it is not ready when it is on and no address is given", () => {
    const out = html(locale, {data: {enabled: true}});
    expect(out).toContain(docs.freeDns.states.notReady.title);
    expect(out).not.toContain("data-row");
  });

  it("says the state could not be read, with Retry and neither an address nor an on or off sentence, when the read failed", () => {
    const out = html(locale, {isError: true, data: PAIR});
    expect(out).toContain(docs.freeDns.states.failed.title);
    expect(out).toContain(docs.freeDns.states.failed.retry);
    expect(out).not.toContain("203.0.113");
    expect(out).not.toContain(docs.freeDns.states.off.title);
    expect(out).not.toContain(docs.freeDns.what.plain);
    expect(out).not.toContain(docs.freeDns.steps.windows.name);
  });

  it("is a loading state with the page's heading while the first answer is awaited", () => {
    const out = html(locale, {isPending: true});
    expect(out).toContain('data-testid="free-dns-loading"');
    expect(out).toContain(docs.freeDns.title);
    expect(out).not.toContain("data-row");
  });
});
