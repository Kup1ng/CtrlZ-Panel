import type {Profile} from "@ctrlz/api-client/hooks/profiles.ts";
import {profileKeys} from "@ctrlz/api-client/hooks/profileKeys.ts";
import {QueryClient, QueryClientProvider} from "@tanstack/react-query";
import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {renderToString} from "react-dom/server";
import {describe, expect, it, vi} from "vitest";

import enProfiles from "../../../i18n/messages/en/profiles.json";
import faProfiles from "../../../i18n/messages/fa/profiles.json";
import {NotAppliedAlert, NotAppliedNotice, NOTICE_POLL_MS, notAppliedPoll, QUIET_POLL_MS, type NotApplied} from "./NotAppliedNotice.tsx";

// The notice links to the Rules tab, and the link of next-intl needs the router of a running page.
vi.mock("@ctrlz/i18n/navigation.ts", () => ({Link: ({href, children}: {href: string; children: unknown}) => <a href={href}>{children as never}</a>}));

// p2-profiles 9.3 (T-403). A profile the compiler refuses keeps answering DNS by its last good version, and the save that caused it answered
// 200: these words are all the person is told.

// Every reason of the API, so that one added there fails the type check here until it has words.
const REASONS: Record<NotApplied["reason"], true> = {wildcard_suffix: true, rule: true, target: true, service: true, filter: true, options: true, internal: true};

const ID = "0190a0b0-0000-7000-8000-000000000001";
const SINCE = "2026-12-20T10:00:00Z";

const wrap = (lang: "en" | "fa", node: ReactNode, qc = new QueryClient()) =>
  renderToString(
    <QueryClientProvider client={qc}>
      <NextIntlClientProvider locale={lang} messages={{profiles: lang === "en" ? enProfiles : faProfiles}}>
        {node}
      </NextIntlClientProvider>
    </QueryClientProvider>,
  );

describe.each(["en", "fa"] as const)("NotAppliedAlert (%s)", (lang) => {
  const words = (lang === "en" ? enProfiles : faProfiles).notApplied;

  // Mutant: a reason with no message renders its key, and the person reads "profiles.notApplied.reasons.x".
  it.each(Object.keys(REASONS) as NotApplied["reason"][])("says why for %s", (reason) => {
    const html = wrap(lang, <NotAppliedAlert id={ID} problem={{reason, since: SINCE, ...(reason === "wildcard_suffix" ? {suffix: "example.com"} : {})}} />);
    expect(html).toContain(words.title);
    expect(html).not.toContain("notApplied.");
    expect(html).not.toContain("{since}");
    expect(html).not.toContain("{suffix}");
    expect(html).not.toContain("&lt;tech");
    expect(html).not.toContain("&lt;rules");
  });

  // Mutant: the suffix is left out, or written into the sentence with no direction of its own (a Persian sentence then reorders it).
  it("names the suffix in an isolated left-to-right run", () => {
    const html = wrap(lang, <NotAppliedAlert id={ID} problem={{reason: "wildcard_suffix", suffix: "example.com", since: SINCE}} />);
    expect(html).toMatch(/<bdi dir="ltr"[^>]*>example\.com<\/bdi>/);
  });

  // Mutant: "switch some off in Rules" with no way there from the Options or Services tab, or a link to another profile's tab.
  it("links to the profile's own rules for the suffix limit only", () => {
    const link = `href="/profiles/${ID}/custom-rules"`;
    expect(wrap(lang, <NotAppliedAlert id={ID} problem={{reason: "wildcard_suffix", suffix: "example.com", since: SINCE}} />)).toContain(link);
    expect(wrap(lang, <NotAppliedAlert id={ID} problem={{reason: "internal", since: SINCE}} />)).not.toContain("href=");
  });
});

describe("NotAppliedNotice", () => {
  const profile = (problem?: NotApplied) => ({id: ID, ...(problem ? {not_applied: problem} : {})}) as Profile;
  const render = (p: Profile) => {
    const qc = new QueryClient();
    qc.setQueryData(profileKeys.detail(ID), p);
    return wrap("en", <NotAppliedNotice id={ID} />, qc);
  };

  // Mutant: the notice stays for a profile that compiles, or never shows.
  it("shows for a profile with a problem and draws nothing for one without", () => {
    expect(render(profile({reason: "rule", since: SINCE}))).toContain('data-testid="not-applied"');
    expect(render(profile())).toBe("");
  });

  // Mutant: the same slow poll with the notice up (a fixed profile stays accused for a minute), or none without it (a change that froze
  // the profile is not told until a reload).
  it("asks often while the notice is up and seldom without it", () => {
    expect(notAppliedPoll(profile({reason: "rule", since: SINCE}))).toBe(NOTICE_POLL_MS);
    expect(notAppliedPoll(profile())).toBe(QUIET_POLL_MS);
    expect(notAppliedPoll(undefined)).toBe(QUIET_POLL_MS);
  });
});
