import type {Rule} from "@ctrlz/api-client/hooks/rules.ts";
import type {AppFormat} from "@ctrlz/i18n/format.ts";
import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {describe, expect, it, vi} from "vitest";

import analytics from "../../../i18n/messages/en/analytics.json";
import common from "../../../i18n/messages/en/common.json";
import rules from "../../../i18n/messages/en/rules.json";

vi.mock("next/navigation", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/profiles",
  useRouter: () => ({push: () => undefined, replace: () => undefined, back: () => undefined}),
}));

import {RankedList} from "../analytics/RankedList.tsx";
import {DomainTags} from "../profiles/rules/DomainTags.tsx";
import {RuleRow} from "../profiles/rules/RuleRow.tsx";
import {DomainEnd, DomainName} from "./DomainName.tsx";
import {NAME_LIMIT, shortName, splitDomain} from "./domainParts.ts";
import {ListRow} from "./ListRow.tsx";

// WEB-1: where a person allows or trusts a name, its end is never what gets cut. That the boxes really hold it on a screen is
// blockpage.spec.ts and activity-log.spec.ts; here is which part is which and how each place draws it.

const render = (node: ReactNode) =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale="en" messages={{analytics, common, rules}}>
      {node}
    </NextIntlClientProvider>,
  );
/** What a person reads: the markup without its tags. */
const words = (html: string) => html.replace(/<[^>]*>/g, "");
/** Whether any box of the markup cuts its text with an ellipsis. */
const truncates = (html: string) => /class="[^"]*\btruncate\b/.test(html);

const LOOKALIKE = "www.khanacademy.org.math.lessons.grade7.chapter3.fractions.unit2.exercises.worksheet.answers.blockedsite.example";

describe("splitDomain", () => {
  // Catches: the end taken from the left, a two-level registry counted as the registered name, and a part lost between the two.
  it.each([
    ["news.example", "", "news.example"],
    ["www.khanacademy.org.lessons.evil.com", "www.khanacademy.org.lessons.", "evil.com"],
    ["a.b.shop.co.ir", "a.b.", "shop.co.ir"],
    ["www.khanacademy.org.evil.ac.ir", "www.khanacademy.org.", "evil.ac.ir"],
    ["co.ir", "", "co.ir"],
    ["www.example.com.", "www.", "example.com."],
    ["*.shop.example.test", "*.shop.", "example.test"],
    ["localhost", "", "localhost"],
  ])("%s", (name, head, end) => {
    expect(splitDomain(name)).toEqual({head, end});
    expect(head + end).toBe(name);
  });
});

describe("shortName", () => {
  // Catches: a short name shortened, and a long one kept by its start.
  it("leaves a name that fits, and keeps the end of one that does not", () => {
    expect(shortName("www.khanacademy.org.evil.com")).toBeNull();
    const short = shortName(LOOKALIKE)!;
    expect(short.length).toBeLessThanOrEqual(NAME_LIMIT);
    expect(LOOKALIKE.endsWith(`.${short}`)).toBe(true);
    expect(short.endsWith("blockedsite.example")).toBe(true);
    expect(short).not.toContain("khanacademy");
  });

  // Catches: a cut inside a label, which can leave `khanacademy.org` of `evilkhanacademy.org`.
  it("cuts between labels only, at every limit", () => {
    const name = "aaaa.evilkhanacademy.org";
    for (let limit = 1; limit < name.length; limit++) expect(shortName(name, limit), String(limit)).toBe("evilkhanacademy.org");
  });

  // Catches: a registrable end longer than the limit cut to fit it.
  it("never gives less than the registrable end", () => {
    const registrable = `${"a".repeat(63)}.example`;
    expect(shortName(`www.${registrable}`)).toBe(registrable);
    expect(shortName(registrable)).toBeNull();
  });
});

describe("DomainName", () => {
  // Catches: `truncate` on the name, the end not marked, and the name no longer left to right in a Persian line.
  it("writes the whole name left to right, wrapped, with its end apart", () => {
    const html = render(<DomainName name={LOOKALIKE} />);
    expect(words(html)).toBe(LOOKALIKE);
    expect(html).toMatch(/<bdi dir="ltr" translate="no" class="[^"]*\[overflow-wrap:anywhere\]/);
    expect(html).toContain('data-name-end="">blockedsite.example</span>');
    expect(truncates(html)).toBe(false);
  });

  it("says when the start is left out", () => {
    expect(words(render(<DomainName name="answers.blockedsite.example" cut />))).toBe("….answers.blockedsite.example");
  });
});

describe("DomainEnd", () => {
  // Catches: the box left to right, which puts the ellipsis on the end of the name, and the name itself turned right to left.
  it("cuts from the start: a right to left box around a left to right name", () => {
    const html = render(<DomainEnd name={LOOKALIKE} />);
    expect(html).toMatch(/^<span dir="rtl" title="[^"]*" class="[^"]*\btruncate\b[^"]*"><bdi dir="ltr"/);
    expect(words(html)).toBe(LOOKALIKE);
  });
});

describe("the places that hold a name", () => {
  // Catches: `wrapTitle` not reaching the title, which leaves ListRow's own `truncate` around the name.
  it("ListRow cuts its title unless it is told to wrap it", () => {
    expect(truncates(render(<ListRow title={<DomainName name={LOOKALIKE} />} />))).toBe(true);
    expect(truncates(render(<ListRow title={<DomainName name={LOOKALIKE} />} wrapTitle />))).toBe(false);
  });

  // Catches: the tag of the rule dialog cut again: it is the last look before Add allows the name.
  it("the tags of the rule dialog are whole", () => {
    const html = render(<DomainTags tags={[LOOKALIKE]} onChange={() => undefined} pending="" onPending={() => undefined} />);
    expect(html).toContain('data-name-end="">blockedsite.example</span>');
    expect(truncates(html)).toBe(false);
  });

  // Catches: a domain row of the statistics, which has an Add rule button, cut at its end. Other rows are still one line.
  it("a domain row of a ranked list wraps, another row is cut as before", () => {
    const row = {key: "a", name: LOOKALIKE, queries: 1, share: 1, chip: null};
    const domain = render(<RankedList label="l" onAddRule={() => undefined} rows={[{...row, label: <DomainName name={LOOKALIKE} />, domain: LOOKALIKE}]} />);
    expect(truncates(domain)).toBe(false);
    expect(truncates(render(<RankedList label="l" rows={[{...row, label: LOOKALIKE}]} />))).toBe(true);
  });

  // Catches: a rule's row cut at the end again: selecting rows and Edit is a way to set them to Bypass.
  it("a rule's row cuts its name from the start", () => {
    const rule: Rule = {id: "ru_1", pattern: LOOKALIKE, key: LOOKALIKE, match_kind: "domain", negated: false, action: "bypass", enabled: true, location_unavailable: false, iranian_bypass: false, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z"};
    const nothing = () => undefined;
    const html = render(
      <RuleRow rule={rule} place={{style: {}, index: 0, count: 1, setSize: 1}} compact={false} readOnly={false} selecting={false} selected={false} confirming={false} showFolder={false} folders={[]} now={0} format={{} as AppFormat} targetName={() => ""} onPress={nothing} onSelect={nothing} onSwitch={nothing} onCopy={nothing} onMove={nothing} onEdit={nothing} onAskDelete={nothing} onCancelDelete={nothing} onConfirmDelete={nothing} />,
    );
    expect(html).toContain(`<span dir="rtl" title="${LOOKALIKE}"`);
  });
});
