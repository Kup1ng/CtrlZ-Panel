import type {XrayCandidate, XrayConfigView} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {describe, expect, it} from "vitest";

import {
  candidateSavable,
  candidateStatus,
  groupByCountry,
  isStale,
  locationDraftError,
  locationKeyOf,
  refusedCount,
  stateKeyOf,
  STALE_AFTER_MS,
  suggestTag,
  validTag,
} from "./xrayParts.ts";

// p4b-proxy 14.1: the parts of the Xray screens that need no DOM.

const cfg = (tag: string, country: string | undefined, city: string | undefined, label?: string, priority = 0): XrayConfigView =>
  ({
    id: tag,
    node_id: "n",
    tag,
    priority,
    enabled: true,
    note: "",
    location: {id: `${country}${city}${label}`, wire_id: 1, country_code: country, city, label},
    state: {state: "applied"},
  }) as XrayConfigView;

describe("tags", () => {
  it("holds the grammar of the column", () => {
    for (const ok of ["a", "0", "de-one", "a".repeat(32), "a-b-c"]) expect(validTag(ok), ok).toBe(true);
    for (const bad of ["", "-a", "A", "a_b", "a b", "a".repeat(33), "é", "a\n"]) expect(validTag(bad), JSON.stringify(bad)).toBe(false);
  });

  it("suggests a tag from words, and a free one when it is taken", () => {
    expect(suggestTag("Frankfurt VLESS Reality!")).toBe("frankfurt-vless-reality");
    expect(suggestTag("  -- x -- ")).toBe("x");
    expect(suggestTag("de", new Set(["de", "de-2"]))).toBe("de-3");
    expect(suggestTag("تهران")).toBe("");
    expect(suggestTag("a".repeat(80))).toHaveLength(29);
    expect(validTag(suggestTag("a".repeat(80)))).toBe(true);
  });
});

describe("locations", () => {
  it("builds the key of a request: a country wins and a label stands alone", () => {
    expect(locationKeyOf({country: " de ", city: " Frankfurt ", label: "x"})).toEqual({country_code: "DE", city: "Frankfurt"});
    expect(locationKeyOf({country: "de", city: " ", label: ""})).toEqual({country_code: "DE"});
    expect(locationKeyOf({country: "", city: "ignored", label: " Lab "})).toEqual({label: "Lab"});
  });

  it("says which field is wrong", () => {
    expect(locationDraftError({country: "DE", city: "", label: ""})).toBeUndefined();
    expect(locationDraftError({country: "DEU", city: "", label: ""})).toBe("country");
    expect(locationDraftError({country: "", city: "", label: " "})).toBe("label");
    expect(locationDraftError({country: "", city: "", label: "x"})).toBeUndefined();
    expect(locationDraftError({country: "DE", city: "c".repeat(65), label: ""})).toBe("city");
  });

  it("groups by country by name, labels last, and sorts a group by city, priority and tag", () => {
    const names: Record<string, string> = {DE: "Germany", NL: "Netherlands"};
    const groups = groupByCountry(
      [cfg("c", "NL", "Amsterdam"), cfg("lab", undefined, undefined, "Lab"), cfg("b", "DE", "Frankfurt", undefined, 2), cfg("a", "DE", "Frankfurt", undefined, 1), cfg("z", "DE", "Berlin")],
      (a, b) => a.localeCompare(b),
      (code) => names[code] ?? code,
    );
    expect(groups.map((g) => g.country)).toEqual(["DE", "NL", null]);
    expect(groups[0]!.configs.map((c) => c.tag)).toEqual(["z", "a", "b"]);
  });
});

describe("candidates", () => {
  const base = {line: 0, note: "", protocol: "vless", diff: [], omitted: []};
  const ok: XrayCandidate = {...base, fragment: "{}", warnings: [], rejected: []};
  const unknown: XrayCandidate = {...base, preview: "{}", warnings: [{path: "outbounds[0].x", msg: "m"}], rejected: []};
  const rejected: XrayCandidate = {...base, warnings: [], rejected: [{path: "outbounds[0]", msg: "m"}]};

  it("tells the three states apart, a rejection first", () => {
    expect(candidateStatus(ok)).toBe("ok");
    expect(candidateStatus(unknown)).toBe("unknown");
    expect(candidateStatus(rejected)).toBe("rejected");
    expect(candidateStatus({warnings: [{path: "p", msg: "m"}], rejected: [{path: "p", msg: "m"}]})).toBe("rejected");
  });

  it("saves only what is whole: unknown keys all ticked, nothing rejected", () => {
    expect(candidateSavable(ok, new Set())).toBe(true);
    expect(candidateSavable(unknown, new Set())).toBe(false);
    expect(candidateSavable(unknown, new Set(["outbounds[0].x"]))).toBe(true);
    expect(candidateSavable(rejected, new Set(["outbounds[0]"]))).toBe(false);
    expect(candidateSavable({...ok, fragment: undefined}, new Set())).toBe(false);
  });
});

describe("state", () => {
  it("a disabled config is disabled whatever the node said", () => {
    expect(stateKeyOf({enabled: false, state: {state: "applied"}})).toBe("disabled");
    expect(stateKeyOf({enabled: true, state: {state: "last_good"}})).toBe("last_good");
  });

  it("a report is stale after 150 s, and a missing or unreadable time is not", () => {
    const now = Date.parse("2026-12-03T10:00:00Z");
    expect(isStale(new Date(now - STALE_AFTER_MS + 1000).toISOString(), now)).toBe(false);
    expect(isStale(new Date(now - STALE_AFTER_MS - 1000).toISOString(), now)).toBe(true);
    expect(isStale(undefined, now)).toBe(false);
    expect(isStale("not a time", now)).toBe(false);
  });

  it("counts a refused config once whatever the number of releases", () => {
    expect(refusedCount([{config_ids: ["a", "b"]}, {config_ids: ["b", "c"]}])).toBe(3);
    expect(refusedCount([])).toBe(0);
  });
});
