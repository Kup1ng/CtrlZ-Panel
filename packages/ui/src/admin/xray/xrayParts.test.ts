import type {XrayCandidate, XrayConfigView, XrayLocationRow} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {describe, expect, it} from "vitest";

import {
  batchConfigs,
  CORE_LOOK,
  coreView,
  candidateSavable,
  candidateStatus,
  groupByCountry,
  isStale,
  downloadedXrayTag,
  locationDraftError,
  locationKeyOf,
  normalizeProbe,
  pasteBodyBytes,
  probeFormProblem,
  refusedCount,
  removalImpact,
  stateKeyOf,
  STALE_AFTER_MS,
  suggestTag,
  takenNotices,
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

  // The upgrade command names what the node holds, never the panel's newest release, so every other state names none.
  it("names an Xray release only when the node has downloaded the bundle that was asked for", () => {
    const row = {kind: "xray" as const, tag: "v26.11.9", wanted: 5, fetched: 5, fetch_state: "ready" as const};
    expect(downloadedXrayTag([row])).toBe("v26.11.9");
    expect(downloadedXrayTag([{...row, installed: 5}])).toBe("v26.11.9");
    expect(downloadedXrayTag([{...row, wanted: 6}])).toBeUndefined();
    expect(downloadedXrayTag([{...row, fetch_state: "fetching", fetched: undefined}])).toBeUndefined();
    expect(downloadedXrayTag([{...row, fetch_state: "failed"}])).toBeUndefined();
    expect(downloadedXrayTag([{...row, tag: undefined}])).toBeUndefined();
    expect(downloadedXrayTag([{...row, kind: "unbound"}])).toBeUndefined();
    expect(downloadedXrayTag([])).toBeUndefined();
  });

  it("counts a refused config once whatever the number of releases", () => {
    expect(refusedCount([{config_ids: ["a", "b"]}, {config_ids: ["b", "c"]}])).toBe(3);
    expect(refusedCount([])).toBe(0);
  });
});

describe("the warning before a removal", () => {
  const row = (over: Partial<XrayLocationRow["nodes"][number]>, profiles = 3): XrayLocationRow => ({
    location: {id: "L", wire_id: 1, country_code: "DE", city: "Frankfurt"},
    profiles,
    nodes: [{node_id: "n", configs: 1, enabled_configs: 1, available: true, pair_peer_has: true, resolver_uses_location: false, ...over}],
    pairs: [],
  });
  const config = {location: {id: "L", wire_id: 1, country_code: "DE", city: "Frankfurt"}, enabled: true};

  it("warns, with the number, when the last exit of a location a pair uses goes", () => {
    expect(removalImpact([row({})], "n", config)).toEqual({empties: true, resolver: false, profiles: 3});
  });

  // Mutants: the resolver warning asks for the pair partner too; it is given while another exit of the node keeps the location.
  it("warns of the node's resolver when the last exit of a location it goes out through goes, with or without a pair partner", () => {
    expect(removalImpact([row({resolver_uses_location: true, pair_peer_has: false})], "n", config)).toEqual({empties: false, resolver: true, profiles: 3});
    expect(removalImpact([row({resolver_uses_location: true})], "n", config)).toEqual({empties: true, resolver: true, profiles: 3});
    expect(removalImpact([row({resolver_uses_location: true, enabled_configs: 2})], "n", config).resolver).toBe(false);
    expect(removalImpact([row({resolver_uses_location: true})], "n", {...config, enabled: false}).resolver).toBe(false);
  });

  it("does not warn when another exit of the node keeps the location, the partner lacks it, or the exit is already off", () => {
    expect(removalImpact([row({enabled_configs: 2})], "n", config).empties).toBe(false);
    expect(removalImpact([row({pair_peer_has: false})], "n", config).empties).toBe(false);
    expect(removalImpact([row({})], "n", {...config, enabled: false}).empties).toBe(false);
  });

  it("says nothing while the rows are not loaded or do not name the location", () => {
    expect(removalImpact(undefined, "n", config)).toEqual({empties: false, resolver: false, profiles: 0});
    expect(removalImpact([row({})], "other", config).empties).toBe(false);
    expect(removalImpact([row({})], "n", {...config, location: {...config.location, id: "M"}}).empties).toBe(false);
  });
});

// Mutant: one flag of the answer hides the other, or the resolver's is dropped.
describe("what a change says it took", () => {
  it("names each thing the answer flags", () => {
    expect(takenNotices({location_removed: false, resolver_uses_location: false})).toEqual([]);
    expect(takenNotices({location_removed: true, resolver_uses_location: false})).toEqual(["locationRemoved"]);
    expect(takenNotices({location_removed: false, resolver_uses_location: true})).toEqual(["resolverUsesLocation"]);
    expect(takenNotices({location_removed: true, resolver_uses_location: true})).toEqual(["locationRemoved", "resolverUsesLocation"]);
  });
});

describe("a long save", () => {
  const cfg1 = (n: number, size = 10) => ({tag: `t${n}`, fragment: "x".repeat(size)});

  it("splits at 64 configs and keeps the order", () => {
    const all = Array.from({length: 150}, (_, i) => cfg1(i));
    const batches = batchConfigs(all, 64, 48 * 1024);
    expect(batches.map((b) => b.length)).toEqual([64, 64, 22]);
    expect(batches.flat()).toEqual(all);
  });

  it("splits at the byte bound when the fragments are long", () => {
    const all = Array.from({length: 10}, (_, i) => cfg1(i, 10_000));
    const batches = batchConfigs(all, 64, 48 * 1024);
    expect(batches.length).toBeGreaterThan(1);
    for (const b of batches) expect(new TextEncoder().encode(JSON.stringify(b)).length).toBeLessThanOrEqual(48 * 1024 + 64);
    expect(batches.flat()).toEqual(all);
  });

  it("sends one config that alone passes the bound by itself, and nothing for nothing", () => {
    expect(batchConfigs([cfg1(1, 60_000), cfg1(2)], 64, 48 * 1024).map((b) => b.length)).toEqual([1, 1]);
    expect(batchConfigs([], 64, 48 * 1024)).toEqual([]);
  });
});

describe("the paste", () => {
  it("is counted in the bytes of the body, where a quote or a letter of Persian takes more than one", () => {
    const plain = pasteBodyBytes("n", "a".repeat(100));
    expect(pasteBodyBytes("n", '"'.repeat(100))).toBe(plain + 100);
    expect(pasteBodyBytes("n", "ب".repeat(100))).toBe(plain + 100);
  });
});

describe("the probe addresses", () => {
  it("the scheme is written in lower case before it is sent, which is all the schema takes", () => {
    expect(normalizeProbe("  HTTP://probe.example.org/204 ")).toBe("http://probe.example.org/204");
    expect(normalizeProbe("")).toBe("");
    expect(probeFormProblem("HTTP://probe.example.org/204", "")).toBeUndefined();
    expect(probeFormProblem("https://probe.example.org/204", "")).toBe("first-invalid");
  });
});

// The API refuses a control or format character in a city, a label or an address with a bare 400, and a name pasted from a chat carries a direction mark.
describe("what a paste carries that nobody sees", () => {
  it("is dropped from the city and the label of a location before they are sent and counted", () => {
    expect(locationKeyOf({country: "de", city: "\u200fFrank\u200efurt ", label: ""})).toEqual({country_code: "DE", city: "Frankfurt"});
    expect(locationKeyOf({country: "", city: "", label: "\u200f Lab\u200e"})).toEqual({label: "Lab"});
    expect(locationDraftError({country: "", city: "", label: "\u200f\u200e"})).toBe("label");
    expect(locationDraftError({country: "de", city: "x\u200f".repeat(64), label: ""})).toBeUndefined();
  });

  it("is dropped from a probe address, which is then judged as it will be sent", () => {
    expect(normalizeProbe("\u200ehttp://probe.example.org/204\u200f")).toBe("http://probe.example.org/204");
    expect(probeFormProblem("http://probe.example.org/204", "http://probe.example.org/2\u200e05")).toBeUndefined();
    expect(probeFormProblem("http://probe.example.org/204", "\u200ehttp://probe.example.org/204")).toBe("second-same");
  });
});

// The status chip of a node card on the Xray page. Fails if a state loses its colour, its own message, or if the time of a stop shows on
// a state that is not stopped.
describe("the state of a node's Xray core", () => {
  const states = ["running", "stopped", "not_installed", "unknown"] as const;

  it("has one look for each state of the API, with its own colour and its own messages", () => {
    expect(Object.keys(CORE_LOOK).sort()).toEqual([...states].sort());
    expect(CORE_LOOK.running.color).toBe("success");
    expect(CORE_LOOK.stopped.color).toBe("danger");
    expect(CORE_LOOK.not_installed.color).toBe("default");
    expect(CORE_LOOK.unknown.color).toBe("warning");
    expect(new Set(states.map((s) => CORE_LOOK[s].key)).size).toBe(4);
    expect(new Set(states.map((s) => CORE_LOOK[s].icon)).size).toBe(4);
  });

  it("names the message keys of the state and passes the time of a stop only for stopped", () => {
    const at = "2026-12-16T08:30:00Z";
    expect(coreView({core: "running"})).toEqual({color: "success", icon: "check", label: "running.label", text: "running.text", since: undefined});
    expect(coreView({core: "stopped", core_since: at})).toMatchObject({color: "danger", label: "stopped.label", text: "stopped.text", since: at});
    expect(coreView({core: "not_installed"})).toMatchObject({color: "default", label: "notInstalled.label", text: "notInstalled.text", since: undefined});
    expect(coreView({core: "unknown"})).toMatchObject({color: "warning", label: "unknown.label", text: "unknown.text", since: undefined});
    // A time on any other state is ignored: the line of that state does not name it.
    expect(coreView({core: "running", core_since: at}).since).toBeUndefined();
    expect(coreView({core: "unknown", core_since: at}).since).toBeUndefined();
  });

  it("falls back to the text without a time when a stopped row has none", () => {
    expect(coreView({core: "stopped"})).toMatchObject({label: "stopped.label", text: "stopped.textNoSince", since: undefined});
  });

  // One text for each reason of a stopped core (core_reason): the crash and the firewall guard have different causes and different cures, so
  // neither may print the other's line. Fails if a reason loses its key, if the time and the reason are mixed up, or if a reason on a state
  // that is not stopped changes its text.
  it("names the text of the reason of a stopped core, with and without a time", () => {
    const at = "2026-12-16T08:30:00Z";
    expect(coreView({core: "stopped", core_reason: "crashed", core_since: at})).toMatchObject({color: "danger", label: "stopped.label", text: "stopped.crashed.text", since: at});
    expect(coreView({core: "stopped", core_reason: "crashed"})).toMatchObject({text: "stopped.crashed.textNoSince", since: undefined});
    expect(coreView({core: "stopped", core_reason: "guard_off", core_since: at})).toMatchObject({color: "danger", label: "stopped.label", text: "stopped.guardOff.text", since: at});
    expect(coreView({core: "stopped", core_reason: "guard_off"})).toMatchObject({text: "stopped.guardOff.textNoSince", since: undefined});
    // A reason on a state that is not stopped is ignored.
    expect(coreView({core: "running", core_reason: "guard_off"}).text).toBe("running.text");
    expect(coreView({core: "unknown", core_reason: "crashed"}).text).toBe("unknown.text");
    expect(coreView({core: "not_installed", core_reason: "crashed"}).text).toBe("notInstalled.text");
  });
});
