import {ApiError} from "@ctrlz/api-client/errors.ts";
import {describe, expect, it} from "vitest";

import {
  behindCount,
  buildServiceCreate,
  cleanPattern,
  domainRefusedReason,
  emptyDraft,
  gateLook,
  isBlankName,
  isLongName,
  NAME_MAX,
  isIranianTld,
  isPersonOnly,
  localName,
  nodeLag,
  parseLines,
  parseRegions,
  serviceDialogValue,
  serviceOfDialog,
  sortReasons,
  sourceBadges,
  tabOf,
  type ServiceDraft,
} from "./catalogParts.ts";

describe("tabs", () => {
  it("opens the tab the address names, and the status for anything else", () => {
    expect(tabOf("geoip")).toBe("geoip");
    expect(tabOf("changes")).toBe("changes");
    for (const bad of [null, "", "nothing", "STATUS", "__proto__"]) expect(tabOf(bad)).toBe("status");
  });
});

describe("source badges", () => {
  it("adds near its limit only to a source that is on", () => {
    expect(sourceBadges({state: "ok", near_limit: true, enabled: true})).toEqual(["ok", "near_limit"]);
    expect(sourceBadges({state: "ok", near_limit: false, enabled: true})).toEqual(["ok"]);
    expect(sourceBadges({state: "off", near_limit: true, enabled: false})).toEqual(["off"]);
    expect(sourceBadges({state: "held", near_limit: true, enabled: true})).toEqual(["held", "near_limit"]);
  });
});

describe("hold reasons", () => {
  it("puts what breaks the data before the licence, and leaves the input alone", () => {
    const input = ["licence", "size", "base", "churn"] as const;
    expect(sortReasons(input)).toEqual(["base", "size", "churn", "licence"]);
    expect(input).toEqual(["licence", "size", "base", "churn"]);
  });
});

describe("names", () => {
  it("reads the name of the locale and falls back to the other when it is empty", () => {
    expect(localName({fa: "نمونه", en: "Sample"}, "fa")).toBe("نمونه");
    expect(localName({fa: "نمونه", en: "Sample"}, "en")).toBe("Sample");
    expect(localName({fa: " ", en: "Sample"}, "fa")).toBe("Sample");
    expect(localName({fa: "نمونه", en: ""}, "en")).toBe("نمونه");
  });
});

describe("nodes behind", () => {
  it("is behind only when it reported an older version, and none when it reported nothing", () => {
    expect(nodeLag({catalog_version: 10}, 11)).toBe("behind");
    expect(nodeLag({catalog_version: 11}, 11)).toBe("current");
    expect(nodeLag({catalog_version: 12}, 11)).toBe("current");
    expect(nodeLag({catalog_version: null}, 11)).toBe("none");
    expect(nodeLag({}, 11)).toBe("none");
    expect(nodeLag({catalog_version: 5}, null)).toBe("current");
  });
  it("counts the nodes that are behind, not the silent ones", () => {
    const nodes = [
      {id: "a", name: "a", catalog_version: 9},
      {id: "b", name: "b", catalog_version: 10},
      {id: "c", name: "c", catalog_version: null},
      {id: "d", name: "d"},
    ];
    expect(behindCount({nodes, current: {version: 10} as never})).toBe(1);
    expect(behindCount({nodes, current: null})).toBe(0);
  });
});

describe("restore", () => {
  it("knows the three sources only a person may take back", () => {
    for (const s of ["base", "bootmortis", "geosite/category-ir"]) expect(isPersonOnly(s), s).toBe(true);
    for (const s of ["hagezi/pro", "geosite", "dbip", "base2"]) expect(isPersonOnly(s), s).toBe(false);
  });
});

describe("gate lines", () => {
  it("says a failed R line stops a release and any other failed line is a note", () => {
    expect(gateLook({required: true, passed: true})).toBe("pass");
    expect(gateLook({required: false, passed: true})).toBe("pass");
    expect(gateLook({required: true, passed: false})).toBe("fail_stops");
    expect(gateLook({required: false, passed: false})).toBe("fail");
  });
});

describe("refused domains", () => {
  const refused = (code: string) => new ApiError(422, "domain_refused", undefined, undefined, [{name: "pattern", code}]);
  it("reads the reason from the first field, and only a reason it has words for", () => {
    expect(domainRefusedReason(refused("denylist"))).toBe("denylist");
    expect(domainRefusedReason(refused("limit"))).toBe("limit");
    expect(domainRefusedReason(refused("something_new"))).toBeNull();
    expect(domainRefusedReason(new ApiError(422, "domain_refused"))).toBeNull();
    expect(domainRefusedReason(new ApiError(422, "iranian_name", undefined, undefined, [{name: "pattern", code: "denylist"}]))).toBeNull();
    expect(domainRefusedReason(new Error("domain_refused"))).toBeNull();
  });
});

describe("patterns", () => {
  it("cleans what an admin types", () => {
    expect(cleanPattern("  Example.COM. ")).toBe("example.com");
    expect(cleanPattern("*.example.com")).toBe("example.com");
    expect(cleanPattern(".example.com")).toBe("example.com");
  });
  // A mark or half-space pasted into a name would pass the trim and fail the route, so the pattern is cleaned of them first.
  it("drops invisible characters from a pattern, an unseen one inside a name included", () => {
    expect(cleanPattern("\u200fexample\u200c.com\u200e ")).toBe("example.com");
    expect(parseLines("a.example.com\u200b\n\u202eb.example.com")).toEqual(["a.example.com", "b.example.com"]);
  });
  it("sends a service name without invisible characters and keeps the half-space of a Persian word", () => {
    const r = buildServiceCreate({...emptyDraft(), slug: "s\u200bone", category: "tools", name_en: "\u200fNew\u200e One\n", name_fa: "\u200fمی\u200cخواهید ", domains: "one.example.com", logo: " \u200blogo "});
    expect(r.ok ? [r.body.slug, r.body.name_en, r.body.name_fa, r.body.logo] : r).toEqual(["sone", "New One", "می\u200cخواهید", "logo"]);
  });
  it("calls a name made only of invisible characters blank, as the request would", () => {
    expect(isBlankName("\u200f")).toBe(true);
    expect(isBlankName(" \u200e\u200c ")).toBe(true);
    expect(isBlankName("\u200fOne")).toBe(false);
  });
  // The add form and the edit form judge the length the same way, and the input stops at the same number.
  it("calls a name over NAME_MAX long after cleaning, and the create check agrees", () => {
    expect(isLongName("a".repeat(NAME_MAX))).toBe(false);
    expect(isLongName("a".repeat(NAME_MAX) + "​")).toBe(false);
    expect(isLongName("a".repeat(NAME_MAX + 1))).toBe(true);
    const r = buildServiceCreate({...emptyDraft(), slug: "one", category: "tools", name_en: "a".repeat(NAME_MAX + 1), name_fa: "می", domains: "one.example.com"});
    expect(r.ok).toBe(false);
  });
  it("splits lines and commas, drops blanks and repeats, and keeps the first order", () => {
    expect(parseLines("a.example.com\n\n B.example.com ,a.example.com,*.c.example.com")).toEqual(["a.example.com", "b.example.com", "c.example.com"]);
    expect(parseLines("   ")).toEqual([]);
  });
  it("knows the Iranian suffixes in both spellings, and not a name that only ends like one", () => {
    expect(isIranianTld("bank.example.ir")).toBe(true);
    expect(isIranianTld("بانک.ایران")).toBe(true);
    expect(isIranianTld("a.xn--mgba3a4f16a")).toBe(true);
    expect(isIranianTld("example.com")).toBe(false);
    expect(isIranianTld("notir")).toBe(false);
    expect(isIranianTld("example.ir.com")).toBe(false);
  });
  it("reads country codes in any case and drops repeats", () => {
    expect(parseRegions("ir, de  IR")).toEqual(["IR", "DE"]);
    expect(parseRegions("")).toEqual([]);
  });
});

describe("service dialog value", () => {
  it("round-trips a slug and opens nothing for a value that is not one", () => {
    expect(serviceOfDialog(serviceDialogValue("example-music"))).toBe("example-music");
    for (const bad of [null, "", "service.", "service.Bad_Slug", "service.a b", "addService", "service.-x", `service.${"a".repeat(49)}`]) expect(serviceOfDialog(bad), String(bad)).toBeNull();
  });
});

describe("a new service", () => {
  const good: ServiceDraft = {...emptyDraft(), slug: "new-one", category: "tools", name_en: "New One", name_fa: "نو", domains: "new-one.example.com", regions: "ir"};
  it("builds the body with trimmed fields, kind domain, and no regions field when none (the route takes a list and not null)", () => {
    const r = buildServiceCreate(good);
    expect(r).toEqual({ok: true, body: {slug: "new-one", category: "tools", name_en: "New One", name_fa: "نو", domains: [{pattern: "new-one.example.com", kind: "domain"}], iranian: false, risk: false, allowed_regions: ["IR"]}});
    const none = buildServiceCreate({...good, regions: " "});
    expect(none.ok && "allowed_regions" in none.body).toBe(false);
    const logo = buildServiceCreate({...good, logo: "example-music"});
    expect(logo.ok && logo.body.logo).toBe("example-music");
    expect(buildServiceCreate(good).ok && "logo" in (buildServiceCreate(good) as {body: object}).body).toBe(false);
  });
  const errorsOf = (over: Partial<ServiceDraft>) => {
    const r = buildServiceCreate({...good, ...over});
    return r.ok ? null : r.errors;
  };
  it("refuses a slug with a capital, an underscore, a double hyphen or too many characters", () => {
    for (const slug of ["", "New", "a_b", "a--b", "-a", "a-", "a b"]) expect(errorsOf({slug})?.slug, slug).toBe("slug");
    expect(errorsOf({slug: "a".repeat(49)})?.slug).toBe("slug_long");
    expect(errorsOf({slug: "a".repeat(48)})).toBeNull();
  });
  it("needs a Persian letter in the Persian name and a name in English", () => {
    expect(errorsOf({name_fa: "Only Latin"})?.name_fa).toBe("name_fa");
    expect(errorsOf({name_fa: ""})?.name_fa).toBe("name_fa");
    expect(errorsOf({name_en: " "})?.name_en).toBe("name_en");
    expect(errorsOf({category: ""})?.category).toBe("category");
  });
  it("needs one domain and at most 14, each with two labels at least", () => {
    expect(errorsOf({domains: ""})?.domains).toBe("domains");
    expect(errorsOf({domains: "com"})?.domains).toBe("domain_invalid");
    expect(errorsOf({domains: "a.example.com\nbad name"})?.domains).toBe("domain_invalid");
    const many = Array.from({length: 15}, (_, i) => `d${i}.example.com`).join("\n");
    expect(errorsOf({domains: many})?.domains).toBe("domains_many");
    expect(errorsOf({domains: many.split("\n").slice(0, 14).join("\n")})).toBeNull();
  });
  it("refuses a country code that is not two letters", () => {
    expect(errorsOf({regions: "IRN"})?.regions).toBe("regions");
    expect(errorsOf({regions: "I1"})?.regions).toBe("regions");
  });
  it("reports every field that is wrong at once", () => {
    const r = buildServiceCreate(emptyDraft());
    expect(r.ok).toBe(false);
    expect(r.ok ? [] : Object.keys(r.errors).sort()).toEqual(["category", "domains", "name_en", "name_fa", "slug"]);
  });
});
