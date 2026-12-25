import {describe, expect, it} from "vitest";
import type {ReactElement} from "react";
import {Logo} from "../src/generated/brand/Logo.tsx";
import {registry} from "../src/generated/registry.ts";
import {Icon} from "../src/Icon.tsx";
import {general} from "../src/hugeicons.ts";
import {SubIcon, hasSubIcon} from "../src/SubIcon.tsx";
import {findLogo, type LogoTables} from "../src/logoLookup.ts";
import {loadLogos, logoTables, subscribeLogos} from "../src/logoStore.ts";
import {monogramLetter} from "../src/monogram.ts";
import {LOGO_PATHS, SERVICE_LOGOS} from "../src/logoTable.generated.ts";
import {LogoTile} from "../src/ServiceLogo.tsx";

// forwardRef components are plain objects with a render function, so they can be
// called without a DOM. That is enough to check the props they hand to <svg>.
type Rendered = ReactElement<Record<string, unknown>>;
const renderRef = (c: unknown, props: Record<string, unknown>): Rendered =>
  (c as {render: (p: unknown, r: unknown) => Rendered}).render(props, null);

describe("generated icons", () => {
  const all = Object.entries(registry).flatMap(([group, set]) => Object.entries(set).map(([name, c]) => ({group, name, c})));

  it("registers one component per file", () => {
    expect(all).toHaveLength(71);
  });

  it("is decorative by default and named on request", () => {
    for (const {c} of all) {
      const hidden = renderRef(c, {});
      expect(hidden.type).toBe("svg");
      expect(hidden.props["aria-hidden"]).toBe(true);
      expect(hidden.props.role).toBeUndefined();
      const named = renderRef(c, {"aria-label": "Malware"});
      expect(named.props["aria-hidden"]).toBeUndefined();
      expect(named.props.role).toBe("img");
    }
  });

  it("draws on the 24 grid with a 1.5 round stroke in currentColor, 1em square", () => {
    for (const {c} of all) {
      const p = renderRef(c, {}).props;
      expect(p).toMatchObject({viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.5, strokeLinecap: "round", strokeLinejoin: "round", width: "1em", height: "1em"});
    }
  });

  it("lets a caller override size and class", () => {
    const p = renderRef(registry.filters.malware, {className: "size-6", width: 40}).props;
    expect(p.className).toBe("size-6");
    expect(p.width).toBe(40);
  });
});

describe("Logo", () => {
  it("keeps the brand colour and viewBox", () => {
    const p = renderRef(Logo, {}).props;
    expect(p.viewBox).toBe("0 0 1024 1024");
    expect(JSON.stringify(p.children)).toContain("#04B5FB");
  });
});

describe("SubIcon", () => {
  it("renders a known slug and nothing for an unknown one", () => {
    expect(SubIcon({group: "filters", name: "malware"})).not.toBeNull();
    // @ts-expect-error an unknown slug is a type error, and still harmless at run time
    expect(SubIcon({group: "filters", name: "not-a-filter"})).toBeNull();
    expect(hasSubIcon("filters", "malware")).toBe(true);
    expect(hasSubIcon("filters", "constructor")).toBe(false);
    expect(hasSubIcon("services", "adult")).toBe(false);
  });

  it("passes the label through as the accessible name", () => {
    const el = SubIcon({group: "rules", name: "folder", label: "Folder"}) as ReactElement<Record<string, unknown>>;
    expect(el.props["aria-label"]).toBe("Folder");
  });
});

describe("Icon (Hugeicons allowlist)", () => {
  it("covers every name the spec lists for P1, the eight that the P2 and P3 screens added and the five of the P4 admin sidebar, and the inbox of the unblock requests", () => {
    const names = "bell menu search plus more chevron close check help info warning error profiles endpoints analytics statistics activityLog domainTest preferences account api logout sun moon system copy edit trash download key shield phone language users invite sms settings audit filters services rules profileOptions lock unlock upload calendar globe link qr move overview nodes pair domain runbook inbox".split(" ");
    expect(Object.keys(general).sort()).toEqual([...names].sort());
    for (const n of names) expect(Array.isArray((general as Record<string, unknown>)[n]), n).toBe(true);
  });

  it("is decorative unless labelled, and flips only when asked", () => {
    const plain = Icon({name: "bell"}).props as Record<string, unknown>;
    expect(plain["aria-hidden"]).toBe(true);
    expect(plain.role).toBeUndefined();
    expect(plain.className).toBeUndefined();
    expect(plain).toMatchObject({size: "1em", color: "currentColor", strokeWidth: 1.5});
    const named = Icon({name: "chevron", label: "Next", flip: true, className: "size-4"}).props as Record<string, unknown>;
    expect(named.role).toBe("img");
    expect(named["aria-label"]).toBe("Next");
    expect(named["aria-hidden"]).toBeUndefined();
    expect(named.className).toBe("rtl:rotate-180 size-4");
  });
});

describe("monogram", () => {
  it("takes the first grapheme", () => {
    expect(monogramLetter("apple")).toBe("A");
    expect(monogramLetter("  spotify")).toBe("S");
    expect(monogramLetter("دیجی‌کالا")).toBe("د");
    expect(monogramLetter("😀 fun")).toBe("😀");
    expect(monogramLetter("ßeta")).toBe("ß");
    expect(monogramLetter("")).toBe("?");
    expect(monogramLetter("   ")).toBe("?");
  });
});

const TABLES: LogoTables = {LOGO_PATHS, SERVICE_LOGOS};

describe("logo lookup", () => {
  // Catches: the table no longer consulted (every logo a letter), and a service id and its icon slug taken for the same thing.
  it("gives a service the icon the reviewed table names for its id", () => {
    expect(findLogo(TABLES, "telegram", undefined)).toBe(LOGO_PATHS.get("telegram"));
    expect(findLogo(TABLES, "x-twitter", null)).toBe(LOGO_PATHS.get("x"));
    expect(findLogo(TABLES, "apple-music", "")).toBe(LOGO_PATHS.get("applemusic"));
  });

  // Catches: the catalogue's own choice (an admin's) overridden by the table, and an unknown choice blanking a mapped service.
  it("takes the service's own logo first, and the table's when that one is not in the set", () => {
    expect(findLogo(TABLES, "telegram", "spotify")).toBe(LOGO_PATHS.get("spotify"));
    expect(findLogo(TABLES, "telegram", "not-in-the-set")).toBe(LOGO_PATHS.get("telegram"));
    expect(findLogo(TABLES, "our-own-service", "spotify")).toBe(LOGO_PATHS.get("spotify"));
  });

  // Catches: a fallback by name or by slug-as-icon (axios is the HTTP library's mark), and a plain object in place of the Map.
  it("gives an unknown id no logo, also one that is an icon's own slug, a URL, a path or an Object property", () => {
    for (const bad of ["not-a-service", "axios", "vox", "applemusic", "https://evil.test/x", "../x", "", "constructor", "__proto__", "toString"]) {
      expect(findLogo(TABLES, bad, undefined), bad).toBeUndefined();
    }
    for (const bad of ["constructor", "__proto__", "https://evil.test/x"]) expect(findLogo(TABLES, "not-a-service", bad), bad).toBeUndefined();
  });
});

describe("logo table loading", () => {
  // Catches: a failed load kept forever (every logo a letter until a reload), and listeners not told when the table arrives.
  it("keeps the letters when the table cannot be loaded, tries again, and tells the mounted logos when it arrives", async () => {
    await loadLogos(() => Promise.reject(new Error("offline")));
    expect(logoTables()).toBeNull();
    let told = 0;
    // The first load is asked for here, before subscribeLogos would start the real one.
    const loading = loadLogos(() => Promise.resolve(TABLES));
    const stop = subscribeLogos(() => told++);
    await loading;
    expect(told).toBe(1);
    expect(logoTables()).toBe(TABLES);
    stop();
  });
});

describe("LogoTile", () => {
  type Node = ReactElement<{className?: string; children?: unknown; d?: string; fill?: string; viewBox?: string; "aria-hidden"?: string}>;
  const draw = (path: string | undefined, name = "Telegram") => LogoTile({path, name}) as Node;

  it("draws the path inline in the text colour, hidden from a screen reader, and loads nothing", () => {
    const el = draw(LOGO_PATHS.get("telegram"));
    expect(el.props["aria-hidden"]).toBe("true");
    const svg = el.props.children as Node;
    expect(svg.type).toBe("svg");
    expect(svg.props).toMatchObject({viewBox: "0 0 24 24", fill: "currentColor"});
    const path = svg.props.children as Node;
    expect(path.type).toBe("path");
    expect(path.props.d).toBe(LOGO_PATHS.get("telegram"));
    // No <img>, no href and no url(): nothing a browser could fetch.
    expect(JSON.stringify(el)).not.toMatch(/img|href|url\(|http/i);
  });

  // Catches: a letter tile of another size than a logo tile, which would move the row when the table arrives.
  it("falls back to the first letter in a tile of the same box", () => {
    const letter = draw(undefined, "spotify");
    expect(letter.props.children).toBe("S");
    expect(letter.props["aria-hidden"]).toBe("true");
    expect(letter.props.className).toBe(`${draw("M0 0h1v1z").props.className} text-sm font-medium`);
  });
});
