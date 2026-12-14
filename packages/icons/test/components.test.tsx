import {describe, expect, it} from "vitest";
import type {ReactElement} from "react";
import {Logo} from "../src/generated/brand/Logo.tsx";
import {registry} from "../src/generated/registry.ts";
import {Icon} from "../src/Icon.tsx";
import {general} from "../src/hugeicons.ts";
import {SubIcon, hasSubIcon} from "../src/SubIcon.tsx";
import {hasLogo, logoPath, monogramLetter} from "../src/monogram.ts";
import {LOGO_PATHS} from "../src/logoTable.generated.ts";
import {ServiceLogo} from "../src/ServiceLogo.tsx";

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

describe("monogram and logo lookup", () => {
  it("takes the first grapheme", () => {
    expect(monogramLetter("apple")).toBe("A");
    expect(monogramLetter("  spotify")).toBe("S");
    expect(monogramLetter("دیجی‌کالا")).toBe("د");
    expect(monogramLetter("😀 fun")).toBe("😀");
    expect(monogramLetter("ßeta")).toBe("ß");
    expect(monogramLetter("")).toBe("?");
    expect(monogramLetter("   ")).toBe("?");
  });

  it("finds a logo only by a slug of the table, never by a name that is a URL, a path or an Object property", () => {
    expect(hasLogo("dotnet")).toBe(true);
    expect(logoPath("dotnet")).toBe(LOGO_PATHS.get("dotnet"));
    for (const bad of ["apple-not-in-set", "https://evil.test/x", "../x", "", "constructor", "__proto__", "toString", null, undefined]) {
      expect(hasLogo(bad)).toBe(false);
      expect(logoPath(bad)).toBeUndefined();
    }
  });
});

describe("ServiceLogo", () => {
  // ServiceLogo is a plain function component with no hooks, so it can be called without a DOM.
  type Node = ReactElement<{className?: string; children?: unknown; d?: string; fill?: string; viewBox?: string; "aria-hidden"?: string}>;
  const draw = (logo: string | undefined, name = "Dotnet") => ServiceLogo({logo, name}) as Node;
  const svgOf = (el: Node) => el.props.children as Node;

  it("draws the path inline in the text colour, so it follows the theme, and loads nothing", () => {
    const el = draw("dotnet");
    expect(el.props["aria-hidden"]).toBe("true");
    const svg = svgOf(el);
    expect(svg.type).toBe("svg");
    expect(svg.props).toMatchObject({viewBox: "0 0 24 24", fill: "currentColor"});
    const path = svg.props.children as Node;
    expect(path.type).toBe("path");
    expect(path.props.d).toBe(LOGO_PATHS.get("dotnet"));
    // No <img>, no href and no url(): nothing a browser could fetch.
    expect(JSON.stringify(el)).not.toMatch(/img|href|url\(|http/i);
  });

  it("falls back to the first letter when the service has no logo", () => {
    for (const logo of [undefined, "", "not-in-the-set"]) {
      const el = draw(logo, "spotify");
      expect(el.props.children).toBe("S");
      expect(el.props.className).toContain("text-sm");
    }
  });
});
