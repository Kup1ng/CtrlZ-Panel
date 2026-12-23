import {execFileSync} from "node:child_process";
import {existsSync, readFileSync, readdirSync} from "node:fs";
import {dirname, join} from "node:path";
import {gzipSync} from "node:zlib";
import {fileURLToPath} from "node:url";
import {describe, expect, it} from "vitest";
import {METHOD, parseProvenance, validateIconSvg} from "../scripts/lib.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const svgs = (group) => readdirSync(join(root, "svg", group)).filter((f) => f.endsWith(".svg")).map((f) => f.slice(0, -4)).sort();

// Plan.md, Filters: the 20 native categories. The slugs are ours until the catalogue fixes them (P2).
const FILTERS = [
  "ads-trackers", "adult", "ai", "clickbait", "crypto", "dating", "drugs", "dynamic-dns", "file-hosting", "gambling",
  "games", "government", "iot-telemetry", "malware", "new-domains", "phishing", "social", "torrents", "url-shorteners", "vpn-dns",
];
// Plan.md, Services: the 12 categories.
const SERVICES = ["audio", "career", "finance", "gaming", "hosting", "news", "recreation", "shop", "social", "tools", "vendors", "video"];

describe("the set", () => {
  it("has all twenty native filters", () => {
    expect(svgs("filters")).toEqual([...FILTERS].sort());
  });

  it("has all twelve service categories", () => {
    expect(svgs("services")).toEqual([...SERVICES].sort());
  });

  it("has the generic device icons of the Endpoint types (p3 2.3: never a vendor logo) and one for a slug with no icon", () => {
    expect(svgs("devices")).toEqual(["browser", "computer", "device", "network", "phone", "router", "server", "tablet", "tv"]);
  });

  it("has the rule icons the lab and the Rules page need", () => {
    expect(svgs("rules")).toEqual(
      ["action-block", "action-bypass", "action-redirect", "expiry", "folder", "folder-magic", "geo-destination", "geo-source"].sort(),
    );
  });

  it("has the two protocol icons of the Activity Log row (p5 8.7): a closed lock for an encrypted transport, an open one for the plain ones", () => {
    expect(svgs("protocols")).toEqual(["encrypted", "plain"]);
  });

  it("has the icons of the Profile Options rows (P2 9.7)", () => {
    expect(svgs("options")).toEqual(
      ["block-response", "cname", "default-rule", "disable", "dns64", "dnssec", "ecs", "exfiltration", "rebind", "restricted-youtube", "safe-search", "ttl"].sort(),
    );
  });

  it("passes the validator, file by file", () => {
    for (const group of ["filters", "services", "rules", "options", "devices", "setup", "protocols"]) {
      for (const name of svgs(group)) {
        const errors = validateIconSvg(readFileSync(join(root, "svg", group, `${name}.svg`), "utf8"));
        expect({file: `${group}/${name}`, errors}).toEqual({file: `${group}/${name}`, errors: []});
      }
    }
  });

  it("has a provenance row for every file and no row without a file (T-476)", () => {
    const rows = parseProvenance(readFileSync(join(root, "PROVENANCE.md"), "utf8"));
    const files = ["filters", "services", "rules", "options", "devices", "setup", "protocols"].flatMap((g) => svgs(g).map((n) => `svg/${g}/${n}.svg`));
    for (const f of files) expect(rows.get(f)?.method, f).toBe(METHOD.svg);
    expect([...rows.keys()].filter((k) => k.startsWith("svg/")).sort()).toEqual(files.sort());
    expect(rows.get("brand/Logo.svg")?.method).toBe(METHOD.brand);
  });

  it("keeps the generated files current", () => {
    // Throws with the build's own message when something is stale.
    execFileSync(process.execPath, [join(root, "scripts", "build.mjs"), "--check"], {stdio: "pipe"});
  });

  it("ships the brand files (spec 7.4)", () => {
    expect(existsSync(join(root, "brand", "Logo.svg"))).toBe(true);
    expect(existsSync(join(root, "brand", "Logo.png"))).toBe(true);
  });

  // Catches: a pair added without its drawing, a drawing bundled for no service, a licence that forbids this use taken anyway, and a
  // generated file changed by hand.
  it("ships one drawing for each icon the reviewed table uses, with a line of provenance and an allowed licence (spec p6-catalog 8.8)", async () => {
    const manifest = JSON.parse(readFileSync(join(root, "logos", "manifest.json"), "utf8"));
    const table = JSON.parse(readFileSync(join(root, "logos", "services.json"), "utf8"));
    const {LOGO_PATHS} = await import("../src/logoTable.generated.ts");
    const used = [...new Set(table.map.map(([, icon]) => icon))].sort();
    expect(used.length).toBeGreaterThan(0);
    expect(manifest.map((e) => e.slug)).toEqual(used);
    expect([...LOGO_PATHS.keys()]).toEqual(used);
    expect(readdirSync(join(root, "logos")).filter((f) => f.endsWith(".svg")).sort()).toEqual(used.map((s) => `${s}.svg`).sort());
    for (const e of manifest) {
      expect(e.licence, e.slug).not.toMatch(/GPL|MPL|-(NC|ND|SA)\b/);
      const text = readFileSync(join(root, "logos", `${e.slug}.svg`), "utf8");
      expect(Buffer.byteLength(text)).toBeLessThanOrEqual(16 * 1024);
      expect(text).toMatch(/^<svg [^>]*><path d="[^"]*"\/><\/svg>\n$/);
      expect(text.match(/<path/g)).toHaveLength(1);
      expect(text).toContain(`d="${LOGO_PATHS.get(e.slug)}"`);
    }
  });

  // Catches: a service listed twice (the later line would win silently), a pasted line that gives two companies one mark, a refused near
  // match mapped again, and a generated map that differs from the reviewed one.
  it("maps each service once, shares a mark only where 'shared' says so, and never maps a refused pair", async () => {
    const table = JSON.parse(readFileSync(join(root, "logos", "services.json"), "utf8"));
    const {SERVICE_LOGOS} = await import("../src/logoTable.generated.ts");
    const services = table.map.map(([service]) => service);
    expect(new Set(services).size).toBe(services.length);
    expect(Object.fromEntries(SERVICE_LOGOS)).toEqual(Object.fromEntries(table.map));
    const uses = new Map();
    for (const [, icon] of table.map) uses.set(icon, (uses.get(icon) ?? 0) + 1);
    expect([...uses].filter(([, n]) => n > 1).map(([icon]) => icon).sort()).toEqual([...table.shared].sort());
    for (const [service, icon, why] of table.refused) {
      expect(why, service).toBeTruthy();
      expect(SERVICE_LOGOS.get(service), service).not.toBe(icon);
    }
  });

  it("keeps the logo files current", () => {
    execFileSync(process.execPath, [join(root, "scripts", "logos.mjs"), "--check"], {stdio: "pipe"});
  });

  // The table is the largest module here. It may reach a page only through the import() of logoStore.ts, so that no first load carries it.
  // Catches: a static import of it anywhere in the web code, and growth of the chunk past what was measured (160 KB gzip).
  it("keeps the logo table out of every first load, and bounded", () => {
    const web = join(root, "..", "..");
    const scan = (dir) =>
      readdirSync(dir, {withFileTypes: true}).flatMap((e) => {
        const p = join(dir, e.name);
        if (e.isDirectory()) return ["node_modules", ".next", "test", "e2e"].includes(e.name) ? [] : scan(p);
        return /\.(tsx?|mjs)$/.test(e.name) && !/\.test\./.test(e.name) ? [p] : [];
      });
    const sources = ["apps", "packages"].flatMap((d) => scan(join(web, d)));
    const importers = sources.filter((f) => /(from\s+|import\s*\(?\s*)["'][^"']*logoTable\.generated/.test(readFileSync(f, "utf8")));
    expect(importers.map((f) => f.slice(web.length + 1).replaceAll("\\", "/"))).toEqual(["packages/icons/src/logoStore.ts"]);
    expect(readFileSync(join(root, "src", "logoStore.ts"), "utf8")).toMatch(/import\("\.\/logoTable\.generated\.ts"\)/);
    expect(readFileSync(join(root, "src", "logoStore.ts"), "utf8")).not.toMatch(/from\s+"\.\/logoTable/);
    expect(gzipSync(readFileSync(join(root, "src", "logoTable.generated.ts"))).length).toBeLessThan(200 * 1024);
  });

  it("holds no remote URL anywhere in the sources or generated files", () => {
    const scan = (dir) =>
      readdirSync(dir, {withFileTypes: true}).flatMap((e) => {
        const p = join(dir, e.name);
        if (e.isDirectory()) return e.name === "node_modules" ? [] : scan(p);
        return /\.(svg|tsx|ts)$/.test(e.name) ? [p] : [];
      });
    for (const f of [...scan(join(root, "svg")), ...scan(join(root, "src")), ...scan(join(root, "brand"))]) {
      const text = readFileSync(f, "utf8").replace('xmlns="http://www.w3.org/2000/svg"', "");
      expect(text, f).not.toMatch(/https?:\/\//);
    }
  });
});
