import {execFileSync} from "node:child_process";
import {existsSync, readFileSync, readdirSync} from "node:fs";
import {dirname, join} from "node:path";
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

  it("ships service logos that all have a free licence, one path each, and a table that matches the files (spec p6-catalog 8.8)", async () => {
    const manifest = JSON.parse(readFileSync(join(root, "logos", "manifest.json"), "utf8"));
    expect(manifest.length).toBeGreaterThan(0);
    const {LOGO_PATHS} = await import("../src/logoTable.generated.ts");
    expect([...LOGO_PATHS.keys()].sort()).toEqual(manifest.map((e) => e.slug).sort());
    for (const e of manifest) {
      expect(e.licence).toMatch(/^(CC0-1\.0|MIT|Apache-2\.0|BSD-[A-Za-z0-9.-]+)$/);
      const text = readFileSync(join(root, "logos", `${e.slug}.svg`), "utf8");
      expect(Buffer.byteLength(text)).toBeLessThanOrEqual(16 * 1024);
      expect(text).toMatch(/^<svg [^>]*><path d="[^"]*"\/><\/svg>\n$/);
      expect(text.match(/<path/g)).toHaveLength(1);
      expect(text).toContain(`d="${LOGO_PATHS.get(e.slug)}"`);
    }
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
