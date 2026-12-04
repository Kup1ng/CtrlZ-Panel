// Copies the service logos with an explicit free licence out of the pinned `simple-icons` package (spec p6-catalog 8.8, T-172, T-471).
//
//   node scripts/logos.mjs                 write logos/*.svg, logos/manifest.json and src/logoTable.generated.ts
//   node scripts/logos.mjs --check         write nothing, fail if any of them is missing or out of date (CI)
//   node scripts/logos.mjs --from <dir>    read an unpacked simple-icons package from <dir> instead of node_modules
//
// Procedure of docs/licences/simple-icons.md: an icon is taken only when its entry in data/simple-icons.json names CC0-1.0, MIT, Apache-2.0
// or a BSD licence. An icon with no entry, a share-alike, non-commercial, no-derivatives, copyleft or "custom" one is never taken, and the
// service shows its first letter instead (src/monogram.ts). Nothing is fetched: the files come out of the package that pnpm installed, and
// the only text that names a URL (the brand's guidelines) is kept as plain text in the manifest and never linked or requested.
//
// The generated table holds the one `d` of every logo, so ServiceLogo can draw an inline <svg> in the text colour. A file under public/ would
// need a line of each app's proxy matcher per logo, and the CSP closes data: URIs (img-src 'self'), so the table is the way a logo reaches a page.
import {existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync} from "node:fs";
import {createRequire} from "node:module";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {validateLooseSvg} from "./lib.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const check = args.includes("--check");
const fromIdx = args.indexOf("--from");
const logoDir = join(root, "logos");
const tablePath = join(root, "src/logoTable.generated.ts");

// The licences of 8.8. A BSD entry is any `BSD-*` identifier.
const ALLOWED = (type) => type === "CC0-1.0" || type === "MIT" || type === "Apache-2.0" || /^BSD-[A-Za-z0-9.-]+$/.test(type);
const SLUG = /^[a-z0-9]+$/;
// "A file is one path, no script, no link, at most 16 KiB" (8.8). Simple Icons draws on a 24 grid, one path.
const MAX_BYTES = 16 * 1024;
const FILE = /^<svg role="img" viewBox="0 0 24 24" xmlns="http:\/\/www\.w3\.org\/2000\/svg"><title>[^<>]*<\/title><path d="([^"]*)"\/><\/svg>$/;
const PATH_DATA = /^[MmLlHhVvCcSsQqTtAaZz0-9 .,+\-eE]+$/;

const problems = [];
const fail = (where, what) => problems.push(`${where}: ${what}`);

function packageDir() {
  if (fromIdx >= 0) {
    const dir = args[fromIdx + 1];
    if (!dir) {
      console.error("logos: --from needs a folder");
      process.exit(2);
    }
    return dir;
  }
  try {
    // `./icons.json` is exported and `./package.json` is not, so the folder is found from the data file.
    return dirname(dirname(createRequire(import.meta.url).resolve("simple-icons/icons.json")));
  } catch {
    console.error("logos: the package simple-icons is not installed: run `pnpm install`, or pass --from <folder of the unpacked package>");
    process.exit(2);
  }
}

const dir = packageDir();
const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
const own = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
// The pin is the licence review: a different version has icons nobody read the entries of.
if (pkg.name !== "simple-icons") fail(dir, `is the package ${pkg.name}, not simple-icons`);
if (pkg.version !== own.devDependencies?.["simple-icons"]) fail(dir, `holds simple-icons ${pkg.version}, but package.json pins ${own.devDependencies?.["simple-icons"]}`);

const data = JSON.parse(readFileSync(join(dir, "data/simple-icons.json"), "utf8"));
const read = (p) => readFileSync(p, "utf8").replace(/\r\n/g, "\n");

const files = new Map(); // slug -> svg text
const manifest = [];
const table = {};
for (const entry of data) {
  const type = entry.license?.type;
  if (typeof type !== "string" || !ALLOWED(type)) continue;
  const slug = entry.slug;
  const where = `simple-icons ${slug}`;
  if (typeof slug !== "string" || !SLUG.test(slug)) {
    fail(where, "slug does not match ^[a-z0-9]+$");
    continue;
  }
  const file = join(dir, "icons", `${slug}.svg`);
  if (!existsSync(file)) {
    fail(where, "has an entry but no icon file");
    continue;
  }
  const m = FILE.exec(read(file).trim());
  if (!m) {
    fail(where, "is not one <svg> with one <title> and one <path> on a 24 grid");
    continue;
  }
  // The title is dropped: it is the brand name (one is "aiohttp", which the blunt "http" scan of lib.mjs would refuse), and the page names the
  // service itself, so the copy is one <svg> with one <path> and nothing else (8.8).
  const svg = `<svg role="img" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path d="${m[1]}"/></svg>`;
  if (!PATH_DATA.test(m[1])) fail(where, "path data holds a character that is not path data");
  if (Buffer.byteLength(svg) > MAX_BYTES) fail(where, "is larger than 16 KiB");
  for (const e of validateLooseSvg(svg)) fail(where, e);
  // The brand's own guidelines when it has them, else the page of its drawing; kept as text only.
  const text = entry.guidelines ?? entry.source;
  if (typeof text !== "string" || text === "") {
    fail(where, "has neither guidelines nor source");
    continue;
  }
  files.set(slug, `${svg}\n`);
  manifest.push({slug, source: `simple-icons@${pkg.version} ${slug}`, licence: type, licenceUrlAsText: text});
  table[slug] = m[1];
}
manifest.sort((a, b) => (a.slug < b.slug ? -1 : 1));
if (new Set(manifest.map((e) => e.slug)).size !== manifest.length) fail("simple-icons", "two entries share a slug");
if (manifest.length === 0) fail("simple-icons", "no icon passed the licence rule");

const sortedTable = Object.fromEntries(Object.entries(table).sort(([a], [b]) => (a < b ? -1 : 1)));
const tableText = `// GENERATED by scripts/logos.mjs from logos/*.svg. Do not edit.
// ${manifest.length} logos from simple-icons ${pkg.version}, each with an explicit CC0-1.0, MIT, Apache-2.0 or BSD entry (docs/licences/simple-icons.md).
// The \`d\` of the one path of each, on a 24 grid. A service with no entry here shows a monogram.
// Two parallel lists and not pairs or an object: a slug such as "authelia" next to a long run of path data looks like a key assignment to gitleaks.
const SLUGS: readonly string[] = ${JSON.stringify(Object.keys(sortedTable))};
const PATHS: readonly string[] = ${JSON.stringify(Object.values(sortedTable))};
export const LOGO_PATHS: ReadonlyMap<string, string> = new Map(SLUGS.map((slug, i): [string, string] => [slug, PATHS[i] as string]));
`;
const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;

if (problems.length) {
  console.error(`logos: ${problems.length} problem${problems.length === 1 ? "" : "s"}\n` + problems.map((p) => `  ${p}`).join("\n"));
  process.exit(1);
}

const onDisk = existsSync(logoDir) ? readdirSync(logoDir).filter((f) => f.endsWith(".svg")) : [];
const stale = [];
const wantFile = (rel, text) => {
  const p = join(root, rel);
  if (!existsSync(p) || read(p) !== text) {
    stale.push(rel);
    if (!check) {
      mkdirSync(dirname(p), {recursive: true});
      writeFileSync(p, text);
    }
  }
};
for (const [slug, svg] of files) wantFile(`logos/${slug}.svg`, svg);
wantFile("logos/manifest.json", manifestText);
wantFile("src/logoTable.generated.ts", tableText);
const extra = onDisk.filter((f) => !files.has(f.slice(0, -4)));
if (!check) for (const f of extra) rmSync(join(logoDir, f));

if (check && (stale.length || extra.length)) {
  console.error(
    "logos: logos/ or src/logoTable.generated.ts is out of date. Run `pnpm --filter @ctrlz/icons logos` and commit the result.\n" +
      [...stale.map((s) => `  changed or missing: ${s}`), ...extra.map((s) => `  not taken any more: logos/${s}`)].join("\n"),
  );
  process.exit(1);
}
console.log(`logos: ${manifest.length} logos from simple-icons ${pkg.version}, ${check ? "files are current" : `${stale.length} written, ${extra.length} removed`}`);
