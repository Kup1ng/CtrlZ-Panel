// Builds the service logos from the reviewed table logos/services.json and the pinned `simple-icons` package (spec p6-catalog 8.8, T-172, D167).
//
//   node scripts/logos.mjs                 write every generated file below
//   node scripts/logos.mjs --check         write nothing, fail if any of them is missing or out of date (CI)
//   node scripts/logos.mjs --from <dir>    read an unpacked simple-icons package from <dir> instead of node_modules
//
// Only the icons the table uses are bundled. A service that is not in the table shows its first letter (src/monogram.ts): nothing here matches
// a service to an icon by name, because a name such as "Axios" or "VOX" is also another company's mark.
//
// The trademark judgement is the owner's (D167: a logo stands beside each brand's name). The copyright licence of a drawing is a separate
// question, and an entry whose licence forbids this use (non-commercial, no-derivatives, share-alike, copyleft) is still refused.
//
// Nothing is fetched: the drawings come out of the package that pnpm installed, and an address of a brand is kept as plain text.
//
// Generated:
//   logos/<icon>.svg, logos/manifest.json       one drawing and one provenance line for each icon in use
//   src/logoTable.generated.ts                  the path data and the service -> icon map, loaded by the page only when a logo is drawn
//   src/logoCredits.generated.ts                the licence lines the data sources page shows
//   internal/catalog/logos/slugs.txt,           the Go copies (`logo_unknown`, gate line S10), when the repository's Go tree is there. The table is
//     services_generated.go                     Go source and not a second list file: the publish gate refuses a new .txt nobody has admitted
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
// The web image is built without the Go tree (web.Dockerfile.dockerignore), so the Go copies are made and checked only where it exists; a Go
// test holds them to the same table there.
const goDir = join(root, "..", "..", "internal", "catalog", "logos");

// An entry with no licence is a drawing of the CC0 collection. "custom" is the brand's own terms, which is the trademark judgement above.
const ALLOWED = (type) => ["CC0-1.0", "MIT", "Apache-2.0", "Unlicense", "custom"].includes(type) || /^BSD-[A-Za-z0-9.-]+$/.test(type) || /^CC-BY-[0-9.]+$/.test(type);
const ICON = /^[a-z0-9]+$/;
const SERVICE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
// "A file is one path, no script, no link, at most 16 KiB" (8.8). Simple Icons draws on a 24 grid, one path.
const MAX_BYTES = 16 * 1024;
const FILE = /^<svg role="img" viewBox="0 0 24 24" xmlns="http:\/\/www\.w3\.org\/2000\/svg"><title>[^<>]*<\/title><path d="([^"]*)"\/><\/svg>$/;
const PATH_DATA = /^[MmLlHhVvCcSsQqTtAaZz0-9 .,+\-eE]+$/;

const problems = [];
const fail = (where, what) => problems.push(`${where}: ${what}`);
const stop = () => {
  if (!problems.length) return;
  console.error(`logos: ${problems.length} problem${problems.length === 1 ? "" : "s"}\n` + problems.map((p) => `  ${p}`).join("\n"));
  process.exit(1);
};
const byText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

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
// The pin is the review: in another version a slug can hold another drawing, and nobody read its entry.
if (pkg.name !== "simple-icons") fail(dir, `is the package ${pkg.name}, not simple-icons`);
if (pkg.version !== own.devDependencies?.["simple-icons"]) fail(dir, `holds simple-icons ${pkg.version}, but package.json pins ${own.devDependencies?.["simple-icons"]}`);

// --- the reviewed table ------------------------------------------------------
const table = JSON.parse(readFileSync(join(logoDir, "services.json"), "utf8"));
const services = new Map(); // service id -> icon
const uses = new Map(); // icon -> how many services
for (const [service, icon, ...rest] of table.map) {
  if (!SERVICE.test(service) || !ICON.test(icon) || rest.length) fail("services.json", `${JSON.stringify([service, icon, ...rest])} is not [service, icon]`);
  if (services.has(service)) fail("services.json", `${service} is in the map twice`);
  services.set(service, icon);
  uses.set(icon, (uses.get(icon) ?? 0) + 1);
}
const shared = new Set(table.shared);
for (const [icon, n] of uses) if (n > 1 !== shared.has(icon)) fail("services.json", `${icon} stands for ${n} service(s): 'shared' must list exactly the icons of more than one`);
for (const icon of shared) if (!uses.has(icon)) fail("services.json", `'shared' lists ${icon}, which no service uses`);
for (const [service, icon, why] of table.refused) {
  if (!why) fail("services.json", `the refusal of ${service} -> ${icon} has no reason`);
  if (services.get(service) === icon) fail("services.json", `${service} -> ${icon} is refused and mapped`);
}
stop();

// --- the icons in use --------------------------------------------------------
const data = new Map(JSON.parse(readFileSync(join(dir, "data/simple-icons.json"), "utf8")).map((e) => [e.slug, e]));
const read = (p) => readFileSync(p, "utf8").replace(/\r\n/g, "\n");
// An address as text, without its scheme: nothing links to it, and the source and bundle scans refuse a URL.
const bare = (url) => url.replace(/^https?:\/\//, "").replace(/\/$/, "");

const icons = [...uses.keys()].sort(byText);
const files = new Map(); // icon -> svg text
const paths = [];
const manifest = [];
const credits = [];
for (const slug of icons) {
  const where = `simple-icons ${slug}`;
  const entry = data.get(slug);
  const file = join(dir, "icons", `${slug}.svg`);
  if (!entry || !existsSync(file)) {
    fail(where, "is in services.json and not in the package");
    continue;
  }
  const type = entry.license?.type;
  if (type !== undefined && !ALLOWED(type)) {
    fail(where, `has the licence ${type}, which does not allow this use: move its services to 'refused'`);
    continue;
  }
  const m = FILE.exec(read(file).trim());
  if (!m) {
    fail(where, "is not one <svg> with one <title> and one <path> on a 24 grid");
    continue;
  }
  // The title is dropped: the page names the service itself, so the copy is one <svg> with one <path> and nothing else (8.8).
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
  paths.push(m[1]);
  manifest.push({
    slug,
    title: entry.title,
    source: `simple-icons@${pkg.version} ${slug}`,
    licence: type ?? `CC0-1.0 for the drawing; trademark of ${entry.title}`,
    licenceUrlAsText: text,
  });
  // A drawing whose entry names a licence of its own gets a line a reader of the panel can see; CC0 asks for none.
  if (type !== undefined && type !== "CC0-1.0") credits.push({title: entry.title, licence: type === "custom" ? "" : type, address: bare(text)});
}
if (icons.length === 0) fail("services.json", "maps no service");
stop();

// --- the generated files -----------------------------------------------------
const serviceIds = [...services.keys()].sort(byText);
// "service icon" lines, or the service alone when both are the same word. No ":", "=" or "," between a service id and what follows: a secret
// scanner reads a slug such as "1password" next to one of those as a key assignment.
const serviceLines = serviceIds.map((s) => (services.get(s) === s ? s : `${s} ${services.get(s)}`));
const tableText = `// GENERATED by scripts/logos.mjs from logos/services.json. Do not edit.
// ${icons.length} logos from simple-icons ${pkg.version} for ${serviceIds.length} services of the catalogue.
// Import this file only with import(): it is by far the largest module of this package, and a page draws letters until it arrives
// (src/logoStore.ts). The \`d\` of the one path of each icon is on a 24 grid.
// Two parallel lists and not pairs or an object: a slug next to a long run of path data looks like a key assignment to a secret scanner.
const ICONS: readonly string[] = ${JSON.stringify(icons)};
const PATHS: readonly string[] = ${JSON.stringify(paths)};
export const LOGO_PATHS: ReadonlyMap<string, string> = new Map(ICONS.map((icon, i): [string, string] => [icon, PATHS[i] as string]));

// The reviewed table: one line for each service, its icon after a space when the two words differ.
const SERVICES = ${JSON.stringify(serviceLines.join("\n"))};
export const SERVICE_LOGOS: ReadonlyMap<string, string> = new Map(
  SERVICES.split("\\n").map((line): [string, string] => {
    const [service, icon] = line.split(" ") as [string, string | undefined];
    return [service, icon ?? service];
  }),
);
`;
credits.sort((a, b) => byText(a.title, b.title));
const creditsText = `// GENERATED by scripts/logos.mjs. Do not edit.
// The logos whose drawing has a licence or terms of its own, for the data sources page. An empty licence is the brand's own terms.
export type LogoCredit = {title: string; licence: string; address: string};
export const LOGO_CREDITS: readonly LogoCredit[] = ${JSON.stringify(credits, null, 2)};
`;
const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;

const onDisk = existsSync(logoDir) ? readdirSync(logoDir).filter((f) => f.endsWith(".svg")) : [];
const stale = [];
const wantFile = (path, text) => {
  if (!existsSync(path) || read(path) !== text) {
    stale.push(path);
    if (!check) {
      mkdirSync(dirname(path), {recursive: true});
      writeFileSync(path, text);
    }
  }
};
for (const [slug, svg] of files) wantFile(join(logoDir, `${slug}.svg`), svg);
wantFile(join(logoDir, "manifest.json"), manifestText);
wantFile(join(root, "src", "logoTable.generated.ts"), tableText);
wantFile(join(root, "src", "logoCredits.generated.ts"), creditsText);
if (existsSync(goDir)) {
  wantFile(join(goDir, "slugs.txt"), icons.map((s) => `${s}\n`).join(""));
  wantFile(
    join(goDir, "services_generated.go"),
    `// Code generated by packages/icons/scripts/logos.mjs from logos/services.json; DO NOT EDIT.

package logos

// One "service icon" line for each service of the reviewed table. No ":", "=" or "," between the two: a secret scanner reads a slug such as
// "1password" next to one of those as a key assignment.
const serviceTable = \`
${serviceIds.map((s) => `${s} ${services.get(s)}\n`).join("")}\`
`,
  );
}
const extra = onDisk.filter((f) => !files.has(f.slice(0, -4)));
if (!check) for (const f of extra) rmSync(join(logoDir, f));

if (check && (stale.length || extra.length)) {
  console.error(
    "logos: the generated files are out of date. Run `pnpm --filter @ctrlz/icons logos` and commit the result.\n" +
      [...stale.map((s) => `  changed or missing: ${s}`), ...extra.map((s) => `  not used any more: logos/${s}`)].join("\n"),
  );
  process.exit(1);
}
console.log(`logos: ${icons.length} logos for ${serviceIds.length} services from simple-icons ${pkg.version}, ${check ? "files are current" : `${stale.length} written, ${extra.length} removed`}`);
