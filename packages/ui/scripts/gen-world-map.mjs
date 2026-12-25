// Makes packages/ui/src/map/world.json: one SVG path per ISO 3166-1 country, with the projection applied.
//
//   node packages/ui/scripts/gen-world-map.mjs           write the file
//   node packages/ui/scripts/gen-world-map.mjs --check   exit 1 if the committed file is not what this script makes
//
// Source: Natural Earth 1:110m admin-0 countries (public domain), taken from the npm package world-atlas
// (countries-110m.json, ISC), a dev dependency of this script only. Nothing is fetched at run time, and the page
// never loads this script: it imports the JSON it wrote (spec p5-analytics 8.5, docs/licences/natural-earth.md).
//
// Projection: Equal Earth (Savric, Patterson and Jenny, 2018), written out below because it is a closed formula
// and a projection library would be a second dependency for twelve lines. Equal area keeps a large and a small
// country honest side by side, which matters for a map of where traffic goes.
import {readFile, writeFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {dirname, resolve} from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";

import {feature, merge} from "topojson-client";

const here = dirname(fileURLToPath(import.meta.url));
const outPath = resolve(here, "../src/map/world.json");
const require = createRequire(import.meta.url);

/** Width of the drawing in path units. One unit is a little under a fifth of a pixel at the widest the page shows it. */
const WIDTH = 4000;

// world-atlas names a country by its ISO 3166-1 numeric code (UN M49), and the product keys everything by alpha-2.
// This is the whole table the 110m file needs, so a file with a new id fails loudly below instead of dropping a country.
const NUMERIC_TO_ALPHA2 = {
  "004": "AF", "008": "AL", "010": "AQ", "012": "DZ", "024": "AO", "031": "AZ", "032": "AR", "036": "AU", "040": "AT",
  "044": "BS", "050": "BD", "051": "AM", "056": "BE", "064": "BT", "068": "BO", "070": "BA", "072": "BW", "076": "BR",
  "084": "BZ", "090": "SB", "096": "BN", "100": "BG", "104": "MM", "108": "BI", "112": "BY", "116": "KH", "120": "CM",
  "124": "CA", "140": "CF", "144": "LK", "148": "TD", "152": "CL", "156": "CN", "158": "TW", "170": "CO", "178": "CG",
  "180": "CD", "188": "CR", "191": "HR", "192": "CU", "196": "CY", "203": "CZ", "204": "BJ", "208": "DK", "214": "DO",
  "218": "EC", "222": "SV", "226": "GQ", "231": "ET", "232": "ER", "233": "EE", "238": "FK", "242": "FJ", "246": "FI",
  "250": "FR", "260": "TF", "262": "DJ", "266": "GA", "268": "GE", "270": "GM", "275": "PS", "276": "DE", "288": "GH",
  "300": "GR", "304": "GL", "320": "GT", "324": "GN", "328": "GY", "332": "HT", "340": "HN", "348": "HU", "352": "IS",
  "356": "IN", "360": "ID", "364": "IR", "368": "IQ", "372": "IE", "376": "IL", "380": "IT", "384": "CI", "388": "JM",
  "392": "JP", "398": "KZ", "400": "JO", "404": "KE", "408": "KP", "410": "KR", "414": "KW", "417": "KG", "418": "LA",
  "422": "LB", "426": "LS", "428": "LV", "430": "LR", "434": "LY", "440": "LT", "442": "LU", "450": "MG", "454": "MW",
  "458": "MY", "466": "ML", "478": "MR", "484": "MX", "496": "MN", "498": "MD", "499": "ME", "504": "MA", "508": "MZ",
  "512": "OM", "516": "NA", "524": "NP", "528": "NL", "540": "NC", "548": "VU", "554": "NZ", "558": "NI", "562": "NE",
  "566": "NG", "578": "NO", "586": "PK", "591": "PA", "598": "PG", "600": "PY", "604": "PE", "608": "PH", "616": "PL",
  "620": "PT", "624": "GW", "626": "TL", "630": "PR", "634": "QA", "642": "RO", "643": "RU", "646": "RW", "682": "SA",
  "686": "SN", "688": "RS", "694": "SL", "703": "SK", "704": "VN", "705": "SI", "706": "SO", "710": "ZA", "716": "ZW",
  "724": "ES", "728": "SS", "729": "SD", "732": "EH", "740": "SR", "748": "SZ", "752": "SE", "756": "CH", "760": "SY",
  "762": "TJ", "764": "TH", "768": "TG", "780": "TT", "784": "AE", "788": "TN", "792": "TR", "795": "TM", "800": "UG",
  "804": "UA", "807": "MK", "818": "EG", "826": "GB", "834": "TZ", "840": "US", "854": "BF", "858": "UY", "860": "UZ",
  "862": "VE", "887": "YE", "894": "ZM",
};

// Three shapes of the 110m file carry no ISO code of their own. ISO 3166-1 counts each as part of another country, so
// each is drawn as part of it (and is not a country the product can be asked about): Kosovo with Serbia, Northern
// Cyprus with Cyprus, Somaliland with Somalia. The generator reads the name, so a rename in a new release fails below.
const BY_NAME = {Kosovo: "RS", "N. Cyprus": "CY", Somaliland: "SO"};

// Equal Earth, https://doi.org/10.1080/13658816.2018.1504949
const A1 = 1.340264;
const A2 = -0.081106;
const A3 = 0.000893;
const A4 = 0.003796;
const M = Math.sqrt(3) / 2;
const RAD = Math.PI / 180;

function equalEarth(lonDeg, latDeg) {
  const lambda = lonDeg * RAD;
  const theta = Math.asin(M * Math.sin(latDeg * RAD));
  const t2 = theta * theta;
  const t6 = t2 * t2 * t2;
  const x = (2 * Math.sqrt(3) * lambda * Math.cos(theta)) / (3 * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)));
  const y = theta * (A1 + A2 * t2 + t6 * (A3 + A4 * t2));
  return [x, y];
}

function polygonsOf(geometry) {
  if (geometry.type === "Polygon") return [geometry.coordinates];
  if (geometry.type === "MultiPolygon") return geometry.coordinates;
  throw new Error(`unexpected geometry ${geometry.type}`);
}

/** A ring as a path: integer start, then integer steps. Returns "" when too few distinct points are left. */
function ringPath(ring, project) {
  const pts = [];
  for (const [lon, lat] of ring) {
    const [x, y] = project(lon, lat);
    const p = [Math.round(x), Math.round(y)];
    const last = pts[pts.length - 1];
    if (!last || last[0] !== p[0] || last[1] !== p[1]) pts.push(p);
  }
  // A ring is closed in GeoJSON (first point repeated), and `z` closes it again.
  const first = pts[0];
  const end = pts[pts.length - 1];
  if (pts.length > 1 && first[0] === end[0] && first[1] === end[1]) pts.pop();
  if (pts.length < 3) return "";
  let d = `M${pts[0][0]} ${pts[0][1]}`;
  let prev = pts[0];
  for (let i = 1; i < pts.length; i++) {
    const dx = pts[i][0] - prev[0];
    const dy = pts[i][1] - prev[1];
    // `l` with a negative number needs no space before the sign, and `h` and `v` save a number on a straight step.
    d += dy === 0 ? `h${dx}` : dx === 0 ? `v${dy}` : `l${dx} ${dy}`;
    prev = pts[i];
  }
  return d + "z";
}

export async function render() {
  const topology = JSON.parse(await readFile(require.resolve("world-atlas/countries-110m.json"), "utf8"));
  const {COUNTRY_CODES} = await import(pathToFileURL(resolve(here, "../../i18n/src/countries.ts")).href);
  const known = new Set(COUNTRY_CODES);

  // The box of the projected sphere, to scale it to WIDTH and to put the top at 0.
  const xEdge = equalEarth(180, 0)[0];
  const yEdge = equalEarth(0, 90)[1];
  const scale = WIDTH / (2 * xEdge);
  const height = Math.round(2 * yEdge * scale);
  const project = (lon, lat) => {
    const [x, y] = equalEarth(lon, lat);
    return [(x + xEdge) * scale, (yEdge - y) * scale];
  };

  const groups = new Map();
  const problems = [];
  for (const geometry of topology.objects.countries.geometries) {
    const code = geometry.id === undefined ? BY_NAME[geometry.properties?.name] : NUMERIC_TO_ALPHA2[geometry.id];
    if (!code) {
      problems.push(`no ISO code for ${geometry.id} ${geometry.properties?.name}`);
      continue;
    }
    if (!known.has(code)) problems.push(`${code} (${geometry.properties?.name}) is not in COUNTRY_CODES`);
    if (!groups.has(code)) groups.set(code, []);
    groups.get(code).push(geometry);
  }
  if (problems.length > 0) throw new Error(problems.join("\n"));

  const paths = {};
  for (const code of [...groups.keys()].sort()) {
    const geometries = groups.get(code);
    // A country made of two shapes is dissolved, so the border between them is not drawn inside it.
    const shape =
      geometries.length === 1
        ? feature(topology, geometries[0]).geometry
        : merge(topology, geometries);
    const d = polygonsOf(shape)
      .map((polygon) => polygon.map((ring) => ringPath(ring, project)).join(""))
      .join("");
    if (d === "") throw new Error(`${code} has no ring left after rounding`);
    paths[code] = d;
  }

  return (
    JSON.stringify(
      {
        // Read by the map component and by nothing else. `viewBox` is the drawing's box, `source` says where the shapes come from.
        viewBox: `0 0 ${WIDTH} ${height}`,
        width: WIDTH,
        height,
        source: "Natural Earth 1:110m admin-0 countries, public domain, via the npm package world-atlas 2.0.2; Equal Earth projection",
        paths,
      },
      null,
      1,
    ) + "\n"
  );
}

async function main() {
  const text = await render();
  if (process.argv.includes("--check")) {
    const current = await readFile(outPath, "utf8").catch(() => "");
    if (current !== text) {
      console.error("packages/ui/src/map/world.json is stale: run node packages/ui/scripts/gen-world-map.mjs");
      process.exit(1);
    }
    return;
  }
  await writeFile(outPath, text);
  console.log(`wrote ${outPath} (${(text.length / 1024).toFixed(0)} KB)`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) await main();
