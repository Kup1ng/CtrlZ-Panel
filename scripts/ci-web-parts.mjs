// The proof that the split of the GitHub web run loses no browser case and runs none twice (scripts/ci-web.sh, spec 16.2).
//
// Every part job installs and builds for itself (nothing built may pass between jobs). For each app it then lists the whole
// suite and every shard of it with Playwright itself (--list, --shard=k/N), and after it ran its own shard it holds what the
// run was given against what the list of that shard said. The inputs are the files of
// packages/ui/src/testing/partReporter.ts, in one folder:
//
//   node scripts/ci-web-parts.mjs prove  DIR APP I N     DIR/APP.full.json and DIR/APP.1.json .. DIR/APP.N.json
//   node scripts/ci-web-parts.mjs ran    DIR APP I       DIR/APP.I.json and DIR/APP.run.json
//   node scripts/ci-web-parts.mjs report DIR I N RERUNS  the one line of the part, for the job that judges the parts together
//
// prove: no shard is empty, no two share a case and together they are the whole list. ran: the run was given exactly the
// cases of its shard, and at least one of them ran. The summary job adds what one part cannot see (.github/ci/summary.sh):
// every part reported, all of them listed the same whole suite (the hash below) and the N shard sizes add up to it.
import {createHash} from "node:crypto";
import {readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

export const APPS = ["panel", "admin"];

export const listHash = (ids) => createHash("sha256").update([...ids].sort().join("\n")).digest("hex");

/** The cases of one file of the reporter. A file of another shape, or one that names a case twice, is refused. */
export function readCases(path) {
  const {cases} = JSON.parse(readFileSync(path, "utf8"));
  if (!Array.isArray(cases) || cases.some((c) => typeof c?.id !== "string" || c.id === "")) throw new Error(`${path} is not a list of cases`);
  if (new Set(cases.map((c) => c.id)).size !== cases.length) throw new Error(`${path} names a case twice`);
  return cases;
}

/** `full` is the whole list, `shards` the lists of the shards 1 to N, in order. */
export function proveSplit(full, shards) {
  if (full.length === 0) throw new Error("the whole list holds no case");
  const whole = new Set(full.map((c) => c.id));
  const home = new Map();
  shards.forEach((shard, k) => {
    if (shard.length === 0) throw new Error(`shard ${k + 1}/${shards.length} holds no case`);
    for (const c of shard) {
      if (!whole.has(c.id)) throw new Error(`shard ${k + 1} holds a case that the whole list lacks: ${c.name}`);
      if (home.has(c.id)) throw new Error(`a case is in shard ${home.get(c.id)} and in shard ${k + 1}: ${c.name}`);
      home.set(c.id, k + 1);
    }
  });
  const lost = full.filter((c) => !home.has(c.id));
  if (lost.length > 0) throw new Error(`${lost.length} case(s) are in no shard, the first: ${lost[0].name}`);
  return {total: full.length, sizes: shards.map((s) => s.length), sha: listHash(whole)};
}

/** `listed` is the list of this part's shard, `run` the file of the run. A case that did not run is one the specs skip, or one after a failure in a serial group. */
export function judgeRun(listed, run) {
  const given = new Set(run.map((c) => c.id));
  const wanted = new Set(listed.map((c) => c.id));
  const lost = listed.filter((c) => !given.has(c.id));
  const extra = run.filter((c) => !wanted.has(c.id));
  if (lost.length > 0) throw new Error(`the run was not given ${lost.length} case(s) of its shard, the first: ${lost[0].name}`);
  if (extra.length > 0) throw new Error(`the run was given ${extra.length} case(s) that are not of its shard, the first: ${extra[0].name}`);
  const ran = run.filter((c) => c.ran === true).length;
  if (ran === 0) throw new Error("no case ran");
  return {ran, left: run.length - ran};
}

/** The line that .github/ci/web.sh hands on and summary.sh reads; its shape is pinned by both, so change them together. */
export function partLine(index, total, results, reruns) {
  const app = (name) => {
    const r = results[name];
    return `${name}=${r.total}:${r.shard}:${r.ran}:${r.sha}`;
  };
  return `part=${index}/${total} ${APPS.map(app).join(" ")} reruns=${reruns}`;
}

const number = (value, what) => {
  if (!/^[0-9]{1,6}$/.test(value ?? "")) throw new Error(`${what} is not a number: ${value}`);
  return Number(value);
};
const appName = (value) => {
  if (!APPS.includes(value)) throw new Error(`no such app: ${value}`);
  return value;
};

function prove(dir, app, index, total) {
  if (index < 1 || index > total) throw new Error(`no part ${index} of ${total}`);
  const at = (name) => join(dir, `${app}.${name}.json`);
  const shards = Array.from({length: total}, (_, k) => readCases(at(k + 1)));
  const split = proveSplit(readCases(at("full")), shards);
  const shard = split.sizes[index - 1];
  writeFileSync(at("split"), JSON.stringify({total: split.total, shard, sha: split.sha}));
  console.log(`ci-web-parts: apps/${app} lists ${split.total} cases; the ${total} shards hold ${split.sizes.join("+")}, each case in exactly one; this part holds ${shard}`);
}

function ran(dir, app, index) {
  const at = (name) => join(dir, `${app}.${name}.json`);
  const result = judgeRun(readCases(at(index)), readCases(at("run")));
  writeFileSync(at("ran"), JSON.stringify({ran: result.ran}));
  console.log(`ci-web-parts: apps/${app} ran ${result.ran} cases of this part, ${result.left} did not run (skipped by the specs)`);
}

function report(dir, index, total, reruns) {
  const results = Object.fromEntries(
    APPS.map((app) => {
      const read = (name) => JSON.parse(readFileSync(join(dir, `${app}.${name}.json`), "utf8"));
      return [app, {...read("split"), ran: read("ran").ran}];
    }),
  );
  console.log(partLine(index, total, results, reruns));
}

function main([command, dir, ...rest]) {
  if (command === "prove") prove(dir, appName(rest[0]), number(rest[1], "the part"), number(rest[2], "the number of parts"));
  else if (command === "ran") ran(dir, appName(rest[0]), number(rest[1], "the part"));
  else if (command === "report") report(dir, number(rest[0], "the part"), number(rest[1], "the number of parts"), number(rest[2], "the number of reruns"));
  else throw new Error("usage: ci-web-parts.mjs prove|ran|report DIR ...");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`ci-web-parts: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
