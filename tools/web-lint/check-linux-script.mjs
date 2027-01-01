// The Linux client script the panel serves (p6-ops 9.9, T-367). Three things must agree:
//
//   scripts/client/ctrlz-linux.sh                    the script, where it is written and tested
//   apps/panel/public/ctrlz-linux.sh                 the copy the panel serves at /ctrlz-linux.sh
//   packages/ui/src/setup/linuxScript.generated.ts   the SHA-256 the wizard's linux page tells a person to check the download against
//
//   node tools/web-lint/check-linux-script.mjs
//
// The panel's build rewrites the last two (scripts/gen-linux-script.mjs), so this runs before any build: a change of the script that was
// committed without its two outputs fails here, and not as a hash mismatch on somebody's computer.
import {readFileSync} from "node:fs";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";

import {CONSTANT, COPY, SOURCE, constantText} from "../../scripts/gen-linux-script.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

/** What is wrong under `root`, one line each; empty when the three agree. */
export function checkLinuxScript({root = ROOT} = {}) {
  const problems = [];
  const read = (file) => {
    try {
      return readFileSync(join(root, file));
    } catch {
      problems.push(`${file}: cannot be read`);
      return undefined;
    }
  };
  const source = read(SOURCE);
  const copy = read(COPY);
  const constant = read(CONSTANT);
  if (!source) return problems;
  if (copy && !copy.equals(source)) problems.push(`${COPY} is not ${SOURCE} byte for byte`);
  if (constant && constant.toString("utf8") !== constantText(source)) problems.push(`${CONSTANT} does not hold the SHA-256 of ${SOURCE}`);
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const problems = checkLinuxScript();
  for (const problem of problems) console.error(`check-linux-script: ${problem}`);
  if (problems.length > 0) {
    console.error("check-linux-script: run `node scripts/gen-linux-script.mjs` and commit what it writes");
    process.exit(1);
  }
  console.log("check-linux-script: the script, its served copy and its hash agree");
}
