import {writeFileSync} from "node:fs";

import type {FullConfig, FullResult, Reporter, Suite} from "@playwright/test/reporter";

// What one Playwright process was given and what it ran, as data. The browser tests of the GitHub run are split into parts
// (`--shard`, scripts/ci-web.sh), and scripts/ci-web-parts.mjs proves from these files that no case is lost and none runs
// twice. It stands in the config only when E2E_PART_REPORT names the file (config.ts).
//
// With `--list` nothing runs and the file holds the cases of that list. The id of a case is Playwright's own, built from the
// project, the file's path relative to the test folder and the titles, so it is the same in every process and on every
// runner.
export default class PartReporter implements Reporter {
  private readonly file: string;
  private suite: Suite | undefined;

  constructor(options: {outputFile?: string} = {}) {
    if (!options.outputFile) throw new Error("partReporter needs an outputFile");
    this.file = options.outputFile;
  }

  onBegin(config: FullConfig, suite: Suite) {
    void config;
    this.suite = suite;
  }

  onEnd(result: FullResult) {
    void result;
    // A run that ended before it began has no file: the check of it then fails, as it must.
    if (!this.suite) return;
    const cases = this.suite.allTests().map((test) => ({
      id: test.id,
      // A skipped case has a result of status "skipped"; one that "did not run" (serial, after a failed one) has none.
      ran: test.results.some((r) => r.status !== "skipped"),
      // For the message about a case that is missing or extra.
      name: test.titlePath().filter(Boolean).join(" > "),
    }));
    writeFileSync(this.file, JSON.stringify({cases}));
  }

  printsToStdio() {
    return false;
  }
}
