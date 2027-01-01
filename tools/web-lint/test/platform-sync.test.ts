import {describe, expect, it} from "vitest";

import {platformSyncProblems} from "../check-docs.mjs";

// p7 11.3: the platforms are the wizard's own files, and there is no second list. The check fails when a file has no page, and when a platform
// page shows no file. It arms itself with the first platform page (the pages are written after the machinery, p7 15.1 A2).

const setupIds = ["windows", "mac"];
const page = (id: string, platform?: string) => ({id, set: "guide", ...(platform ? {platform} : {})});
const shows = (map: Record<string, string[]>) => (locale: string, p: {id: string}) => map[`${locale}/${p.id}`] ?? [];
const both = (id: string, shown: string[]) => ({[`fa/${id}`]: shown, [`en/${id}`]: shown});

describe("platformSyncProblems", () => {
  it("waits while no page names a platform", () => {
    const result = platformSyncProblems({pages: [page("welcome")], setupIds, setupShown: shows({})});
    expect(result).toEqual({armed: false, problems: []});
  });

  it("passes when every file has a page in both languages and every page shows its file", () => {
    const result = platformSyncProblems({
      pages: [page("windows-page", "windows"), page("mac-page", "mac")],
      setupIds,
      setupShown: shows({...both("windows-page", ["windows@11"]), ...both("mac-page", ["mac"])}),
    });
    expect(result).toEqual({armed: true, problems: []});
  });

  it("fails for a wizard file with no page", () => {
    const {problems} = platformSyncProblems({pages: [page("windows-page", "windows")], setupIds, setupShown: shows(both("windows-page", ["windows"]))});
    expect(problems.join("\n")).toMatch(/wizard file mac has no guide page/);
  });

  it("fails for a page of a platform that is not a file", () => {
    const {problems} = platformSyncProblems({
      pages: [page("windows-page", "windows"), page("mac-page", "mac"), page("beos-page", "beos")],
      setupIds,
      setupShown: shows({...both("windows-page", ["windows"]), ...both("mac-page", ["mac"]), ...both("beos-page", ["beos"])}),
    });
    expect(problems.join("\n")).toMatch(/platform beos is not a file of the wizard/);
  });

  it("fails for a platform page that shows no wizard file, or another platform's file, in one language", () => {
    const {problems} = platformSyncProblems({
      pages: [page("windows-page", "windows"), page("mac-page", "mac")],
      setupIds,
      setupShown: shows({...both("windows-page", ["windows"]), "fa/mac-page": ["mac"], "en/mac-page": ["windows"]}),
    });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/en\/guide\/mac-page: a platform page must show/);
  });
});
