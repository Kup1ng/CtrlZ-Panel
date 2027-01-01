import {readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {ADMIN_ROUTES} from "../../testing/routes.ts";
import {TECH_DOC_LINKS} from "./techDocs.ts";

const root = path.resolve(__dirname, "../../../../..");
const techIds = (JSON.parse(readFileSync(path.join(root, "content/manifest.json"), "utf8")) as {id: string; set: string}[]).filter((p) => p.set === "tech").map((p) => p.id);

describe("the links from the admin pages to the technical documents (p7 11.2)", () => {
  it("lead to pages of the manifest, under a route the admin app serves", () => {
    expect(ADMIN_ROUTES).toContain("/docs/tech/[id]");
    for (const id of TECH_DOC_LINKS) expect(techIds, id).toContain(id);
  });

  for (const lang of ["fa", "en"] as const) {
    it(`have a text each in ${lang}, and no text for a link that does not exist`, () => {
      const texts = (JSON.parse(readFileSync(path.join(root, `packages/i18n/messages/${lang}/admin.json`), "utf8")) as {techLinks: Record<string, string>}).techLinks;
      expect(Object.keys(texts).sort()).toEqual([...TECH_DOC_LINKS].sort());
      for (const id of TECH_DOC_LINKS) expect(texts[id]?.trim(), id).toBeTruthy();
    });
  }
});
