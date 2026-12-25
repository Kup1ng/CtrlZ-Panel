import {describe, expect, it} from "vitest";

import en from "../../../i18n/messages/en/analytics.json";
import fa from "../../../i18n/messages/fa/analytics.json";
import {CATEGORY_IDS, categoryNameKey} from "./categoryNames.ts";

describe("traffic category names (SC 9.5)", () => {
  it("names every id of the contract in both languages", () => {
    for (const id of CATEGORY_IDS) {
      expect(categoryNameKey(id), `id ${id}`).toBe(`categoryName.${id}`);
      expect((en.categoryName as Record<string, string>)[String(id)], `en ${id}`).toBeTruthy();
      expect((fa.categoryName as Record<string, string>)[String(id)], `fa ${id}`).toBeTruthy();
    }
  });

  it("knows 0, 1 to 20 and 101 to 112, and no other id", () => {
    expect(CATEGORY_IDS).toHaveLength(1 + 20 + 12);
    expect(categoryNameKey(21)).toBeNull();
    expect(categoryNameKey(100)).toBeNull();
    expect(categoryNameKey(113)).toBeNull();
  });

  it("keeps the Persian names free of Latin letters, as the Persian files must be", () => {
    for (const id of CATEGORY_IDS) expect((fa.categoryName as Record<string, string>)[String(id)]).not.toMatch(/[A-Za-z]/);
  });
});
