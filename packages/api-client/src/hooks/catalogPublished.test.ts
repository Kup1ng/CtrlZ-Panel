import {QueryClient} from "@tanstack/react-query";
import {describe, expect, it} from "vitest";

import {notePublished} from "./catalogPublished.ts";
import {catalogKeys} from "./profileKeys.ts";

// D99: the lists of a profile's services and filters say whether a catalogue is current, and one cache entry keeps the answer for every screen.
describe("notePublished", () => {
  it("keeps the latest answer of a list", () => {
    const qc = new QueryClient();
    notePublished(qc, false);
    expect(qc.getQueryData(catalogKeys.published)).toBe(false);
    notePublished(qc, true);
    expect(qc.getQueryData(catalogKeys.published)).toBe(true);
  });

  it("leaves the entry alone for an answer that has no flag, so a screen does not take silence for a catalogue", () => {
    const qc = new QueryClient();
    notePublished(qc, undefined);
    expect(qc.getQueryData(catalogKeys.published)).toBeUndefined();
    notePublished(qc, false);
    notePublished(qc, undefined);
    expect(qc.getQueryData(catalogKeys.published)).toBe(false);
  });
});
