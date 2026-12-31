import {describe, expect, it} from "vitest";

import {byteSize, diskLevel, INGEST_SILENT_MS, ingestLevel, spoolState} from "./ingestParts.ts";

// P5 8.9: the ingest block and the spool column of the admin Overview.

const NOW = Date.parse("2026-12-04T10:00:00Z");
const ago = (ms: number) => new Date(NOW - ms).toISOString();

describe("ingestLevel (P5 8.9, 5.5)", () => {
  it("gives the state the hub wrote while its report is fresh", () => {
    expect(ingestLevel({state: "ok", reported_at: ago(10_000)}, NOW)).toBe("ok");
    expect(ingestLevel({state: "delayed", reported_at: ago(10_000)}, NOW)).toBe("delayed");
    expect(ingestLevel({state: "stopped", reported_at: ago(10_000)}, NOW)).toBe("stopped");
  });

  it("does not believe a row the hub has not refreshed, whatever it says", () => {
    expect(ingestLevel({state: "ok", reported_at: ago(INGEST_SILENT_MS + 1000)}, NOW)).toBe("silent");
    expect(ingestLevel({state: "stopped", reported_at: ago(INGEST_SILENT_MS + 1000)}, NOW)).toBe("silent");
    // The edge: exactly the limit is still fresh.
    expect(ingestLevel({state: "ok", reported_at: ago(INGEST_SILENT_MS)}, NOW)).toBe("ok");
  });

  it("reads a time that does not parse as silent, and a clock a little behind the hub's as fresh", () => {
    expect(ingestLevel({state: "ok", reported_at: "not a time"}, NOW)).toBe("silent");
    expect(ingestLevel({state: "ok", reported_at: ago(-5000)}, NOW)).toBe("ok");
  });
});

describe("diskLevel (P5 3.4)", () => {
  it("is low below 20 percent and critical below 12, the two points where the hub cuts its ceilings and pauses the log", () => {
    expect(diskLevel(50)).toBe("ok");
    expect(diskLevel(20)).toBe("ok");
    expect(diskLevel(19)).toBe("low");
    expect(diskLevel(12)).toBe("low");
    expect(diskLevel(11)).toBe("critical");
    expect(diskLevel(0)).toBe("critical");
  });
});

describe("byteSize", () => {
  it("picks the unit by binary steps and keeps a digit only where it matters", () => {
    expect(byteSize(0)).toEqual({value: 0, unit: "b"});
    expect(byteSize(1023)).toEqual({value: 1023, unit: "b"});
    expect(byteSize(1024)).toEqual({value: 1, unit: "kb"});
    expect(byteSize(1536)).toEqual({value: 1.5, unit: "kb"});
    expect(byteSize(3 * 1024 ** 2)).toEqual({value: 3, unit: "mb"});
    expect(byteSize(250 * 1024 ** 2)).toEqual({value: 250, unit: "mb"});
    expect(byteSize(2.5 * 1024 ** 3)).toEqual({value: 2.5, unit: "gb"});
  });

  it("shows a figure that is not a count as zero bytes", () => {
    expect(byteSize(-5)).toEqual({value: 0, unit: "b"});
    expect(byteSize(Number.NaN)).toEqual({value: 0, unit: "b"});
  });
});

describe("spoolState (P5 8.9)", () => {
  it("is none for a node whose Heartbeat has not carried the figures, which is not an empty spool", () => {
    expect(spoolState({})).toEqual({kind: "none"});
  });

  it("is ok with no dropped rows, and dropping once the node has deleted any", () => {
    expect(spoolState({spool_bytes: 4096, spool_dropped_rows: 0})).toEqual({kind: "ok", bytes: 4096});
    expect(spoolState({spool_bytes: 0})).toEqual({kind: "ok", bytes: 0});
    expect(spoolState({spool_bytes: 10, spool_dropped_rows: 7})).toEqual({kind: "dropping", bytes: 10, dropped: 7});
    expect(spoolState({spool_dropped_rows: 3})).toEqual({kind: "dropping", bytes: 0, dropped: 3});
  });
});
