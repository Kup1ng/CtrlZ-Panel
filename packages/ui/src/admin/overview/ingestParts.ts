import type {NodeView, Overview} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import type {GeneralIconName} from "@ctrlz/icons/hugeicons.ts";

// The pure parts of the ingest block and the spool column of the admin Overview (P5 8.9), so each rule has a test.

type Ingest = NonNullable<Overview["ingest"]>;
type ChipColor = "default" | "success" | "warning" | "danger";

/** The hub writes its state every 10 s (P5 5.5). Past this a row no longer says how the ingest is: the hub itself has stopped reporting. */
export const INGEST_SILENT_MS = 90_000;

/** What the block says. `silent` is not a state the hub wrote: it is a row too old to be believed. */
export type IngestLevel = "ok" | "delayed" | "stopped" | "silent";

export function ingestLevel(ingest: Pick<Ingest, "state" | "reported_at">, now: number): IngestLevel {
  const at = Date.parse(ingest.reported_at);
  // A time that does not parse is as good as none, and a row nobody has refreshed says nothing, whatever it holds.
  if (!Number.isFinite(at) || now - at > INGEST_SILENT_MS) return "silent";
  return ingest.state;
}

export const INGEST_LOOK: Record<IngestLevel, {color: ChipColor; icon: GeneralIconName}> = {
  ok: {color: "success", icon: "check"},
  delayed: {color: "warning", icon: "warning"},
  stopped: {color: "danger", icon: "error"},
  silent: {color: "warning", icon: "warning"},
};

/** Below 20 percent the hub cuts every ceiling to a tenth, and below 12 it pauses the log stream (P5 3.4). */
export type DiskLevel = "ok" | "low" | "critical";

export function diskLevel(freePct: number): DiskLevel {
  if (freePct < 12) return "critical";
  if (freePct < 20) return "low";
  return "ok";
}

export const DISK_LOOK: Record<DiskLevel, {color: ChipColor; icon: GeneralIconName}> = {
  ok: {color: "success", icon: "check"},
  low: {color: "warning", icon: "warning"},
  critical: {color: "danger", icon: "error"},
};

export type ByteUnit = "b" | "kb" | "mb" | "gb";

/** Binary steps with the short unit names the messages carry. A fraction of a unit is kept to one digit only below 10, where it still matters. */
export function byteSize(bytes: number): {value: number; unit: ByteUnit} {
  const steps: readonly [ByteUnit, number][] = [
    ["gb", 1024 ** 3],
    ["mb", 1024 ** 2],
    ["kb", 1024],
  ];
  const n = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  for (const [unit, size] of steps) {
    if (n >= size) {
      const v = n / size;
      return {value: v < 10 ? Math.round(v * 10) / 10 : Math.round(v), unit};
    }
  }
  return {value: Math.round(n), unit: "b"};
}

/** How a node's spool reads. A node whose Heartbeat has not carried the figures has none to show, and that is not zero. */
export type SpoolState = {kind: "none"} | {kind: "ok"; bytes: number} | {kind: "dropping"; bytes: number; dropped: number};

export function spoolState(node: Pick<NodeView, "spool_bytes" | "spool_dropped_rows">): SpoolState {
  if (node.spool_bytes === undefined && node.spool_dropped_rows === undefined) return {kind: "none"};
  const bytes = node.spool_bytes ?? 0;
  const dropped = node.spool_dropped_rows ?? 0;
  return dropped > 0 ? {kind: "dropping", bytes, dropped} : {kind: "ok", bytes};
}
