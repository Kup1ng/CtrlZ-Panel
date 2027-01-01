import type {BundleRow, NodeBundleRow, UpdateRow} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {UPDATE_CLASSES} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {describe, expect, it} from "vitest";

import {
  alertKey,
  alertsOfKinds,
  bundleExpired,
  canActivate,
  canFetchNow,
  canRollback,
  chunkCount,
  classKind,
  commandVersion,
  errorKey,
  groupByKind,
  hasOwnSwitch,
  hasVersions,
  nodeCommand,
  nodeKindState,
  nodeRootStatus,
  orderedClasses,
  rollbackFailed,
  rollbackRunning,
  sizeParts,
  rotationCommands,
  trustLevel,
  uploadFit,
  uploadWay,
  worstTrust,
} from "./opsParts.ts";

// p6-ops 6.1, 6.2, 7.3, 4.2 and 10.2: what the Updates, Bundles, Trust and Versions pages decide before they draw.

const NOW = Date.parse("2026-12-04T10:00:00Z");
const row = (over: Partial<UpdateRow> & Pick<UpdateRow, "class">): UpdateRow => ({state: "ok", enabled: true, online: true, path: "bundle", failures: 0, ...over});
const bundle = (over: Partial<BundleRow>): BundleRow => ({
  id: `b-${over.kind ?? "geoip"}-${over.version ?? 1}`,
  kind: "geoip",
  version: 1,
  origin: "upload",
  signer: "offline",
  size_bytes: 10,
  state: "staged",
  built_at: "2026-12-01T00:00:00Z",
  ...over,
});

describe("classes", () => {
  it("maps a class to the kind its page upload carries, and sends panel and certificate elsewhere", () => {
    expect(classKind("os")).toBe("os_debs");
    expect(classKind("geoip")).toBe("geoip");
    expect(classKind("panel")).toBeNull();
    expect(classKind("certificate")).toBeNull();
    expect(uploadWay("panel")).toBe("host");
    expect(uploadWay("certificate")).toBe("certificates");
    expect(uploadWay("xray")).toBe("page");
  });

  it("offers Fetch now only to a class that has a source and is not the certificate class", () => {
    expect(canFetchNow(row({class: "geoip"}))).toBe(true);
    expect(canFetchNow(row({class: "xray", online: false}))).toBe(false);
    // `certificate` is always refused by the route (`class_offline_only`), whatever its `online` says.
    expect(canFetchNow(row({class: "certificate", online: true}))).toBe(false);
  });

  it("gives every class but certificate its own switch", () => {
    expect(UPDATE_CLASSES.filter((c) => !hasOwnSwitch(c))).toEqual(["certificate"]);
  });

  // Mutation: the version lines drawn for `certificate` again, which would say "nothing yet" beside a certificate that is in use.
  it("draws the version lines for every class but certificate", () => {
    expect(UPDATE_CLASSES.filter((c) => !hasVersions(c))).toEqual(["certificate"]);
  });

  it("orders the classes as the matrix does and drops one it does not know", () => {
    const shuffled = [...UPDATE_CLASSES].reverse().map((c) => row({class: c}));
    const unknown = {...row({class: "geoip"}), class: "future"} as unknown as UpdateRow;
    expect(orderedClasses([...shuffled, unknown]).map((r) => r.class)).toEqual([...UPDATE_CLASSES]);
  });

  it("words a code it knows and gives the generic line to one it does not, never the raw code", () => {
    expect(errorKey("signature")).toBe("lastError.signature");
    expect(errorKey("acme_rate_limited")).toBe("acmeError.acme_rate_limited");
    expect(errorKey("something_new")).toBe("lastError.unknown");
    expect(errorKey("no_source")).toBe("lastError.no_source");
    expect(errorKey("intake_key_missing")).toBe("acmeError.intake_key_missing");
    expect(errorKey(undefined)).toBeNull();
  });
});

describe("alerts", () => {
  const at = (id: string, kind: string, severity: "critical" | "warning" | "info", created: string, extra: object = {}) => ({id, kind, severity, created_at: created, ...extra});
  it("lists the open alerts of the kinds asked for, critical first and then newest first", () => {
    const list = [
      at("a", "update_failed", "warning", "2026-12-01T00:00:00Z"),
      at("b", "update_stale", "critical", "2026-11-01T00:00:00Z"),
      at("c", "update_failed", "warning", "2026-12-03T00:00:00Z"),
      at("d", "sms_gateway", "critical", "2026-12-03T00:00:00Z"),
      at("e", "update_failed", "warning", "2026-12-03T00:00:00Z", {resolved_at: "2026-12-03T01:00:00Z"}),
    ];
    expect(alertsOfKinds(list, ["update_failed", "update_stale"]).map((a) => a.id)).toEqual(["b", "c", "a"]);
  });
  it("reads a key that is short text and nothing else", () => {
    expect(alertKey(at("a", "update_failed", "warning", "x", {params: {key: "geoip"}}))).toBe("geoip");
    expect(alertKey(at("a", "update_failed", "warning", "x", {params: {key: 7}}))).toBeNull();
    expect(alertKey(at("a", "update_failed", "warning", "x", {params: {key: "k".repeat(65)}}))).toBeNull();
  });
});

describe("bundles", () => {
  // O13-r2-1: the route accepts a staged row of a binary kind only; a data kind is `kind_refused` and a previous row is `bundle_state`.
  it("offers Activate for a staged row of a binary kind and for no other row", () => {
    for (const kind of ["node", "xray", "unbound", "os_debs"] as const) {
      expect(canActivate({kind, state: "staged"}), kind).toBe(true);
      expect(canActivate({kind, state: "previous"}), `${kind} previous`).toBe(false);
      expect(canActivate({kind, state: "active"}), `${kind} active`).toBe(false);
      expect(canActivate({kind, state: "failed"}), `${kind} failed`).toBe(false);
    }
    for (const kind of ["filters", "services", "geoip", "dnsroot"] as const) expect(canActivate({kind, state: "staged"}), `${kind} staged`).toBe(false);
  });

  it("offers no rollback for services, whose sources a person returns one at a time in the Catalogue", () => {
    const active = bundle({kind: "services", version: 5, state: "active"});
    expect(canRollback(active, [active, bundle({kind: "services", version: 4, state: "previous"})])).toBe(false);
  });

  it("rolls back only an active row of a kind with an importer, and only with a previous row to go back to", () => {
    const active = bundle({kind: "geoip", version: 5, state: "active"});
    const previous = bundle({kind: "geoip", version: 4, state: "previous"});
    expect(canRollback(active, [active, previous])).toBe(true);
    expect(canRollback(active, [active])).toBe(false);
    expect(canRollback(previous, [active, previous])).toBe(false);
    // dnsroot keeps the previous file on the node itself: the route refuses it (`kind_refused`).
    const root = bundle({kind: "dnsroot", version: 9, state: "active"});
    expect(canRollback(root, [root, bundle({kind: "dnsroot", version: 8, state: "previous"})])).toBe(false);
    // A previous row of another kind is not this kind's.
    expect(canRollback(active, [active, bundle({kind: "filters", version: 3, state: "previous"})])).toBe(false);
  });

  // Catches a page that shows one class's failed rollback over another kind, any error as a failed rollback, or a kind that has no rollback.
  it("tells a failed rollback from the class row of the same kind only", () => {
    const failed = [row({class: "geoip", rollback_error: "root_expired"}), row({class: "filters", last_error: "unreachable"}), row({class: "services", rollback_error: "held"})];
    expect(rollbackFailed("geoip", failed)).toBe(true);
    expect(rollbackFailed("filters", failed)).toBe(false);
    expect(rollbackFailed("services", failed)).toBe(false);
    expect(rollbackFailed("geoip", [row({class: "geoip"})])).toBe(false);
    expect(rollbackFailed("geoip", undefined)).toBe(false);
  });

  // Catches a page that keeps Rollback on while one runs, turns it off for another kind, or reads a failed one as running.
  it("tells a running rollback from the class row of the same kind only", () => {
    const running = [row({class: "geoip", rollback_running: true}), row({class: "filters", rollback_error: "held"}), row({class: "services", rollback_running: true})];
    expect(rollbackRunning("geoip", running)).toBe(true);
    expect(rollbackRunning("filters", running)).toBe(false);
    expect(rollbackRunning("services", running)).toBe(false);
    expect(rollbackFailed("geoip", running)).toBe(false);
    expect(rollbackRunning("geoip", undefined)).toBe(false);
  });

  it("groups by kind in the order of the kinds, newest version first, and leaves empty kinds out", () => {
    const groups = groupByKind([bundle({kind: "xray", version: 2}), bundle({kind: "geoip", version: 1}), bundle({kind: "geoip", version: 3}), bundle({kind: "xray", version: 1})]);
    expect(groups.map((g) => g.kind)).toEqual(["geoip", "xray"]);
    expect(groups[0]!.rows.map((r) => r.version)).toEqual([3, 1]);
  });

  it("calls a bundle expired from the instant of its expiry", () => {
    expect(bundleExpired({expires_at: "2026-12-04T10:00:00Z"}, NOW)).toBe(true);
    expect(bundleExpired({expires_at: "2026-12-04T10:00:01Z"}, NOW)).toBe(false);
    expect(bundleExpired({}, NOW)).toBe(false);
  });
});

describe("sizes and the upload", () => {
  it("picks the unit and rounds to one decimal", () => {
    expect(sizeParts(0)).toEqual({value: 0, unit: "B"});
    expect(sizeParts(1023)).toEqual({value: 1023, unit: "B"});
    expect(sizeParts(1024)).toEqual({value: 1, unit: "KiB"});
    expect(sizeParts(1_572_864)).toEqual({value: 1.5, unit: "MiB"});
    expect(sizeParts(268_435_456)).toEqual({value: 256, unit: "MiB"});
    expect(sizeParts(5 * 1024 ** 3)).toEqual({value: 5, unit: "GiB"});
  });

  it("takes 256 MiB exactly and sends one byte more to the host command", () => {
    expect(uploadFit(268_435_456)).toBe("ok");
    expect(uploadFit(268_435_457)).toBe("too_large");
    expect(uploadFit(0)).toBe("empty");
    expect(uploadFit(1)).toBe("ok");
  });

  it("counts chunks of 1 MiB with a shorter last one", () => {
    expect(chunkCount(1)).toBe(1);
    expect(chunkCount(1_048_576)).toBe(1);
    expect(chunkCount(1_048_577)).toBe(2);
    expect(chunkCount(268_435_456)).toBe(256);
  });
});

describe("trust", () => {
  const day = 86_400_000;
  const after = (days: number) => new Date(NOW + days * day).toISOString();
  it("is ok above 90 days, expiring at 90, critical at 30 and expired from the instant", () => {
    expect(trustLevel(after(91), NOW)).toBe("ok");
    expect(trustLevel(after(90), NOW)).toBe("expiring");
    expect(trustLevel(after(31), NOW)).toBe("expiring");
    expect(trustLevel(after(30), NOW)).toBe("critical");
    expect(trustLevel(after(1), NOW)).toBe("critical");
    expect(trustLevel(new Date(NOW).toISOString(), NOW)).toBe("expired");
    expect(trustLevel(after(-3), NOW)).toBe("expired");
  });
  it("shows the worst of the root and every grant", () => {
    expect(worstTrust(after(400), [{expires_at: after(300)}, {expires_at: after(20)}], NOW)).toBe("critical");
    expect(worstTrust(after(400), [], NOW)).toBe("ok");
    expect(worstTrust(after(40), [{expires_at: after(-1)}], NOW)).toBe("expired");
  });
  it("calls a node behind only when its root is lower than the panel's", () => {
    expect(nodeRootStatus(3, 3)).toBe("current");
    expect(nodeRootStatus(4, 3)).toBe("current");
    expect(nodeRootStatus(2, 3)).toBe("behind");
    expect(nodeRootStatus(undefined, 3)).toBe("unknown");
  });
  // Mutations caught: the --chain files dropped or counted wrong, so the offline tool makes a version the panel does not take; an --out name,
  // or an install command, that is not the next version.
  it("builds the rotation from the version 1 file, every installed rotation and the next version", () => {
    expect(rotationCommands(1).rotate).toBe("ctrlz-root rotate --root root.json --key KEY_A --key KEY_B --out root-2.json");
    expect(rotationCommands(1).install).toBe("sudo ctrlz root install root-2.json");
    expect(rotationCommands(3).rotate).toBe("ctrlz-root rotate --root root.json --chain root-2.json --chain root-3.json --key KEY_A --key KEY_B --out root-4.json");
    expect(rotationCommands(3).install).toBe("sudo ctrlz root install root-4.json");
  });
});

describe("a node's versions", () => {
  const n = (over: Partial<NodeBundleRow>): NodeBundleRow => ({kind: "xray", ...over});
  it("gives the exact command of a kind once its bundle is ready and newer than what runs", () => {
    expect(nodeCommand(n({kind: "xray", tag: "v26.11.9", fetched: 4, fetch_state: "ready", installed: 3}))).toBe("sudo ctrlz-node upgrade xray v26.11.9");
    expect(nodeCommand(n({kind: "unbound", fetched: 7, fetch_state: "ready"}))).toBe("sudo ctrlz-node upgrade unbound 7");
    expect(nodeCommand(n({kind: "os_debs", fetched: 12, fetch_state: "ready", installed: 11}))).toBe("sudo ctrlz-node upgrade os 12");
    expect(nodeCommand(n({kind: "node", fetched: 9, fetch_state: "ready", installed: 8}))).toBe("sudo ctrlz-node upgrade 9");
  });
  it("gives none while fetching, after a failure, when it already runs, and for the kinds the agent installs by itself", () => {
    expect(nodeCommand(n({kind: "xray", fetched: 4, fetch_state: "fetching"}))).toBeNull();
    expect(nodeCommand(n({kind: "xray", fetched: 4, fetch_state: "failed"}))).toBeNull();
    expect(nodeCommand(n({kind: "xray", fetched: 4, fetch_state: "ready", installed: 4}))).toBeNull();
    expect(nodeCommand(n({kind: "geoip", fetched: 4, fetch_state: "ready"}))).toBeNull();
    expect(nodeCommand(n({kind: "dnsroot", fetched: 4, fetch_state: "ready"}))).toBeNull();
  });
  it("names the command's version by tag first, then by the fetched number, then by the wanted one", () => {
    expect(commandVersion(n({tag: "v1", fetched: 2, wanted: 3}))).toBe("v1");
    expect(commandVersion(n({fetched: 2, wanted: 3}))).toBe("2");
    expect(commandVersion(n({wanted: 3}))).toBe("3");
    expect(commandVersion(n({}))).toBeNull();
  });
  it("puts a row in one state", () => {
    expect(nodeKindState(n({fetch_state: "failed", fetched: 2}))).toBe("failed");
    expect(nodeKindState(n({fetch_state: "fetching", wanted: 2}))).toBe("fetching");
    expect(nodeKindState(n({fetch_state: "ready", fetched: 2, installed: 1}))).toBe("ready");
    expect(nodeKindState(n({fetch_state: "ready", fetched: 2, installed: 2}))).toBe("installed");
    expect(nodeKindState(n({installed: 2}))).toBe("installed");
    expect(nodeKindState(n({wanted: 2}))).toBe("wanted");
    expect(nodeKindState(n({}))).toBe("none");
  });
});
