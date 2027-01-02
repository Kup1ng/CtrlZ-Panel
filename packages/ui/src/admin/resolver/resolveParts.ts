import type {NodeResolver, ResolveMode, ResolverHealth, ResolverRequest, RuleMatchType, UpstreamKind} from "@ctrlz/api-client/admin/hooks/resolver.ts";
import {RESOLVER_MAX_GROUPS, RESOLVER_MAX_RULES, RESOLVER_MAX_UPSTREAMS} from "@ctrlz/api-client/admin/hooks/resolver.ts";

// The draft of a node's resolver document (p4b-proxy 8.1, 8.2) and the pure rules around it: the draft from the server's document and the
// request from the draft, the order of rows, the checks the page can make before it asks the route, and the comparison that says whether the
// admin changed anything. No React here, so each rule has a unit test.

export const MODES = ["recursive", "upstream", "hybrid"] as const satisfies readonly ResolveMode[];
export const KINDS = ["udp", "doh", "dot", "doq"] as const satisfies readonly UpstreamKind[];
export const MATCH_TYPES = ["domain", "suffix", "geosite", "qtype", "tld"] as const satisfies readonly RuleMatchType[];

export const DEFAULT_TIMEOUT_MS = 2000;
export const DEFAULT_HEALTH_S = 30;
/** The grammar of a group name (the route's `validGroupName`): a lower case letter or digit, then letters, digits, hyphen and underscore. */
export const GROUP_NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/;

export type UpstreamDraft = {
  /** A key for React and for the order: never sent. */
  key: string;
  /** The id of a stored upstream, kept through the save so the node's health history of it stays. Absent for a row the admin added. */
  id?: string;
  kind: UpstreamKind;
  address: string;
  bootstrap_ip: string;
  tls_name: string;
  timeout_ms: string;
  health_interval_s: string;
  trusted: boolean;
  via_location_id: string;
  /** What the node last reported of this upstream, for the row's health. Not part of what is compared or sent. */
  health?: ResolverHealth | undefined;
};
export type GroupDraft = {key: string; name: string; upstreams: UpstreamDraft[]};
export type RuleDraft = {key: string; final: boolean; match_type: RuleMatchType; match_value: string; group: string};
export type Draft = {mode: ResolveMode; groups: GroupDraft[]; rules: RuleDraft[]};

let counter = 0;
/** A key that no other row of the page has. */
export const newKey = (): string => `k${++counter}`;

export const newUpstream = (kind: UpstreamKind = "doh"): UpstreamDraft => ({
  key: newKey(),
  kind,
  address: "",
  bootstrap_ip: "",
  tls_name: "",
  timeout_ms: "",
  health_interval_s: "",
  trusted: false,
  via_location_id: "",
});
export const newGroup = (name = ""): GroupDraft => ({key: newKey(), name, upstreams: [newUpstream()]});
export const newRule = (group = ""): RuleDraft => ({key: newKey(), final: false, match_type: "suffix", match_value: "", group});

export function draftOf(doc: NodeResolver): Draft {
  return {
    mode: doc.mode,
    groups: doc.groups.map((g) => ({
      key: newKey(),
      name: g.name,
      upstreams: g.upstreams.map((u) => ({
        key: newKey(),
        id: u.id,
        kind: u.kind,
        address: u.address,
        bootstrap_ip: u.bootstrap_ip ?? "",
        tls_name: u.tls_name ?? "",
        timeout_ms: String(u.timeout_ms),
        health_interval_s: String(u.health_interval_s),
        trusted: u.trusted,
        via_location_id: u.via_location_id ?? "",
        health: u.health,
      })),
    })),
    rules: doc.rules.map((r) => ({key: newKey(), final: r.final_default === true, match_type: r.match_type ?? "suffix", match_value: r.match_value ?? "", group: r.group})),
  };
}

const intOf = (text: string): number | undefined => {
  const trimmed = text.trim();
  return /^\d{1,9}$/.test(trimmed) ? Number(trimmed) : undefined;
};
const some = <T,>(value: T | "" | undefined): value is T => value !== undefined && value !== "";

/** The body of `PUT /nodes/{id}/resolver`. A field left empty is left out, so the route's default applies (2000 ms, 30 s). */
export function requestOf(draft: Draft): ResolverRequest {
  return {
    mode: draft.mode,
    groups: draft.groups.map((g) => ({
      name: g.name.trim(),
      upstreams: g.upstreams.map((u) => {
        const bootstrap = u.bootstrap_ip.trim();
        const tls = u.tls_name.trim();
        const timeout = intOf(u.timeout_ms);
        const health = intOf(u.health_interval_s);
        return {
          ...(u.id ? {id: u.id} : {}),
          kind: u.kind,
          address: u.address.trim(),
          ...(some(bootstrap) && u.kind !== "udp" ? {bootstrap_ip: bootstrap} : {}),
          ...(some(tls) && u.kind !== "udp" ? {tls_name: tls} : {}),
          ...(timeout !== undefined ? {timeout_ms: timeout} : {}),
          ...(health !== undefined ? {health_interval_s: health} : {}),
          trusted: u.trusted,
          // A location is for DoH only (8.3): a row that was turned into another kind drops it, and the route would refuse it.
          ...(u.kind === "doh" && u.via_location_id ? {via_location_id: u.via_location_id} : {}),
        };
      }),
    })),
    rules: draft.rules.map((r) => (r.final ? {group: r.group, final_default: true} : {match_type: r.match_type, match_value: r.match_value.trim(), group: r.group})),
  };
}

/** The request the stored document would make: what "nothing changed" means. The route fills a numeric host's bootstrap address and the two timers, and the document the page reads back has them. */
export const requestOfDoc = (doc: NodeResolver): ResolverRequest => requestOf(draftOf(doc));

/** One string for a request: the same document gives the same string whatever the order the keys were built in. */
export function canon(request: ResolverRequest): string {
  return JSON.stringify(request, (_key, value: unknown) => {
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
    }
    return value;
  });
}

/** Whether the draft differs from the stored document. */
export const isDirty = (draft: Draft, doc: NodeResolver): boolean => canon(requestOf(draft)) !== canon(requestOfDoc(doc));

/** Moves the item at `from` to `to` (both inside the list); a move to the same place or outside it returns the list as it is. */
export function moveItem<T>(list: readonly T[], from: number, to: number): T[] {
  if (from === to || from < 0 || to < 0 || from >= list.length || to >= list.length) return [...list];
  const next = [...list];
  const [item] = next.splice(from, 1);
  next.splice(to, 0, item as T);
  return next;
}

export const upstreamCount = (draft: Draft): number => draft.groups.reduce((n, g) => n + g.upstreams.length, 0);
export const canAddGroup = (draft: Draft): boolean => draft.groups.length < RESOLVER_MAX_GROUPS;
export const canAddUpstream = (draft: Draft): boolean => upstreamCount(draft) < RESOLVER_MAX_UPSTREAMS;
export const canAddRule = (draft: Draft): boolean => draft.rules.length < RESOLVER_MAX_RULES;

/** The name a group shows when the admin has not typed one yet. */
export const groupNames = (draft: Draft): string[] => draft.groups.map((g) => g.name.trim()).filter((n) => n !== "");

export type DraftProblem = {field: string; code: "required" | "invalid" | "duplicate" | "needs_upstream" | "unknown" | "not_last" | "empty" | "exceeded" | "out_of_range"};

/**
 * The first thing the page can see is wrong, as the field the input is named by (the route's path of it: `groups/0/upstreams/1/address`) and a
 * field code the admin texts have a line for. The route judges again and is the authority; this saves a round trip and the fresh code
 * for the mistakes a person makes most (an empty address, a rule that names no group).
 */
export function checkDraft(draft: Draft): DraftProblem | null {
  if (draft.mode !== "recursive" && upstreamCount(draft) === 0) return {field: "groups", code: "needs_upstream"};
  if (upstreamCount(draft) > RESOLVER_MAX_UPSTREAMS) return {field: "groups", code: "exceeded"};
  if (draft.groups.length > RESOLVER_MAX_GROUPS) return {field: "groups", code: "exceeded"};
  if (draft.rules.length > RESOLVER_MAX_RULES) return {field: "rules", code: "exceeded"};
  const seen = new Set<string>();
  for (const [gi, g] of draft.groups.entries()) {
    const name = g.name.trim();
    if (!GROUP_NAME.test(name)) return {field: `groups/${gi}/name`, code: name === "" ? "required" : "invalid"};
    if (seen.has(name)) return {field: `groups/${gi}/name`, code: "duplicate"};
    seen.add(name);
    if (g.upstreams.length === 0) return {field: `groups/${gi}/upstreams`, code: "empty"};
    for (const [ui, u] of g.upstreams.entries()) {
      const at = `groups/${gi}/upstreams/${ui}`;
      if (u.address.trim() === "") return {field: `${at}/address`, code: "required"};
      if (u.kind !== "udp" && u.bootstrap_ip.trim() === "" && !isAddressHost(u.address)) return {field: `${at}/bootstrap_ip`, code: "required"};
      for (const f of ["timeout_ms", "health_interval_s"] as const) {
        if (u[f].trim() !== "" && intOf(u[f]) === undefined) return {field: `${at}/${f}`, code: "invalid"};
      }
      const t = intOf(u.timeout_ms);
      if (t !== undefined && (t < 1 || t > 60_000)) return {field: `${at}/timeout_ms`, code: "out_of_range"};
      const h = intOf(u.health_interval_s);
      if (h !== undefined && (h < 1 || h > 3600)) return {field: `${at}/health_interval_s`, code: "out_of_range"};
    }
  }
  const names = new Set(groupNames(draft));
  for (const [ri, r] of draft.rules.entries()) {
    const at = `rules/${ri}`;
    if (r.final && ri !== draft.rules.length - 1) return {field: `${at}/final_default`, code: "not_last"};
    if (!r.final && r.match_value.trim() === "") return {field: `${at}/match_value`, code: "required"};
    if (!names.has(r.group.trim())) return {field: `${at}/group`, code: r.group === "" ? "required" : "unknown"};
  }
  return null;
}

/** Whether the host of an upstream address is itself an address, which then needs no separate bootstrap address (the route fills it in). */
export function isAddressHost(address: string): boolean {
  const hostport = address.trim().split("/")[0] ?? "";
  const host = hostport.startsWith("[") ? hostport.slice(1, hostport.indexOf("]")) : hostport.includes(":") && hostport.indexOf(":") === hostport.lastIndexOf(":") ? hostport.slice(0, hostport.indexOf(":")) : hostport;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || (host.includes(":") && /^[0-9a-fA-F:.]+$/.test(host));
}

/**
 * A rule can only be written for a group that exists; a renamed group moves its rules with it. Clearing the name field first is how a
 * name is retyped, so the rules then keep the old name (the page shows them with no group chosen) and the first letter typed after it takes
 * them back: they are the rules that name no group of the draft, when the group being edited is the only one with a blank name and they
 * all name one group. Two blank groups or two vanished names would leave the choice a guess, so then nothing moves.
 */
export function renameGroup(draft: Draft, index: number, name: string): Draft {
  const next = name.trim();
  let from = draft.groups[index]?.name.trim() ?? "";
  if (from === "") {
    const blank = draft.groups.filter((g) => g.name.trim() === "").length;
    const named = new Set(draft.groups.map((g) => g.name.trim()));
    const lost = new Set(draft.rules.map((r) => r.group).filter((g) => g !== "" && !named.has(g)));
    from = blank === 1 && lost.size === 1 ? [...lost][0]! : "";
  }
  return {
    ...draft,
    groups: draft.groups.map((g, i) => (i === index ? {...g, name} : g)),
    rules: from === "" || next === "" ? draft.rules : draft.rules.map((r) => (r.group === from ? {...r, group: next} : r)),
  };
}

/** A removed group takes its rules' target with it: those rules name no group until the admin picks another (the check says so). */
export function removeGroup(draft: Draft, index: number): Draft {
  const gone = draft.groups[index]?.name.trim() ?? "";
  return {
    ...draft,
    groups: draft.groups.filter((_, i) => i !== index),
    rules: gone === "" ? draft.rules : draft.rules.map((r) => (r.group === gone ? {...r, group: ""} : r)),
  };
}

/** Health of a path as a word the page translates: not reported, up or down. */
export const healthState = (h: ResolverHealth | undefined): "unknown" | "up" | "down" => (h === undefined ? "unknown" : h.healthy ? "up" : "down");
