import type {DomainTestResult, DomainTestStep} from "@ctrlz/api-client/hooks/domainTests.ts";

// What the Domain Test page (spec p5 10.3) works out from an answer, with no React in it. The API words nothing: `decision_ref`,
// `slot`, `location` and `traffic_cat` are the node's own numbers and references, and this file reads them.

/** The names of the response codes a person meets. Another number is shown as the number alone. */
const RCODES: Record<number, string> = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"};

export const rcodeName = (rcode: number): string | undefined => RCODES[rcode];

/** The words of `analytics.domainTest.result.rcodeText.*`; a code with no line of its own reads as the generic one. */
export const rcodeTextKey = (rcode: number): "0" | "2" | "3" | "5" | "other" => (rcode === 0 || rcode === 2 || rcode === 3 || rcode === 5 ? (String(rcode) as "0" | "2" | "3" | "5") : "other");

export type RefKind = "none" | "rule" | "service" | "filter" | "exfiltration" | "default" | "system" | "degraded";

/**
 * `wire.ParseDecisionRef`'s grammar: empty, `rule:<32 hex>`, `service:<u32>`, `filter:<u16>`, `exfiltration`, `default`, `system`,
 * `degraded`. A string that is none of them reads as `none`, so the page never words a reference it does not know.
 */
export function refKind(ref: string): RefKind {
  if (ref === "") return "none";
  if (ref === "exfiltration" || ref === "default" || ref === "system" || ref === "degraded") return ref;
  if (/^rule:[0-9a-f]{32}$/.test(ref)) return "rule";
  if (/^service:\d{1,10}$/.test(ref)) return "service";
  if (/^filter:\d{1,5}$/.test(ref)) return "filter";
  return "none";
}

export type ReasonKind = "none" | "rule" | "geo" | "service" | "filter" | "exfiltration" | "default" | "system" | "soft_disabled" | "degraded";

/**
 * Which sentence says why. The reference comes first for the two answers that share a stage with another cause: the degraded mode is
 * recorded under the Default stage (p4-nodes 7.6a), and the exfiltration check is a filter-stage decision with no filter of the profile behind it.
 */
export function reasonKind(result: Pick<DomainTestResult, "stage" | "decision_ref">): ReasonKind {
  const kind = refKind(result.decision_ref);
  if (kind === "degraded" || kind === "exfiltration") return kind;
  return result.stage;
}

/** The stage numbers of `shared/policy` (`Stage`), which `POST /feedback` takes as a context `stage`. */
const STAGE_NUMBER: Record<DomainTestResult["stage"], number> = {none: 0, rule: 1, geo: 2, service: 3, filter: 4, default: 5, system: 6, soft_disabled: 7};
export const stageNumber = (stage: DomainTestResult["stage"]): number => STAGE_NUMBER[stage];

export type CategoryGroup = "uncategorized" | "filters" | "services" | "unknown";

/** Shared contract 9.5: 0 Uncategorized, 1 to 20 the native filter categories, 101 to 112 the service categories. */
export function categoryGroup(trafficCat: number): CategoryGroup {
  if (trafficCat === 0) return "uncategorized";
  if (trafficCat >= 1 && trafficCat <= 20) return "filters";
  if (trafficCat >= 101 && trafficCat <= 112) return "services";
  return "unknown";
}

/**
 * The step of the trace that made the decision: the last step that matched in the stage the result names. A CNAME hop is level 0 and
 * has its own matches, so the last one is the name that finally decided. -1 when no step says so (a result of the system or of a
 * disabled Endpoint, which has no level of its own).
 */
export function decidingStep(trace: readonly DomainTestStep[], stage: DomainTestResult["stage"]): number {
  for (let i = trace.length - 1; i >= 0; i--) {
    const step = trace[i]!;
    if (step.hit && step.stage === stage && step.level >= 1) return i;
  }
  return -1;
}

/** The details the node writes into a trace step (`shared/policy`), as the keys of `analytics.domainTest.result.detail.*`. */
export type DetailKey = "rule" | "noRule" | "geo" | "noGeo" | "service" | "noService" | "filter" | "noFilter" | "exfiltration" | "default" | "cnameHop" | "iranian";
const DETAIL_KEYS: Record<string, DetailKey> = {
  rule: "rule",
  "no custom rule": "noRule",
  "geo rule": "geo",
  "no geo rule": "noGeo",
  filter: "filter",
  exfiltration: "exfiltration",
  "no filter": "noFilter",
  default: "default",
  "cname hop": "cnameHop",
  "iranian name: redirect acts as bypass": "iranian",
};
/** A service step writes "service" whether it matched or not, so its words come from `hit`. */
export const detailKey = (detail: string, hit: boolean): DetailKey | undefined => (detail === "service" ? (hit ? "service" : "noService") : DETAIL_KEYS[detail]);

/** The flags the node reports (`policy.Flags.Names`), as the keys of `analytics.domainTest.result.flag.*`. A name this page does not know is not shown. */
export const POLICY_FLAGS = ["location_unavailable", "do_not_log", "via_cname", "rebind_blocked", "safe_search", "deferred", "grant_refused"] as const;
export type PolicyFlag = (typeof POLICY_FLAGS)[number];
export const knownFlags = (flags: readonly string[]): PolicyFlag[] => POLICY_FLAGS.filter((f) => flags.includes(f));

/**
 * What the flag `location_unavailable` means on a result, which only the action tells (p4b-proxy 6.5 item 3): with `redirect` the location is
 * down and the node shows our temporary page instead of the site, so it is not a working Redirect; with `bypass` the location is not in the
 * set and the name was let through. Null for a result without the flag.
 */
export function locationTrouble(result: Pick<DomainTestResult, "action" | "flags">): "down" | "direct" | null {
  if (!result.flags.includes("location_unavailable")) return null;
  return result.action === "redirect" ? "down" : result.action === "bypass" ? "direct" : null;
}

/** A block whose answer leads somewhere: our block page, or the addresses of a Custom block response. */
export function blockHasAddress(result: Pick<DomainTestResult, "action" | "decision_ref" | "rcode" | "answers">): boolean {
  return shownAction(result) === "block" && result.answers.some((a) => a.type === "A" && a.data !== "0.0.0.0");
}

/**
 * Whether that address is the block page, which a real query may answer with 0.0.0.0 instead (p4b-proxy 5.7) while Domain Test, which sees no
 * connection, still shows it. `options` are those of the Endpoint's first and second profile; the node takes the Block Response of the first
 * that sets one. Only a Custom one there rules the page out: a client's or a schedule's own profile is not known here, and it can be Branded
 * under a base that is not. False until every profile has been read.
 */
export function showsBlockPage(result: Parameters<typeof blockHasAddress>[0], options: readonly ({block_response?: {mode: string} | undefined} | undefined)[]): boolean {
  if (!blockHasAddress(result) || options.includes(undefined)) return false;
  return options.find((o) => o!.block_response !== undefined)?.block_response?.mode !== "custom";
}

/** The header bits of the response, in the order a DNS tool lists them. */
export function headerFlags(result: Pick<DomainTestResult, "rd" | "ra" | "ad" | "cd">): ("rd" | "ra" | "ad" | "cd")[] {
  return (["rd", "ra", "ad", "cd"] as const).filter((k) => result[k]);
}

/** Microseconds as milliseconds with one decimal, never "0 ms" for a query that did take time. */
export const latencyMs = (us: number): number => (us > 0 ? Math.max(0.1, Math.round(us / 100) / 10) : 0);

/** What a result or a log row reads as: its action, or `cut` for an Endpoint whose DNS the node has cut (p4-nodes 7.6a). */
export type ShownAction = DomainTestResult["action"] | "cut";

/** SERVFAIL, the answer of a cut Endpoint. */
const SERVFAIL = 2;

/**
 * Whether the DNS of the Endpoint was cut for this answer. Both halves are needed: the reference `degraded` is also on the rows of a node of
 * an earlier release, which answered such a query without filtering (a fleet in an upgrade, and the rows it left), and a cut is SERVFAIL.
 * A limit (p4-nodes 7.6a): that node's answer came from the resolver, which can itself be SERVFAIL (a DNSSEC-bogus name, an authoritative
 * server that is down), and then it reads as a cut although no alert exists. The row carries nothing that tells the two apart.
 */
export const isCut = (kind: string, rcode: number): boolean => kind === "degraded" && rcode === SERVFAIL;

/**
 * A cut answer carries no action (and a log row of one carries Bypass, since a row must have one), and either word would be the opposite of
 * what happened, so the cut is read first (p5 3.1, 10.3).
 */
export const shownAction = (result: Pick<DomainTestResult, "action" | "decision_ref" | "rcode">): ShownAction => (isCut(refKind(result.decision_ref), result.rcode) ? "cut" : result.action);

/** Which report a result can carry: a blocked name may be a false positive, a bypassed one a false negative (spec 8.7). */
export function reportKind(action: ShownAction): "false_positive" | "false_negative" | undefined {
  return action === "block" ? "false_positive" : action === "bypass" ? "false_negative" : undefined;
}

/** The profile that decided: slot 2 is the second profile of the Endpoint, anything else the first (a result with no slot is the Endpoint's own). */
export function profileOfSlot(endpoint: {profile_id: string; profile2_id?: string | undefined}, slot: number): string {
  return slot === 2 && endpoint.profile2_id ? endpoint.profile2_id : endpoint.profile_id;
}

const CONTEXT_DOMAIN = /^[a-z0-9_.-]{1,253}$/;
const CONTEXT_REF = /^[a-z0-9:_-]{1,64}$/;

/**
 * The context of `POST /feedback` for a result (spec 8.7): the fields the schema bounds are sent only when they fit, so one odd value
 * never costs the report. The dialog lists exactly these.
 */
export function reportContext(input: {domain: string; endpointId: string; profileId: string; result: Pick<DomainTestResult, "action" | "stage" | "decision_ref">}) {
  const {result} = input;
  return {
    ...(CONTEXT_DOMAIN.test(input.domain) ? {domain: input.domain} : {}),
    endpoint_id: input.endpointId,
    profile_id: input.profileId,
    ...(result.action === "none" ? {} : {action: result.action}),
    stage: stageNumber(result.stage),
    ...(CONTEXT_REF.test(result.decision_ref) ? {ref: result.decision_ref} : {}),
  };
}
