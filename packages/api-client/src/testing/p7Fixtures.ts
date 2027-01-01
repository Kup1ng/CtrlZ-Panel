import type {components as Admin} from "../generated/admin";
import type {components as Panel} from "../generated/panel";

// Typed fixtures of the P7 admin and tenant routes (p7-admin-ops 4 to 10), for the mock mode of the e2e specs and the unit tests. Each one is the schema of the
// generated documents, so a contract change that breaks a fixture breaks `tsc` and not a test at run time. Numbers, ids and phones are invented; no phone is a real
// subscriber's, and no text names a product of another vendor.

type A = Admin["schemas"];
type P = Panel["schemas"];

export type TenantView = A["TenantView"];
export type Plan = A["Plan"];
export type AdminIpClaim = A["AdminIpClaim"];
export type AdminErasure = A["AdminErasure"];
export type AdminAnnouncement = A["AdminAnnouncement"];
export type MaintenanceSettings = A["MaintenanceSettings"];
export type AdminFeedbackItem = A["AdminFeedbackItem"];
export type BackupView = A["BackupView"];
export type UpgradeView = A["UpgradeView"];
export type AccountPlan = P["AccountPlan"];
export type FeedbackItem = P["FeedbackItem"];

let counter = 0;
/** A UUID made from a counter: the ids of one run are distinct and a failure names the same row on every run of the same test. */
export const p7Id = (): string => `00000000-0000-4000-8000-${String(900_000 + ++counter).padStart(12, "0")}`;

/** Two tenants every two-tenant case needs: a child id of B asked through A's path must be 404 and change nothing of B. */
export const TENANT_A = "00000000-0000-4000-8000-0000000a0001";
export const TENANT_B = "00000000-0000-4000-8000-0000000b0001";
export const USER_A = "00000000-0000-4000-8000-0000000a1001";
export const USER_B = "00000000-0000-4000-8000-0000000b1001";
export const PLAN_FREE = "00000000-0000-4000-8000-0000000c0001";
export const PLAN_PLUS = "00000000-0000-4000-8000-0000000c0002";

export const LIMIT_KEYS = [
  "max_profiles",
  "max_endpoints",
  "max_clients_per_endpoint",
  "max_authorized_ips",
  "max_api_tokens",
  "max_rules_per_request",
  "max_rules_per_profile",
  "max_wildcards_per_profile",
  "max_realtime_sessions",
  "max_publishes_per_hour",
  "max_ip_claims",
  "max_log_rows_per_day",
] as const;

const BASE_LIMITS = {
  max_profiles: 5,
  max_endpoints: 10,
  max_clients_per_endpoint: 50,
  max_authorized_ips: 20,
  max_api_tokens: 5,
  max_rules_per_request: 500,
  max_rules_per_profile: 1000,
  max_wildcards_per_profile: 100,
  max_realtime_sessions: 3,
  max_publishes_per_hour: 120,
  max_ip_claims: 8,
  max_log_rows_per_day: 60_000_000,
};

export function planFixture(over: Partial<Plan> = {}): Plan {
  return {
    id: PLAN_FREE,
    name: "Basic",
    description: "The plan of everyone who registers.",
    is_default: true,
    tenants: 2,
    ...BASE_LIMITS,
    created_at: "2026-11-01T08:00:00Z",
    updated_at: "2026-11-01T08:00:00Z",
    ...over,
  };
}

export function plusPlanFixture(over: Partial<Plan> = {}): Plan {
  return planFixture({
    id: PLAN_PLUS,
    name: "Plus",
    description: "More room for a family.",
    is_default: false,
    tenants: 0,
    max_profiles: 20,
    max_endpoints: 40,
    max_clients_per_endpoint: 200,
    ...over,
  });
}

/** `used` of each limit for a tenant with a few of everything; `max_rules_per_request` and the log ceiling have none (7.4). `custom` is the override of a limit: the limit of a view is the effective one, so it is that value and not the plan's. */
function usageFor(plan: Plan, over: Partial<Record<(typeof LIMIT_KEYS)[number], number>>, custom: Partial<Record<(typeof LIMIT_KEYS)[number], number>>): TenantView["limits"] {
  const used: Record<(typeof LIMIT_KEYS)[number], number | undefined> = {
    max_profiles: 2,
    max_endpoints: 3,
    max_clients_per_endpoint: 12,
    max_authorized_ips: 4,
    max_api_tokens: 1,
    max_rules_per_request: undefined,
    max_rules_per_profile: 40,
    max_wildcards_per_profile: 3,
    max_realtime_sessions: 0,
    max_publishes_per_hour: 6,
    max_ip_claims: 1,
    max_log_rows_per_day: undefined,
  };
  return LIMIT_KEYS.map((key) => {
    const u = over[key] ?? used[key];
    return {key, limit: custom[key] ?? plan[key], custom: custom[key] !== undefined, ...(u === undefined ? {} : {used: u})};
  });
}

export function tenantFixture(over: Partial<TenantView> = {}): TenantView {
  const plan = planFixture();
  return {
    tenant_id: TENANT_A,
    user_id: USER_A,
    phone_e164: "+989120001001",
    locale: "fa",
    status: "active",
    admin_hold: false,
    created_at: "2026-11-10T08:00:00Z",
    last_login_at: "2026-12-10T09:30:00Z",
    security: {password_set: true, totp_enabled: false, live_passkeys: 0, enforce_passkey: false, live_sessions: 2, live_api_tokens: 1},
    plan_id: plan.id,
    plan_name: plan.name,
    has_overrides: false,
    entitlements: Object.fromEntries(LIMIT_KEYS.map((k) => [k, null])) as TenantView["entitlements"],
    limits: usageFor(plan, {}, {}),
    endpoints: [
      {id: "00000000-0000-4000-8000-0000000a2001", type: "router", admin_state: "enabled", admin_hold: false, first_query_at: "2026-11-11T08:00:00Z", last_query_at: "2026-12-11T20:00:00Z"},
      {id: "00000000-0000-4000-8000-0000000a2002", type: "phone", admin_state: "enabled", admin_hold: false},
    ],
    claims: [],
    locked_profiles: [{id: "00000000-0000-4000-8000-0000000a3001", name: "Kids", kind: "kids", locked_at: "2026-12-01T10:00:00Z"}],
    open_feedback: 1,
    events: [{id: "00000000-0000-4000-8000-0000000a4001", action: "tenant.suspend", reason: "support", at: "2026-11-20T10:00:00Z"}],
    delete_undo_until: "2026-12-19T10:00:00Z",
    ...over,
  };
}

/** The tenant of another account: a different plan with overrides, a TOTP, a claim and a hold, so a leak of any of it shows in a two-tenant case. */
export function tenantBFixture(over: Partial<TenantView> = {}): TenantView {
  const plus = plusPlanFixture();
  return tenantFixture({
    tenant_id: TENANT_B,
    user_id: USER_B,
    phone_e164: "+989350002002",
    locale: "en",
    plan_id: plus.id,
    plan_name: plus.name,
    has_overrides: true,
    entitlements: {...tenantFixture().entitlements, max_profiles: 50},
    limits: usageFor(plus, {max_profiles: 30}, {max_profiles: 50}),
    security: {password_set: true, totp_enabled: true, live_passkeys: 1, enforce_passkey: false, live_sessions: 1, live_api_tokens: 0},
    endpoints: [{id: "00000000-0000-4000-8000-0000000b2001", type: "router", admin_state: "enabled", admin_hold: false}],
    locked_profiles: [],
    open_feedback: 0,
    events: [],
    ...over,
  });
}

export function claimFixture(over: Partial<AdminIpClaim> = {}): AdminIpClaim {
  return {
    id: p7Id(),
    tenant_id: TENANT_A,
    tenant_phone_e164: "+989120001001",
    endpoint_id: "00000000-0000-4000-8000-0000000a2001",
    cidr: "203.0.113.0/24",
    state: "active",
    source: "manual",
    approved_by_admin: false,
    overlaps: false,
    created_at: "2026-12-05T08:00:00Z",
    ...over,
  };
}

export function erasureFixture(over: Partial<AdminErasure> = {}): AdminErasure {
  return {id: p7Id(), tenant_id: p7Id(), requested_at: "2026-12-08T08:00:00Z", requested_by: "user", keep_analytics: false, overdue: false, ...over};
}

export function adminAnnouncementFixture(over: Partial<AdminAnnouncement> = {}): AdminAnnouncement {
  return {
    id: p7Id(),
    audience: "all",
    severity: "info",
    banner: false,
    title: "Scheduled work",
    title_en: "Scheduled work",
    body: "The statistics page will be slow tonight.",
    body_en: "The statistics page will be slow tonight.",
    starts_at: "2026-12-12T00:00:00Z",
    state: "live",
    created_at: "2026-12-10T08:00:00Z",
    updated_at: "2026-12-10T08:00:00Z",
    ...over,
  };
}

export function maintenanceFixture(over: Partial<MaintenanceSettings> = {}): MaintenanceSettings {
  return {analytics: false, active: false, ...over};
}

export function feedbackFixture(over: Partial<AdminFeedbackItem> = {}): AdminFeedbackItem {
  return {
    tenant_id: TENANT_A,
    id: p7Id(),
    kind: "contact",
    status: "new",
    body: "My router shows the wrong address after a restart.",
    created_at: "2026-12-09T08:00:00Z",
    updated_at: "2026-12-09T08:00:00Z",
    ...over,
  };
}

export function accountPlanFixture(over: Partial<AccountPlan> = {}): AccountPlan {
  return {
    plan: {name: "Basic", description: "The plan of everyone who registers."},
    limits: [
      {key: "max_profiles", limit: 5, custom: false, used: 2},
      {key: "max_endpoints", limit: 10, custom: false, used: 3},
      {key: "max_clients_per_endpoint", limit: 50, custom: false, used: 12, per: "Home router"},
      {key: "max_authorized_ips", limit: 20, custom: true, used: 4, per: "Home router"},
      {key: "max_api_tokens", limit: 5, custom: false, used: 1},
      {key: "max_rules_per_request", limit: 500, custom: false},
      {key: "max_rules_per_profile", limit: 1000, custom: false, used: 40, per: "Kids"},
      {key: "max_wildcards_per_profile", limit: 100, custom: false, used: 3, per: "Kids"},
      {key: "max_realtime_sessions", limit: 3, custom: false, used: 0},
      {key: "max_publishes_per_hour", limit: 120, custom: false},
      {key: "max_ip_claims", limit: 8, custom: false, used: 1},
      {key: "max_log_rows_per_day", limit: 60_000_000, custom: false},
    ],
    ...over,
  };
}

export function tenantFeedbackFixture(over: Partial<FeedbackItem> = {}): FeedbackItem {
  return {id: p7Id(), kind: "contact", status: "new", body: "My router shows the wrong address after a restart.", created_at: "2026-12-09T08:00:00Z", updated_at: "2026-12-09T08:00:00Z", ...over};
}

export function backupFixture(over: Partial<BackupView> = {}): BackupView {
  return {
    state: "ok",
    problems: [],
    status_at: "2026-12-12T03:10:00Z",
    window_from: "2026-11-12T00:00:00Z",
    window_to: "2026-12-12T03:00:00Z",
    objects: [
      {kind: "base", at: "2026-12-12T01:00:00Z", size_bytes: 5_400_000_000},
      {kind: "wal", at: "2026-12-12T03:00:00Z", size_bytes: 16_000_000},
      {kind: "clickhouse", at: "2026-12-12T02:00:00Z", size_bytes: 1_200_000_000},
      {kind: "secrets", at: "2026-12-12T01:30:00Z", size_bytes: 40_000},
    ],
    free_bytes: 320_000_000_000,
    total_bytes: 500_000_000_000,
    acked_at: "2026-12-12T03:05:00Z",
    complete_set_at: "2026-12-12T02:00:00Z",
    recipients: ["SHA256:Jm3kQw0v1c2yZk8n9fQxkq2m5r7t0a1b3c4d5e6f7g8", "SHA256:Qp9sXw1u2d3yZc7n8gRxla3n6s8u1b2c4d5e6f7g8h9"],
    recipients_changed_at: "2026-11-20T09:00:00Z",
    last_verify_at: "2026-12-12T03:08:00Z",
    last_verify_ok: true,
    audit_chain_ok: true,
    rehearsal_at: "2026-12-01T06:00:00Z",
    rehearsal_due_at: "2026-12-29T06:00:00Z",
    restore_open: true,
    commands: ["sudo ctrlz backup status", "sudo ctrlz restore --list"],
    ...over,
  };
}

/** What GET /ops/upgrade answers from the rows of the host tool (internal/adminapi/routes_ops_upgrade.go): the release is a dotted name, a node's version and target are bundle numbers, a node that reported no upgrade is idle, the commands are the lines of 10.7. */
export const UPGRADE_NODE_A = "00000000-0000-4000-8000-0000000d0001";
export const UPGRADE_NODE_B = "00000000-0000-4000-8000-0000000d0002";

export function upgradeFixture(over: Partial<UpgradeView> = {}): UpgradeView {
  return {
    state: "up_to_date",
    release: "26.12.0",
    staged: [],
    schema_number: 178,
    min_code: 178,
    nodes: [
      {node_id: UPGRADE_NODE_A, name: "tehran-1", version: "42", target: "42", state: "ok", heartbeat_age_s: 6},
      {node_id: UPGRADE_NODE_B, name: "tehran-2", version: "42", state: "idle", heartbeat_age_s: 9},
    ],
    rollback_open: true,
    commands: ["sudo ctrlz upgrade FILE", "sudo ctrlz upgrade --nodes-only FILE", "sudo ctrlz rollback", "sudo ctrlz os upgrade FILE"],
    ...over,
  };
}

/** A run stopped at the second node: the first one is on the target, the second answered with an error word and stays where it was. */
export function upgradeStoppedFixture(): UpgradeView {
  return upgradeFixture({
    state: "stopped_at_node",
    staged: ["26.12.1"],
    nodes: [
      {node_id: UPGRADE_NODE_A, name: "tehran-1", version: "43", target: "43", state: "ok", heartbeat_age_s: 5},
      {node_id: UPGRADE_NODE_B, name: "tehran-2", version: "42", target: "43", state: "rolled_back", error: "bundle_rolled_back", heartbeat_age_s: 8},
    ],
    last_run: {
      id: "b0000000-0000-4000-8000-0000000000f1",
      kind: "upgrade",
      state: "failed",
      started_at: "2026-12-12T04:00:00Z",
      finished_at: "2026-12-12T04:20:00Z",
      version: "26.12.1",
      steps: [
        {name: "preflight", state: "ok"},
        {name: "backup", state: "ok"},
        {name: "nodes", state: "failed"},
      ],
    },
  });
}

/** The way back closed because the schema moved past what the earlier release reads: the page shows the restore line instead of the rollback. */
export function upgradeClosedFixture(): UpgradeView {
  return upgradeFixture({
    state: "rollback_closed",
    rollback_open: false,
    rollback_closed_reason: "min_code",
    min_code: 179,
    schema_number: 179,
    commands: [
      "sudo ctrlz upgrade FILE",
      "sudo ctrlz upgrade --nodes-only FILE",
      "sudo ctrlz restore full --release 26.11.0 --to 2026-12-12T03:59:59Z --last-worked TIME --identity FILE",
      "sudo ctrlz os upgrade FILE",
    ],
    last_run: {
      id: "b0000000-0000-4000-8000-0000000000f2",
      kind: "upgrade",
      state: "ok",
      started_at: "2026-12-12T04:00:00Z",
      finished_at: "2026-12-12T04:30:00Z",
      version: "26.12.0",
      steps: ["preflight", "backup", "nodes", "host", "stack", "health", "finish"].map((name) => ({name, state: "ok" as const})),
    },
  });
}
