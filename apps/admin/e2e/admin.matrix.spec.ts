import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import {createCatalogMock} from "@ctrlz/api-client/testing/catalogMock.ts";
import {createOpsMock, mockWebHosts} from "@ctrlz/api-client/testing/opsMock.ts";
import {
  adminUserFixture,
  alertFixture,
  auditFixture,
  certificateFixture,
  claimFixture,
  domainFixture,
  enrollmentFixture,
  gatewayFixture,
  freeCounterFixture,
  givenUpFixture,
  inviteFixture,
  limitsFixture,
  nodeFixture,
  pairFixture,
  statsFixture,
  templateFixture,
} from "@ctrlz/api-client/testing/adminFixtures.ts";
import type {adminMeFixture} from "@ctrlz/api-client/testing/fixtures.ts";
import {xrayConfigFixture, xrayLocationRowFixture, xrayReleasesFixture} from "@ctrlz/api-client/testing/xrayFixtures.ts";
import type {Locator, Page} from "@playwright/test";
import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {adm, allowAdminErrors, catalogText, createTrigger, err, type Handlers, type Lang, nodesText, openAdmin, opsText, shellText, TOTP_URI} from "./admin-support.ts";

// The smoke case of every admin screen (spec 17.1, 19.2) on all 12 projects (three widths, two languages, two themes): the
// page renders in the project's language, direction and theme, has no sideways scroll, carries dark text on the accent, and
// has no serious or critical axe violation (17.5). Each state that draws something else is its own screen: the dialogs, the
// one-time result, the setup steps, the SMS tabs, the impact before a confirm and the banner stack.

test.beforeEach(({guard}) => allowAdminErrors(guard));


const users = Array.from({length: 6}, (_, i) => adminUserFixture({phone_e164: `+98912000${1001 + i}`, tenant_status: i === 3 ? "suspended" : "active", one_time_password_expires_at: i === 1 ? "2026-11-20T00:00:00Z" : undefined}));
const gateways = [
  gatewayFixture(),
  gatewayFixture({provider: "melipayamak", role: "fallback", hint: "…77c1", last_error_at: "2026-11-16T05:00:00Z", last_error_code: "timeout", breaker_open_until: "2099-01-01T00:00:00Z"}),
  gatewayFixture({provider: "noop", role: "disabled", configured: false, hint: undefined, cost_per_message: undefined, last_ok_at: undefined}),
];

// P4: four nodes in every state a row can be in, the first two the global pair, a few counters and two addresses given up. One model of the
// routes answers every P4 call (the mock of api-client/testing/nodeMock.ts), so a page is drawn from the same answers in all 12 projects.
const nodeA = nodeFixture({slot: 1, name: "tehran-1", qps: 200, cache_hit_permille: 900});
const nodeB = nodeFixture({slot: 2, name: "tehran-2", qps: 140, dns_hold: true, applied_seq: 118, applied_seq_lag: 2});
const nodeC = nodeFixture({slot: 3, name: "shiraz-1", last_heartbeat_at: "2026-11-24T08:00:00Z"});
const nodeD = nodeFixture({slot: 4, name: "tabriz-1", status: "pending"});
const FP = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";
const enrolWaiting = enrollmentFixture({
  state: "pending_approval",
  key_fingerprint: FP,
  hostname: "host-1",
  os_release: "Ubuntu 24.04.2 LTS",
  enrolled_at: "2026-11-24T09:55:00Z",
  enrolled_from: "192.0.2.9",
  expires_at: "2099-01-01T00:00:00Z",
});
const enrolments = [
  enrolWaiting,
  enrollmentFixture({state: "issued", bound_ip: "192.0.2.50", refused_from: "2001:db8:1234:5678:9abc:def0:1234:5678", refused_at: "2026-11-24T09:56:00Z", key_fingerprint: undefined, hostname: undefined, os_release: undefined, node_version: undefined, expires_at: "2099-01-01T00:00:00Z"}),
  enrollmentFixture({state: "approved", hostname: "host-0", node_id: nodeA.id}),
  enrollmentFixture({state: "expired", hostname: "host-x"}),
];
const hourAgo = new Date(Math.floor(Date.now() / 3_600_000) * 3_600_000 - 3_600_000).toISOString();
const nodeMock = createNodeMock({
  nodes: [nodeA, nodeB, nodeC, nodeD],
  pairs: [pairFixture(nodeA, nodeB)],
  counters: [
    freeCounterFixture(nodeA, {bucket_start: hourAgo, count: 12000}),
    freeCounterFixture(nodeA, {bucket_start: hourAgo, outcome: "rd0", rcode: 5, count: 310}),
    freeCounterFixture(nodeB, {bucket_start: hourAgo, transport: "tcp", outcome: "rate_limited", rcode: 2, count: 24}),
  ],
  enrollments: enrolments,
  givenUp: [givenUpFixture(), givenUpFixture({address: "198.51.100.50", kind: "proxy", node_name: undefined})],
});

// P6 (p6-ops 10.1): one model of the updates, bundles, upload, trust, ACME and certificate routes answers every P6 page. It is laid over the node
// mock, so its `GET /certificates` (with the CA and the renewal time) is the one the Certificates page reads.
const opsMock = createOpsMock();
// P6 (p6-catalog 15.1, 16.1): one model of the catalogue routes answers the seven tabs. Its paths are all under `/catalog`, so it shares the handler map.
const catalogMock = createCatalogMock();

const handlers: Handlers = {
  ...nodeMock.handlers,
  ...opsMock.handlers,
  ...catalogMock.handlers,
  "GET /users": {body: {items: users}},
  "GET /invites": {body: {items: [inviteFixture(), inviteFixture({state: "used"}), inviteFixture({state: "expired"}), inviteFixture({state: "revoked"})]}},
  "GET /audit": {
    body: {
      items: [
        auditFixture({action: "sms.gateway_put", target: "sms_ir", params: {fields: ["credentials"]}, admin_id: "00000000-0000-4000-8000-0000000000aa", admin_name: "root"}),
        auditFixture({admin_id: "00000000-0000-4000-8000-0000000000dd"}),
      ],
    },
  },
  "GET /sms/gateways": {body: {items: gateways}},
  "GET /sms/templates": {body: {items: [templateFixture({mappings: [{provider: "sms_ir", provider_template_id: "123456", param_names: ["code"]}]}), templateFixture({key: "notice_passkey", locale: "en", body: "Ctrl Z: a passkey was added to your account. If this was not you, use the forgot password page."})]}},
  "GET /sms/limits": {body: limitsFixture()},
  "GET /sms/stats": {body: statsFixture()},
  "GET /settings/registration": {body: {mode: "invite", open_grace_days: 0, takeover_idle_days: 30}},
  "GET /settings/webauthn": {body: {rp_id: "panel.example.ir", allowed_origins: ["https://panel.example.ir"], enabled: false}},
  "GET /settings/registration/impact": {body: {graced: 12, suspended_at_once: 3}},
  "GET /settings/webauthn/impact": {body: {credentials: 4, users: 3, enforced_users: 1}},
  "POST /users": {status: 201, body: {tenant_id: "00000000-0000-4000-8000-0000000000aa", user_id: "00000000-0000-4000-8000-0000000000bb", one_time_password: "fixture-otp-value"}},
  "POST /me/totp/setup": {body: {secret: "JBSWY3DPEHPK3PXP", otpauth_uri: TOTP_URI}},
};

// What "the server holds now" is, for the two conflict screens below: one test at a time sets it before the edit it is about to race.
const conflictServer: {limits: ReturnType<typeof limitsFixture>; gateways: ReturnType<typeof gatewayFixture>[]} = {limits: limitsFixture(), gateways};

/** Every answer of a conflict note is inside the note's padding (12px), not on its edge: the Limits cell is about 176px wide at 768 and a one-line button was not. */
async function expectNoteFits(note: Locator) {
  const fit = await note.evaluate((el) => {
    const box = el.getBoundingClientRect();
    return {
      overflows: el.scrollWidth > el.clientWidth,
      edges: [...el.querySelectorAll("button")].map((b) => {
        const r = b.getBoundingClientRect();
        return {name: b.textContent, start: Math.min(r.left - box.left, box.right - r.right), height: Math.round(r.height)};
      }),
    };
  });
  expect(fit.overflows, "the note has no sideways scroll").toBe(false);
  expect(fit.edges).toHaveLength(2);
  for (const edge of fit.edges) expect(edge.start, `the answer "${edge.name}" keeps the note's padding`).toBeGreaterThanOrEqual(11);
}

// P4b (B8, p4b-proxy 14.1): the exits of a node, the locations of every node and the releases.
const xrayRows = [
  xrayConfigFixture(nodeA.id, {tag: "de-one", priority: 0}),
  xrayConfigFixture(nodeA.id, {tag: "de-two", priority: 1, location: {id: "00000000-0000-4000-8000-000000000a01", wire_id: 2, country_code: "DE", city: "Berlin"}, state: {state: "refused", error: "dial tcp: i/o timeout"}}),
  xrayConfigFixture(nodeA.id, {tag: "nl-one", location: {id: "00000000-0000-4000-8000-000000000a02", wire_id: 3, country_code: "NL", city: "Amsterdam"}, state: {state: "last_good", error: "the new fragment was refused"}}),
  xrayConfigFixture(nodeA.id, {tag: "lab", enabled: false, location: {id: "00000000-0000-4000-8000-000000000a03", wire_id: 4, label: "Lab exit"}, state: {state: "pending"}}),
];
const xrayCandidates = {
  release: "v26.11.9",
  candidates: [
    {line: 1, note: "frankfurt reality", protocol: "vless", fragment: '{"outbounds":[{"protocol":"vless"}]}', diff: [], warnings: [], rejected: [], omitted: ["pqv"]},
    {line: 2, note: "berlin", protocol: "vless", preview: '{"outbounds":[{"protocol":"vless"}]}', diff: [], warnings: [{path: "outbounds[0].streamSettings.newThing", msg: "unknown key; Ctrl Z does not judge this"}], rejected: [], omitted: []},
    {line: 3, note: "bad", protocol: "loopback", diff: [], warnings: [], rejected: [{path: "outbounds[0].protocol", msg: "this protocol is never accepted"}], omitted: []},
  ],
  errors: [{line: 4, msg: "not a share link: no scheme"}],
  left_out: [],
};
const xrayHandlers: Handlers = {
  "GET /nodes/{id}/xray-configs": {body: {items: xrayRows}},
  "POST /xray-configs:parse": {body: xrayCandidates},
  "GET /locations": {
    body: {
      items: [
        xrayLocationRowFixture([nodeA.id, nodeB.id], {location: {id: "00000000-0000-4000-8000-000000000a04", wire_id: 1, country_code: "DE", city: "Frankfurt"}, pairs: [{pair_id: nodeMock.state.pairs[0]!.id, is_global: true, shared: true}]}),
        xrayLocationRowFixture([nodeA.id], {location: {id: "00000000-0000-4000-8000-000000000a05", wire_id: 2, country_code: "NL", city: "Amsterdam"}, pairs: [{pair_id: nodeMock.state.pairs[0]!.id, is_global: true, shared: false, missing_node_id: nodeB.id}]}),
      ],
    },
  },
  "GET /xray/releases": {body: xrayReleasesFixture([nodeA, nodeB], {nodes: xrayReleasesFixture([nodeA, nodeB]).nodes.map((n, i) => (i === 0 ? {...n, fetched: "v26.11.9", upgrade_version: "v26.11.9", upgrade_ok: false, upgrade_failed_ids: [xrayRows[1]!.id.replaceAll("-", "")], refused: [{release: "v26.11.9", config_ids: [xrayRows[1]!.id]}]} : n))})},
};

const pem = (label: string, body: string) => `-----BEGIN ${label}-----
${body}
-----END ${label}-----`;

type Screen = {
  name: string;
  /** The path after the language. */
  path: string;
  /** Something to wait for, so the page does not move under the checks. */
  ready: (page: Page, lang: Lang) => Promise<void>;
  me?: Partial<ReturnType<typeof adminMeFixture>>;
  signedIn?: boolean;
  alerts?: boolean;
  handlers?: Handlers;
  /** The answer the screen is meant to give; 200 unless it says so (the Not found screens answer 404, and the browser logs that as a console error). */
  status?: number;
  /** A fake clock from the start, for a screen that has to move time (a refetch after the stale time). */
  clock?: boolean;
  after?: (page: Page, lang: Lang) => Promise<void>;
};

const nodesHeading = (key: string) => async (page: Page, lang: Lang) => {
  await expect(page.getByRole("heading", {level: 1, name: nodesText(lang, key)})).toBeVisible();
};

const opsHeading = (key: string) => async (page: Page, lang: Lang) => {
  await expect(page.getByRole("heading", {level: 1, name: opsText(lang, key)})).toBeVisible();
};

const catalogHeading = (key: string) => async (page: Page, lang: Lang) => {
  await expect(page.getByRole("heading", {level: 1, name: catalogText(lang, key)})).toBeVisible();
};

const heading = (key: string) => async (page: Page, lang: Lang) => {
  await expect(page.getByRole("heading", {level: 1, name: adm(lang, key)})).toBeVisible();
};

const SCREENS: Screen[] = [
  {name: "login", path: "/login", signedIn: false, ready: heading("login.title")},
  // T-468, T-478: the Not found screen, inside the shell for a visitor who has an admin session cookie and alone for one who has none (spec 8.7).
  {name: "not-found-in-shell", path: "/no/such/page", status: 404, ready: async (page) => expect(page.locator(".not-found .empty-state__title")).toBeVisible()},
  {
    name: "not-found-alone",
    path: "/no/such/page",
    signedIn: false,
    status: 404,
    ready: async (page) => {
      await expect(page.locator(".not-found--standalone .empty-state__title")).toBeVisible();
      await expect(page.locator("aside.sidebar")).toHaveCount(0);
    },
  },
  {name: "login-ended", path: "/login?ended=1", signedIn: false, ready: heading("login.title"), after: async (page) => expect(page.getByTestId("session-ended")).toBeVisible()},
  {
    name: "setup-password",
    path: "/setup",
    me: {must_change_password: true, totp_enrolled: false},
    ready: heading("setup.password.title"),
  },
  {
    name: "setup-totp",
    path: "/setup",
    me: {must_change_password: false, totp_enrolled: false},
    ready: heading("setup.totp.title"),
    // A page opened straight on this step makes no secret until it is asked for (gate-r33-2).
    after: async (page) => {
      await page.getByTestId("totp-show").click();
      await expect(page.getByTestId("totp-qr")).toBeVisible();
    },
  },
  // p4-nodes 10.1, T-339: the Overview with its totals, the health of four nodes in four states and the free DNS counters.
  {
    name: "overview",
    path: "/overview",
    ready: nodesHeading("pages.overview.title"),
    after: async (page, lang) => {
      await expect(page.getByRole("grid", {name: nodesText(lang, "overview.nodes.gridLabel")}).getByRole("row")).toHaveCount(5);
      await expect(page.getByRole("grid", {name: nodesText(lang, "overview.counters.gridLabel")}).getByRole("row")).toHaveCount(4);
    },
  },
  {
    name: "overview-empty",
    path: "/overview",
    handlers: {"GET /overview": {body: {nodes: [], config_head: 0, free_dns: {enabled: false, qps: 1000, version: 1}}}, "GET /free-dns/counters": {body: {items: []}}},
    ready: nodesHeading("pages.overview.title"),
    after: async (page) => expect(page.getByTestId("counters-empty")).toBeVisible(),
  },
  // T-556, T-546, T-561: the Nodes page with the addresses of free DNS, its switch, the warning and the addresses given up.
  {
    name: "nodes",
    path: "/nodes",
    ready: nodesHeading("pages.nodes.title"),
    after: async (page, lang) => {
      await expect(page.getByRole("grid", {name: nodesText(lang, "givenUp.gridLabel")}).getByRole("row")).toHaveCount(3);
      await expect(page.getByTestId("free-dns-addresses").getByRole("listitem")).toHaveCount(2);
    },
  },
  {
    name: "nodes-empty",
    path: "/nodes",
    handlers: {"GET /nodes": {body: {items: []}}, "GET /pairs": {body: {items: []}}, "GET /nodes/addresses-given-up": {body: {items: []}}},
    ready: nodesHeading("pages.nodes.title"),
    after: async (page) => expect(page.getByTestId("free-dns-no-address")).toBeVisible(),
  },
  {
    name: "nodes-fresh-dialog",
    path: "/nodes",
    handlers: {"PUT /settings/free-dns": err(403, "totp_fresh_required")},
    ready: nodesHeading("pages.nodes.title"),
    after: async (page, lang) => {
      const card = page.getByTestId("free-dns");
      await card.getByRole("switch", {name: nodesText(lang, "freeDns.enabled")}).locator("xpath=ancestor::label").click();
      await card.getByRole("button", {name: nodesText(lang, "freeDns.submit")}).click();
      await expect(page.getByRole("dialog", {name: adm(lang, "fresh.title")})).toBeVisible();
    },
  },
  {name: "runbook", path: "/runbook", ready: nodesHeading("pages.runbook.title"), after: async (page) => expect(page.getByTestId("runbook")).toBeVisible()},
  // T-542, T-340 (package PN): the page of a node in each state it can be in, its confirmations, and the enrolment.
  {name: "node-detail", path: `/nodes/${nodeA.id}`, ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(), after: async (page) => expect(page.getByTestId("node-failover")).toBeVisible()},
  {
    name: "node-detail-hub",
    path: `/nodes/${nodeB.id}`,
    handlers: {"GET /nodes/{id}": {body: {...nodeB, dns_withdrawn: true, f3_unmet: ["peer_view", "stable_period"], drain_state: "draining", drain_since: new Date(Date.now() - 5 * 60_000).toISOString(), health: "degraded", revocation_pending: true}}},
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-2"})).toBeVisible(),
    after: async (page) => expect(page.getByTestId("f3-unmet")).toBeVisible(),
  },
  {
    // T-542: only the stable period is left, so the hub has written the time F3 acts (it writes both together), and a drain that is done with its start.
    name: "node-detail-f3-due",
    path: `/nodes/${nodeB.id}`,
    handlers: {"GET /nodes/{id}": {body: {...nodeB, dns_withdrawn: true, f3_unmet: ["stable_period"], f3_due_at: new Date(Date.now() + 5 * 60_000).toISOString(), drain_state: "done", drain_since: new Date(Date.now() - 20 * 60_000).toISOString()}}},
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-2"})).toBeVisible(),
    after: async (page) => expect(page.getByTestId("f3-due-at")).toBeVisible(),
  },
  {name: "node-detail-pending", path: `/nodes/${nodeD.id}`, ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tabriz-1"})).toBeVisible(), after: async (page) => expect(page.getByTestId("node-approve")).toBeVisible()},
  {
    name: "node-detail-revoked",
    path: `/nodes/${nodeC.id}`,
    handlers: {
      "GET /nodes/{id}": {body: {...nodeC, status: "revoked"}},
      "GET /nodes/{id}/reports": {
        body: {
          claims: [claimFixture(1), claimFixture(2), claimFixture(3)],
          claims_truncated: true,
          kept_rows: [{tenant_id: "0000000a-0000-4000-8000-000000000001", endpoint_id: "0000000b-0000-4000-8000-0000000000aa"}],
          kept_truncated: false,
        },
      },
    },
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "shiraz-1"})).toBeVisible(),
    after: async (page) => {
      // No claim is listed any more (D82): only the learned rows the revocation could not delete.
      await expect(page.getByTestId("reports-kept")).toBeVisible();
    },
  },
  {
    name: "node-detail-hold-dialog",
    path: `/nodes/${nodeA.id}`,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page) => {
      await page.getByTestId("request-hold").click();
      await expect(page.getByRole("alertdialog")).toBeVisible();
    },
  },
  {
    name: "node-detail-revoke-dialog",
    path: `/nodes/${nodeA.id}`,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page) => {
      await page.getByTestId("node-revoke").click();
      await expect(page.getByRole("alertdialog")).toBeVisible();
    },
  },
  {
    name: "enrol",
    path: "/nodes/enrol",
    ready: nodesHeading("pages.enrol.title"),
    after: async (page, lang) => expect(page.getByRole("grid", {name: nodesText(lang, "enrol.list.gridLabel")}).getByRole("row")).toHaveCount(5),
  },
  {
    name: "enrol-confirm",
    path: `/nodes/enrol?dialog=confirmNode&enrollmentId=${enrolWaiting.id}`,
    ready: nodesHeading("pages.enrol.title"),
    after: async (page, lang) => {
      const dialog = page.getByRole("dialog", {name: nodesText(lang, "enrol.confirm.title")});
      await expect(dialog).toBeVisible();
      await dialog.locator('input[name="typed_fingerprint"]').fill(FP.slice(0, 24));
      await expect(dialog.getByTestId("fingerprint-check")).toHaveAttribute("data-check", "partial");
    },
  },
  {
    name: "enrol-source",
    path: `/nodes/enrol?dialog=enrolSource&enrollmentId=${enrolments[1]!.id}`,
    ready: nodesHeading("pages.enrol.title"),
    after: async (page, lang) => expect(page.getByRole("dialog", {name: nodesText(lang, "enrol.source.allowTitle")})).toBeVisible(),
  },
  {
    name: "enrol-result",
    path: "/nodes/enrol",
    ready: nodesHeading("pages.enrol.title"),
    after: async (page) => {
      await page.locator('input[name="bound_ip"]').fill("192.0.2.50");
      await page.locator('input[name="dns_bind_ip"]').fill("203.0.113.31");
      await page.locator('input[name="proxy_bind_ip"]').fill("198.51.100.31");
      await page.getByTestId("enrol-submit").click();
      await expect(page.getByTestId("one-time-result")).toBeVisible();
    },
  },
  // T-341 (package PD): the Pair page with its pairs, the notes of SC 8a.9, an empty list, the edit with its sentences, and a dialog with too few nodes.
  {
    name: "pair",
    path: "/pair",
    ready: nodesHeading("pages.pair.title"),
    after: async (page, lang) => {
      await expect(page.getByRole("grid", {name: nodesText(lang, "pair.grid.label")}).getByRole("row")).toHaveCount(2);
      await expect(page.getByTestId("pair-notes")).toBeVisible();
    },
  },
  {
    name: "pair-empty",
    path: "/pair",
    handlers: {"GET /pairs": {body: {items: []}}},
    ready: nodesHeading("pages.pair.title"),
    after: async (page) => expect(page.getByTestId("pair-global-none")).toBeVisible(),
  },
  {
    name: "pair-edit",
    path: `/pair?dialog=editPair&pairId=${nodeMock.state.pairs[0]!.id}`,
    ready: nodesHeading("pages.pair.title"),
    after: async (page, lang) => {
      const dialog = page.getByRole("dialog", {name: nodesText(lang, "pair.form.editTitle")});
      await expect(dialog).toBeVisible();
      await dialog.getByTestId("pair-swap").click();
      await expect(dialog.getByTestId("pair-form-warnings")).toBeVisible();
    },
  },
  {
    name: "pair-new",
    path: "/pair?dialog=newPair",
    ready: nodesHeading("pages.pair.title"),
    after: async (page, lang) => {
      await expect(page.getByRole("dialog", {name: nodesText(lang, "pair.form.createTitle")})).toBeVisible();
      await expect(page.getByTestId("pair-not-enough")).toBeVisible();
    },
  },
  // T-344 (package PD): the Domain page, an apply that is pending in a transition, what a change of zone touches, the certificates and the upload.
  {name: "domain", path: "/domain", ready: nodesHeading("pages.domain.title"), after: async (page) => expect(page.getByTestId("certificates")).toBeVisible()},
  {
    name: "domain-pending",
    path: "/domain",
    handlers: {
      "GET /settings/domain": {body: domainFixture({apply_pending: true, prev_dns_zone: "dns.old.example.ir", transition_until: "2099-01-01T00:00:00Z", applied_panel_host: "panel-old.example.ir"})},
      "GET /certificates": {
        body: {
          items: [
            certificateFixture({kind: "wildcard", names: ["*.dns.example.ir", "dns.example.ir"], not_after: new Date(Date.now() + 12 * 86_400_000).toISOString()}),
            certificateFixture({kind: "panel", names: ["panel.example.ir"], not_after: new Date(Date.now() + 200 * 86_400_000).toISOString()}),
            certificateFixture({kind: "admin", names: ["admin.example.ir"], state: "retired"}),
            certificateFixture({kind: "node_ca", source: "issued", names: ["ctrlz-node-ca"], not_after: "2030-01-01T00:00:00Z"}),
          ],
        },
      },
    },
    ready: nodesHeading("pages.domain.title"),
    after: async (page) => {
      await expect(page.getByTestId("domain-apply-pending")).toBeVisible();
      await expect(page.getByTestId("domain-transition")).toBeVisible();
    },
  },
  {
    name: "domain-impact",
    path: "/domain",
    ready: nodesHeading("pages.domain.title"),
    after: async (page) => {
      await page.getByTestId("domain-form").locator('input[name="dns_zone"]').fill("dns.example.com");
      await expect(page.getByTestId("domain-impact")).toContainText(/12|۱۲/);
    },
  },
  {
    name: "domain-empty",
    path: "/domain",
    handlers: {"GET /settings/domain": {body: {apply_pending: false}}, "GET /certificates": {body: {items: []}}},
    ready: nodesHeading("pages.domain.title"),
    after: async (page) => expect(page.getByTestId("certificates").getByTestId("grid-empty")).toBeVisible(),
  },
  {
    name: "domain-upload",
    path: "/domain",
    ready: nodesHeading("pages.domain.title"),
    after: async (page, lang) => {
      await page.getByTestId("cert-upload-open").click();
      const dialog = page.getByRole("dialog", {name: nodesText(lang, "domain.certs.upload.title")});
      await expect(dialog).toBeVisible();
      await dialog.getByTestId("cert-chain").fill(pem("CERTIFICATE", "A".repeat(80)));
      await dialog.getByTestId("cert-key").fill(pem("PRIVATE KEY", "B".repeat(80)));
    },
  },
  {
    name: "node-locations",
    path: `/nodes/${nodeA.id}?tab=locations`,
    handlers: xrayHandlers,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page) => {
      await expect(page.getByTestId("xray-country-DE")).toBeVisible();
      await expect(page.getByTestId("xray-config-de-two")).toHaveAttribute("data-state", "refused");
      await expect(page.getByTestId("xray-config-lab")).toHaveAttribute("data-state", "disabled");
    },
  },
  {
    name: "node-locations-empty",
    path: `/nodes/${nodeA.id}?tab=locations`,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page) => expect(page.getByTestId("xray-empty")).toBeVisible(),
  },
  {
    name: "node-locations-failed",
    path: `/nodes/${nodeA.id}?tab=locations`,
    handlers: {"GET /nodes/{id}/xray-configs": err(503, "service_unavailable")},
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page) => expect(page.getByRole("alert")).toBeVisible(),
  },
  {
    name: "node-xray-import",
    path: `/nodes/${nodeA.id}?tab=locations&dialog=xrayImport`,
    handlers: xrayHandlers,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page, lang) => expect(page.getByRole("dialog", {name: nodesText(lang, "xray.import.title")})).toBeVisible(),
  },
  {
    name: "node-xray-import-parsed",
    path: `/nodes/${nodeA.id}?tab=locations&dialog=xrayImport`,
    handlers: xrayHandlers,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page, lang) => {
      const dialog = page.getByRole("dialog", {name: nodesText(lang, "xray.import.title")});
      await dialog.getByTestId("xray-import-paste").fill("vless://fixture");
      await dialog.getByRole("button", {name: nodesText(lang, "xray.import.read"), exact: true}).click();
      await expect(dialog.getByTestId("xray-candidate-0")).toHaveAttribute("data-status", "ok");
      await expect(dialog.getByTestId("xray-candidate-1")).toHaveAttribute("data-status", "unknown");
      await expect(dialog.getByTestId("xray-candidate-2-rejected")).toBeVisible();
      await expect(dialog.getByTestId("unknown-keys")).toBeVisible();
    },
  },
  {
    name: "node-xray-editor-new",
    path: `/nodes/${nodeA.id}?tab=locations&dialog=xrayConfig`,
    handlers: xrayHandlers,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page, lang) => expect(page.getByRole("dialog", {name: nodesText(lang, "xray.editor.titleNew")})).toBeVisible(),
  },
  {name: "locations", path: "/locations", handlers: xrayHandlers, ready: nodesHeading("pages.locations.title"), after: async (page) => expect(page.getByTestId("locations-table")).toBeVisible()},
  {name: "locations-empty", path: "/locations", ready: nodesHeading("pages.locations.title"), after: async (page) => expect(page.getByTestId("locations-empty")).toBeVisible()},
  {name: "xray", path: "/xray", handlers: xrayHandlers, ready: nodesHeading("pages.xray.title"), after: async (page) => expect(page.getByTestId("xray-releases")).toBeVisible()},
  // P6 (p6-ops 10.2): updates, bundles, trust and certificates, on the mock of the routes O13 builds.
  {
    name: "updates",
    path: "/updates",
    ready: opsHeading("pages.updates.title"),
    after: async (page) => {
      await expect(page.getByTestId("updates-list").getByRole("article")).toHaveCount(10);
      await expect(page.getByTestId("class-services")).toHaveAttribute("data-state", "failing");
      await expect(page.getByTestId("class-offline-unbound")).toBeVisible();
      await expect(page.getByTestId("class-offline-panel")).toBeVisible();
    },
  },
  {name: "updates-empty", path: "/updates", handlers: {"GET /updates": {body: {items: []}}}, ready: opsHeading("pages.updates.title"), after: async (page) => expect(page.getByTestId("updates-empty")).toBeVisible()},
  {name: "updates-failed", path: "/updates", handlers: {"GET /updates": err(503, "service_unavailable")}, ready: opsHeading("pages.updates.title"), after: async (page) => expect(page.getByRole("alert")).toBeVisible()},
  {
    name: "updates-upload",
    path: "/updates?dialog=bundleUpload",
    ready: opsHeading("pages.updates.title"),
    after: async (page, lang) => {
      await expect(page.getByRole("dialog", {name: opsText(lang, "upload.title")})).toBeVisible();
      await expect(page.getByTestId("upload-pick")).toBeVisible();
    },
  },
  {
    name: "bundles",
    path: "/updates/bundles",
    ready: opsHeading("pages.bundles.title"),
    after: async (page) => {
      await expect(page.getByTestId("bundles-list")).toBeVisible();
      await expect(page.getByTestId("bundle-geoip-9")).toHaveAttribute("data-state", "active");
      await expect(page.getByTestId("bundle-xray-5")).toHaveAttribute("data-state", "staged");
    },
  },
  {name: "bundles-empty", path: "/updates/bundles", handlers: {"GET /bundles": {body: {items: []}}}, ready: opsHeading("pages.bundles.title"), after: async (page) => expect(page.getByTestId("bundles-empty")).toBeVisible()},
  {
    name: "bundles-confirm",
    path: "/updates/bundles",
    ready: opsHeading("pages.bundles.title"),
    after: async (page, lang) => {
      await page.getByTestId("bundle-activate-xray-5").click();
      await expect(page.getByRole("alertdialog", {name: opsText(lang, "bundles.activate.title", {name: "Xray", version: 5})})).toBeVisible();
      await expect(page.getByTestId("bundle-effect")).toHaveAttribute("data-effect", "names_only");
    },
  },
  {
    name: "trust",
    path: "/updates/trust",
    ready: opsHeading("pages.trust.title"),
    after: async (page) => {
      await expect(page.getByTestId("trust")).toBeVisible();
      await expect(page.getByTestId("trust-node-tehran-2")).toHaveAttribute("data-root-status", "behind");
      await expect(page.getByTestId("grant-level-catalog")).toHaveAttribute("data-level", "critical");
    },
  },
  {
    name: "certificates",
    path: "/certificates",
    // With what each web host serves, so that the served-now lines and the records of the two host cards are in the checked page.
    handlers: {"GET /settings/domain": {body: {...domainFixture(), web_hosts: mockWebHosts(opsMock.state)}}},
    ready: opsHeading("pages.certificates.title"),
    after: async (page) => {
      await expect(page.getByTestId("web-served-claim")).toBeVisible();
      await expect(page.getByTestId("cert-cards").locator('[data-testid^="cert-card-"]')).toHaveCount(3);
      await expect(page.getByTestId("cert-state-admin")).toBeVisible();
      await expect(page.getByTestId("acme-orders")).toBeVisible();
    },
  },
  {
    name: "certificates-no-domain",
    path: "/certificates",
    handlers: {"GET /settings/domain": {body: {apply_pending: false}}},
    ready: opsHeading("pages.certificates.title"),
    after: async (page) => expect(page.getByTestId("certs-no-domain")).toBeVisible(),
  },
  {
    name: "certificates-acme",
    path: "/certificates?dialog=acme",
    ready: opsHeading("pages.certificates.title"),
    after: async (page, lang) => {
      const dialog = page.getByRole("dialog", {name: opsText(lang, "acme.title")});
      await expect(dialog).toBeVisible();
      await expect(dialog.getByTestId("acme-hosts-moved")).toBeVisible();
    },
  },
  {
    name: "certificates-revoke",
    path: "/certificates",
    ready: opsHeading("pages.certificates.title"),
    after: async (page, lang) => {
      await page.locator("[data-testid^=cert-revoke-]").first().click();
      await expect(page.getByRole("alertdialog", {name: opsText(lang, "certs.revoke.title")})).toBeVisible();
      await expect(page.getByTestId("revoke-takes")).toBeVisible();
    },
  },
  {
    name: "node-versions",
    path: `/nodes/${nodeA.id}?tab=versions`,
    ready: async (page) => expect(page.getByRole("heading", {level: 1, name: "tehran-1"})).toBeVisible(),
    after: async (page) => {
      await expect(page.getByTestId("node-versions")).toBeVisible();
      await expect(page.getByTestId("versions-state-xray")).toBeVisible();
      await expect(page.getByTestId("versions-command-xray")).toBeVisible();
    },
  },
  {name: "users", path: "/users", ready: heading("pages.users.title"), after: async (page, lang) => expect(page.getByRole("grid", {name: adm(lang, "users.gridLabel")}).getByRole("row")).toHaveCount(users.length + 1)},
  {
    name: "users-banners",
    path: "/users",
    me: {fresh_until: new Date(Date.now() + 4 * 60_000).toISOString(), notices: [{kind: "password_reset", at: "2026-11-16T08:00:00Z"}]},
    alerts: true,
    ready: heading("pages.users.title"),
    after: async (page, lang) => expect(page.getByText(adm(lang, "notices.password_reset.title"))).toBeVisible(),
  },
  {name: "users-empty", path: "/users", handlers: {"GET /users": {body: {items: []}}}, ready: heading("pages.users.title"), after: async (page) => expect(page.getByTestId("grid-empty")).toBeVisible()},
  {name: "users-failed", path: "/users", handlers: {"GET /users": err(503, "service_unavailable")}, ready: heading("pages.users.title"), after: async (page) => expect(page.getByRole("alert")).toBeVisible()},
  {name: "users-create", path: "/users?dialog=createUser", ready: heading("pages.users.title"), after: async (page, lang) => expect(page.getByRole("dialog", {name: adm(lang, "users.create.title")})).toBeVisible()},
  {
    name: "users-result",
    path: "/users",
    ready: heading("pages.users.title"),
    after: async (page, lang) => {
      await createTrigger(page, adm(lang, "users.create.open")).click();
      await page.locator('input[name="phone"]').fill("09121234567");
      await page.getByRole("button", {name: adm(lang, "users.create.submit"), exact: true}).click();
      await expect(page.getByTestId("one-time-result")).toBeVisible();
    },
  },
  {name: "invites", path: "/invites", ready: heading("pages.invites.title"), after: async (page, lang) => expect(page.getByRole("grid", {name: adm(lang, "invites.gridLabel")}).getByRole("row")).toHaveCount(5)},
  {name: "invites-create", path: "/invites?dialog=createInvite", ready: heading("pages.invites.title"), after: async (page, lang) => expect(page.getByRole("dialog", {name: adm(lang, "invites.create.title")})).toBeVisible()},
  {name: "sms-gateways", path: "/sms", alerts: true, ready: heading("pages.sms.title"), after: async (page) => expect(page.getByTestId("gateway-sms_ir")).toBeVisible()},
  {
    name: "sms-edit",
    path: "/sms",
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      await page.getByTestId("gateway-melipayamak").getByRole("button", {name: adm(lang, "sms.gateways.edit")}).click();
      await expect(page.getByRole("dialog").locator('input[name="gw_melipayamak_password"]')).toBeVisible();
    },
  },
  {
    name: "sms-test",
    path: "/sms",
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      await page.getByTestId("gateway-sms_ir").getByRole("button", {name: adm(lang, "sms.gateways.test")}).click();
      await expect(page.getByRole("dialog").locator('input[name="phone"]')).toBeVisible();
    },
  },
  {
    name: "sms-routing",
    path: "/sms",
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      await page.getByRole("tab", {name: adm(lang, "sms.tabs.routing")}).click();
      await expect(page.getByTestId("sms-routing")).toBeVisible();
    },
  },
  {
    name: "sms-templates",
    path: "/sms",
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      await page.getByRole("tab", {name: adm(lang, "sms.tabs.templates")}).click();
      await expect(page.getByTestId("template-otp-fa")).toBeVisible();
      await page.getByTestId("template-otp-fa").locator("textarea").fill("ک".repeat(70));
      await expect(page.getByTestId("otp-refused")).toBeVisible();
    },
  },
  {
    name: "sms-limits",
    path: "/sms",
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      await page.getByRole("tab", {name: adm(lang, "sms.tabs.limits")}).click();
      await expect(page.getByTestId("sms-limits")).toBeVisible();
    },
  },
  // P1 gate: the conflict note (wp10-r5-3) had been read as DOM and axe only. It sits under a field of a tab and under one of a dialog, which are
  // two different widths at 375, and it holds a number (digits follow the language) and two buttons. The server moves under the admin's edit.
  {
    name: "sms-limits-conflict",
    path: "/sms",
    clock: true,
    handlers: {"GET /sms/limits": () => ({body: conflictServer.limits})},
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      conflictServer.limits = limitsFixture();
      await page.getByRole("tab", {name: adm(lang, "sms.tabs.limits")}).click();
      const form = page.getByTestId("sms-limits");
      const ip = form.locator('input[name="otp_cap_ip"]');
      await ip.fill("60");
      await ip.blur();
      conflictServer.limits = limitsFixture({otp_cap_ip: 10});
      // The stale time of a query is 30 s: past it, coming back online refetches, and the value the server holds now is a conflict.
      await page.clock.fastForward(31_000);
      await page.evaluate(() => {
        window.dispatchEvent(new Event("offline"));
        window.dispatchEvent(new Event("online"));
      });
      await expect(form.getByTestId("conflict-otp_cap_ip")).toBeVisible();
      await expectNoteFits(form.getByTestId("conflict-otp_cap_ip"));
    },
  },
  {
    name: "sms-edit-conflict",
    path: "/sms",
    handlers: {"GET /sms/gateways": () => ({body: {items: conflictServer.gateways}}), "PUT /sms/gateways/{provider}": {body: gateways[0]}},
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      conflictServer.gateways = gateways;
      await page.getByTestId("gateway-sms_ir").getByRole("button", {name: adm(lang, "sms.gateways.edit")}).click();
      const dialog = page.getByRole("dialog");
      const price = dialog.locator('input[name="cost_per_message"]');
      await price.fill("600");
      await price.focus();
      conflictServer.gateways = [{...gateways[0]!, cost_per_message: "1500.0000"}, ...gateways.slice(1)];
      await page.keyboard.press("Enter");
      await expect(dialog.getByTestId("conflict-cost_per_message")).toBeVisible();
      await expectNoteFits(dialog.getByTestId("conflict-cost_per_message"));
    },
  },
  {
    name: "sms-stats",
    path: "/sms",
    ready: heading("pages.sms.title"),
    after: async (page, lang) => {
      await page.getByRole("tab", {name: adm(lang, "sms.tabs.stats")}).click();
      await expect(page.getByTestId("sms-stats")).toBeVisible();
    },
  },
  {name: "settings", path: "/settings", ready: heading("pages.settings.title"), after: async (page) => expect(page.getByTestId("webauthn-origins")).toBeVisible()},
  {
    name: "settings-impact",
    path: "/settings",
    ready: heading("pages.settings.title"),
    after: async (page, lang) => {
      await page.getByRole("radio", {name: adm(lang, "settings.registration.mode.open")}).click();
      await expect(page.getByTestId("impact-graced")).toBeVisible();
      await page.getByTestId("settings-webauthn").locator('input[name="rp_id"]').fill("example.ir");
      await expect(page.getByTestId("impact-credentials")).toBeVisible();
    },
  },
  {name: "audit", path: "/audit", ready: heading("pages.audit.title"), after: async (page, lang) => expect(page.getByRole("grid", {name: adm(lang, "audit.gridLabel")}).getByRole("row")).toHaveCount(3)},
  {
    name: "account-dialog",
    path: "/users",
    ready: heading("pages.users.title"),
    after: async (page, lang) => {
      // Below md the sidebar is a panel behind the hamburger, and the user menu is at its foot.
      const hamburger = page.getByRole("button", {name: shellText(lang, "sidebar.openMenu")});
      if (await hamburger.isVisible()) await hamburger.click();
      await page.getByRole("button", {name: adm(lang, "userMenu.label", {name: "admin"})}).first().click();
      await page.getByRole("menuitem", {name: adm(lang, "userMenu.account")}).click();
      await expect(page.getByRole("dialog", {name: adm(lang, "account.title")})).toBeVisible();
      // The panel that held the menu has finished closing: it is a dialog too, and a half-faded one makes the contrast undecidable.
      await expect(page.getByRole("dialog")).toHaveCount(1);
      // At 375 the Account item sat where the dialog's Cancel button appears, and a hovered tertiary button is 4.22:1 (#66696c on
      // #e1e1e2). That is the theme's hover state, not this screen's, so the pointer leaves before the check (reported in the WP10 notes).
      await page.mouse.move(0, 0);
    },
  },
  {
    name: "fresh-dialog",
    path: "/settings",
    handlers: {"PUT /settings/webauthn": err(403, "totp_fresh_required")},
    ready: heading("pages.settings.title"),
    after: async (page, lang) => {
      const card = page.getByTestId("settings-webauthn");
      await card.getByRole("switch", {name: adm(lang, "settings.webauthn.enabled")}).locator("xpath=ancestor::label").click();
      await card.getByRole("button", {name: adm(lang, "settings.webauthn.submit")}).click();
      await expect(page.getByRole("dialog", {name: adm(lang, "fresh.title")})).toBeVisible();
    },
  },
  // P6 (p6-catalog 16.1): the seven tabs of the catalogue on the mock of the routes A1 builds.
  {name: "catalog-status", path: "/catalog", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("version-current")).toBeVisible()},
  {name: "catalog-status-failed", path: "/catalog", handlers: {"GET /catalog/status": err(503, "service_unavailable")}, ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.locator("[role=alert]:not(#__next-route-announcer__)")).toBeVisible()},
  {name: "catalog-changes", path: "/catalog?tab=changes", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("changes-held")).toBeVisible()},
  {name: "catalog-filters", path: "/catalog?tab=filters", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("sources-list")).toBeVisible()},
  {name: "catalog-services", path: "/catalog?tab=services", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("services-list")).toBeVisible()},
  {name: "catalog-services-empty", path: "/catalog?tab=services", handlers: {"GET /catalog/services": {body: {items: [], categories: []}}}, ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("services-empty")).toBeVisible()},
  {
    name: "catalog-service-add",
    path: "/catalog?tab=services&dialog=addService",
    ready: catalogHeading("pages.catalog.title"),
    after: async (page, lang) => expect(page.getByRole("dialog", {name: catalogText(lang, "services.add.title")})).toBeVisible(),
  },
  {name: "catalog-lists", path: "/catalog?tab=lists", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("lists-rows")).toBeVisible()},
  {name: "catalog-geoip", path: "/catalog?tab=geoip", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("geoip-files")).toBeVisible()},
  {name: "catalog-coverage", path: "/catalog?tab=coverage", ready: catalogHeading("pages.catalog.title"), after: async (page) => expect(page.getByTestId("coverage-gate")).toBeVisible()},
];

for (const screen of SCREENS) {
  test(`${screen.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix, guard}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    const lang = matrix!.lang;
    if (screen.status === 404) guard.allowConsole(/status of 404/);
    await openAdmin(context, baseURL, {
      cookie: screen.signedIn !== false,
      me: screen.me,
      alerts: screen.alerts ? [alertFixture({severity: "critical", params: {provider: "sms_ir", class: "credit", code: "no_credit"}})] : [],
      handlers: {...handlers, ...screen.handlers},
    });
    if (screen.clock) await page.clock.install();
    const response = await page.goto(`/${lang}${screen.path}`);
    await screen.ready(page, lang);
    await screen.after?.(page, lang);
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!, status: screen.status});
    await expectAccessible(page, {screen: `admin-${screen.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}
