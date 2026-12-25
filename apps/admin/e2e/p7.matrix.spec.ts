import {adminAnnouncementFixture, claimFixture, erasureFixture, feedbackFixture, TENANT_A, tenantFixture, upgradeClosedFixture, upgradeStoppedFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import type {Page} from "@playwright/test";
import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {allowAdminErrors, err, errText, type Handlers, type Lang, openAdmin, p7Text} from "./admin-support.ts";
import {dialogOf, headerAction, p7World, pickReason} from "./p7-support.ts";

// The smoke case of every P7 admin screen and dialog (p7-admin-ops 13.7, spec 17.1, 19.2) on all 12 projects (three widths, two languages, two
// themes): the page renders in the project's language, direction and theme, has no sideways scroll, carries dark text on the accent, and has no
// serious or critical axe violation. Each state that draws something else is its own screen: empty, failed, a dialog, a one-time result.

test.beforeEach(({guard}) => allowAdminErrors(guard));

type Screen = {
  name: string;
  path: string;
  /** The model's starting state. */
  world?: Parameters<typeof p7World>[0];
  handlers?: Handlers;
  after?: (page: Page, lang: Lang) => Promise<void>;
};

const claims = [claimFixture(), claimFixture({cidr: "203.0.114.0/24", overlaps: true}), claimFixture({cidr: "192.0.2.0/24", state: "suspended"})];
const announcements = [
  adminAnnouncementFixture({banner: true, severity: "warning"}),
  adminAnnouncementFixture({state: "scheduled", starts_at: "2099-01-01T00:00:00Z"}),
  adminAnnouncementFixture({state: "ended", ends_at: "2026-12-11T00:00:00Z"}),
];
const messages = [feedbackFixture(), feedbackFixture({kind: "false_positive", status: "replied"}), feedbackFixture({kind: "feature", status: "closed"})];
const RANGE_ENDPOINT = "00000000-0000-4000-8000-0000000a2001";
const rangePress = claimFixture({id: "10000000-0000-4000-8000-0000000000c1", endpoint_id: RANGE_ENDPOINT, cidr: "203.0.113.9/32", source: "link", proven_at: new Date(Date.now() - 3_600_000).toISOString()});
const erasures = [erasureFixture({overdue: true}), erasureFixture({keep_analytics: true})];

const SCREENS: Screen[] = [
  {name: "users", path: "/users", after: (page) => expect(page.getByTestId("users-filters")).toBeVisible()},
  {name: "users-empty", path: "/users", world: {tenants: []}},
  {name: "users-failed", path: "/users", handlers: {"GET /users": err(503, "service_unavailable")}},
  {name: "tenant-overview", path: `/users/${TENANT_A}`, after: (page) => expect(page.getByTestId("tenant-page")).toBeVisible()},
  {name: "tenant-security", path: `/users/${TENANT_A}?tab=security`, after: (page) => expect(page.getByTestId("tenant-reset")).toBeVisible()},
  {name: "tenant-plan", path: `/users/${TENANT_A}?tab=plan`, after: (page) => expect(page.getByTestId("caps-edit")).toBeVisible()},
  {name: "tenant-endpoints", path: `/users/${TENANT_A}?tab=endpoints`},
  {name: "tenant-history", path: `/users/${TENANT_A}?tab=history`, after: (page) => expect(page.getByTestId("tenant-event").first()).toBeVisible()},
  {name: "tenant-deleting", path: `/users/${TENANT_A}`, world: {tenants: [tenantFixture({status: "deleting"})]}},
  {name: "tenant-not-found", path: "/users/00000000-0000-4000-8000-00000000ffff", handlers: {}},
  {
    name: "tenant-suspend-dialog",
    path: `/users/${TENANT_A}`,
    after: async (page, lang) => {
      await headerAction(page, lang, p7Text(lang, "tenant.actions.suspend"));
      await expect(dialogOf(page, p7Text(lang, "tenant.suspend.title"))).toBeVisible();
    },
  },
  {
    // p7-admin-ops 6.5 (T-336): the admin range, empty (Confirm off, the no-press warning) and with a press inside it; then a refusal in words, and the node's address with its link.
    name: "tenant-range-dialog",
    path: `/users/${TENANT_A}?tab=endpoints`,
    after: async (page, lang) => {
      await page.getByTestId(`range-${RANGE_ENDPOINT}`).click();
      await expect(dialogOf(page, p7Text(lang, "tenant.range.title"))).toBeVisible();
      await expect(page.getByTestId("range-no-press")).toBeVisible();
    },
  },
  {
    name: "tenant-range-press",
    path: `/users/${TENANT_A}?tab=endpoints`,
    world: {tenants: [tenantFixture({claims: [rangePress]})]},
    after: async (page, lang) => {
      await page.getByTestId(`range-${RANGE_ENDPOINT}`).click();
      const dialog = dialogOf(page, p7Text(lang, "tenant.range.title"));
      await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
      await expect(dialog.getByTestId("range-presses")).toContainText("203.0.113.9/32");
    },
  },
  {
    name: "tenant-range-refused",
    path: `/users/${TENANT_A}?tab=endpoints`,
    handlers: {"POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims": err(409, "ip_not_proven")},
    after: async (page, lang) => {
      await page.getByTestId(`range-${RANGE_ENDPOINT}`).click();
      const dialog = dialogOf(page, p7Text(lang, "tenant.range.title"));
      await dialog.getByTestId("range-cidr").fill("203.0.113.0/24");
      await pickReason(page, lang, dialog, "support");
      await dialog.getByRole("button", {name: p7Text(lang, "tenant.range.confirm")}).click();
      await expect(dialog.getByTestId("action-error")).toHaveText(errText(lang, "ip_not_proven"));
    },
  },
  {
    name: "tenant-range-node-address",
    path: `/users/${TENANT_A}?tab=endpoints`,
    after: async (page, lang) => {
      await page.getByTestId(`range-${RANGE_ENDPOINT}`).click();
      const dialog = dialogOf(page, p7Text(lang, "tenant.range.title"));
      await dialog.getByTestId("range-cidr").fill("93.184.216.0/24");
      await pickReason(page, lang, dialog, "support");
      await dialog.getByRole("button", {name: p7Text(lang, "tenant.range.confirm")}).click();
      await expect(dialog.getByTestId("range-node-link")).toBeVisible();
    },
  },
  {name: "erasures", path: "/erasures", world: {erasures}},
  {name: "erasures-empty", path: "/erasures"},
  {name: "claims", path: "/claims", world: {claims}},
  {name: "claims-suspended", path: "/claims?tab=suspended", world: {claims}},
  {name: "claims-empty", path: "/claims"},
  {name: "plans", path: "/plans", after: (page) => expect(page.getByTestId("plans-list")).toBeVisible()},
  {name: "plans-failed", path: "/plans", handlers: {"GET /plans": err(503, "service_unavailable")}},
  {
    name: "plan-editor",
    path: "/plans",
   
    after: async (page, lang) => {
      await page.locator(".page-header").getByRole("button", {name: p7Text(lang, "plans.create")}).click();
      await expect(dialogOf(page, p7Text(lang, "plans.editor.createTitle"))).toBeVisible();
    },
  },
  {name: "announcements", path: "/announcements?tab=live", world: {announcements}},
  {name: "announcements-scheduled", path: "/announcements?tab=scheduled", world: {announcements}},
  {name: "announcements-empty", path: "/announcements?tab=live"},
  {name: "maintenance", path: "/announcements?tab=maintenance", after: (page) => expect(page.getByTestId("maintenance")).toBeVisible()},
  {
    name: "announcement-form",
    path: "/announcements",
   
    after: async (page, lang) => {
      await page.locator(".page-header").getByRole("button", {name: p7Text(lang, "announcements.create")}).click();
      await expect(dialogOf(page, p7Text(lang, "announcements.form.createTitle"))).toBeVisible();
    },
  },
  {name: "feedback", path: "/feedback", world: {feedback: messages}},
  {name: "feedback-empty", path: "/feedback"},
  {name: "feedback-item", path: "/feedback", world: {feedback: messages}, after: async (page) => {
    await page.getByTestId(`feedback-open-${messages[0]!.id}`).click();
    await expect(page.getByTestId("feedback-item")).toBeVisible();
  }},
  {name: "backup", path: "/backup", after: (page) => expect(page.getByTestId("backup-page")).toBeVisible()},
  {name: "backup-failed", path: "/backup", handlers: {"GET /ops/backup": err(503, "service_unavailable")}},
  {name: "upgrade", path: "/upgrade", after: (page) => expect(page.getByTestId("upgrade-page")).toBeVisible()},
  {name: "upgrade-stopped", path: "/upgrade", world: {upgrade: upgradeStoppedFixture()}, after: (page) => expect(page.getByTestId("upgrade-steps")).toBeVisible()},
  {name: "upgrade-closed", path: "/upgrade", world: {upgrade: upgradeClosedFixture()}, after: (page) => expect(page.getByTestId("rollback-closed-reason")).toBeVisible()},
  {name: "upgrade-failed", path: "/upgrade", handlers: {"GET /ops/upgrade": err(503, "service_unavailable")}},
  {name: "invites", path: "/invites"},
];

for (const screen of SCREENS) {
  test(`p7 ${screen.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix, guard}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    const lang = matrix!.lang;
    if (screen.name === "tenant-not-found") guard.allowConsole(/status of 404/);
    const w = p7World(screen.world);
    await openAdmin(context, baseURL, {handlers: {...w.handlers, ...screen.handlers}});
    const response = await page.goto(`/${lang}${screen.path}`);
    await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
    await screen.after?.(page, lang);
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `admin-p7-${screen.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}
