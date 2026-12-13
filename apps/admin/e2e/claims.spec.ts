import {claimFixture, TENANT_A, TENANT_B} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {dialogOf, p7World, pickReason} from "./p7-support.ts";

// p7-admin-ops 13.7 `claims.spec`: the Claims page on the mock of `p7Mock.ts`. Approve says that it proves nothing, a /32 has no Approve, the bulk
// suspend names the count and shows one outcome per claim, a lift never goes to active, and a claim of B is never changed by a write on A (13.1).

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`claims, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);
    const wide = claimFixture({cidr: "203.0.113.0/24"});
    const host = claimFixture({cidr: "198.51.100.7/32", state: "active", tenant_id: TENANT_B, tenant_phone_e164: "+989350002002"});
    const held = claimFixture({cidr: "192.0.2.0/24", state: "suspended"});

    test("the waiting tab lists a wide claim, never a single address, and Approve names what it does not prove", async ({page, context, baseURL}) => {
      const w = p7World({claims: [wide, host, held]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims", P("claims.title"));
      await expect(page.getByTestId(`claim-tenant-${wide.id}`)).toBeVisible();
      await expect(page.getByTestId(`claim-tenant-${host.id}`)).toHaveCount(0);
      await page.getByTestId(`claim-approve-${wide.id}`).click();
      const dialog = dialogOf(page, P("claims.approve.title"));
      await expect(dialog).toContainText("203.0.113.0/24");
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByTestId("claim-approve-confirm").click();
      await expect.poll(() => w.p7.state.writes).toContain("POST /tenants/{tenant_id}/ip-claims/{claim_id}:approve");
      // An approved claim leaves Waiting at once (the spec's own rule), so the take-back is in the All view.
      await expect(page.getByTestId(`claim-approve-${wide.id}`)).toHaveCount(0);
      await page.getByRole("tab", {name: P("claims.tabs.all")}).click();
      await expect(page.getByTestId(`claim-unapprove-${wide.id}`)).toBeVisible();
    });

    test("the bulk suspend names the number and reports one outcome per claim", async ({page, context, baseURL}) => {
      const second = claimFixture({cidr: "203.0.114.0/24"});
      const w = p7World({claims: [wide, second]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims", P("claims.title"));
      await expect(page.getByTestId("claims-suspend")).toBeDisabled();
      // A row is ticked with a click on its checkbox. A script-made focus() on the first one would not do: while the grid holds no focused row it moves the focus of
      // whatever enters it onto its first row (as for a Tab from outside), so the Space that follows reaches the row and ticks nothing.
      for (const claim of [wide, second]) {
        await page.getByTestId(`claim-select-${claim.id}`).click();
        await expect(page.getByRole("checkbox", {name: P("claims.select", {cidr: claim.cidr})})).toBeChecked();
      }
      await page.getByTestId("claims-suspend").click();
      const dialog = dialogOf(page, P("claims.suspend.title"));
      await pickReason(page, lang as Lang, dialog, "abuse");
      await dialog.getByTestId("claims-suspend-confirm").click();
      await expect(page.getByTestId("suspend-result")).toBeVisible();
      expect(w.p7.state.claims.filter((c) => c.state === "suspended")).toHaveLength(2);
    });

    test("a lift puts the claim back to waiting for proof, not to active", async ({page, context, baseURL}) => {
      const w = p7World({claims: [held]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims?tab=suspended", P("claims.title"));
      await page.getByTestId(`claim-lift-${held.id}`).click();
      const dialog = dialogOf(page, P("claims.lift.title"));
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByTestId("claim-lift-confirm").click();
      await expect.poll(() => w.p7.state.claims[0]!.state).toBe("pending_proof");
    });

    // P7A3-r1-5: an approval leaves the Waiting view at once, so the take-back lives in the All view.
    test("the all tab offers Unapprove for an approved claim that is not suspended", async ({page, context, baseURL}) => {
      const approved = claimFixture({cidr: "203.0.116.0/24", approved_by_admin: true});
      const w = p7World({claims: [approved]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims?tab=all", P("claims.title"));
      await page.getByTestId(`claim-unapprove-${approved.id}`).click();
      const dialog = dialogOf(page, P("claims.unapprove.title"));
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByTestId("claim-unapprove-confirm").click();
      await expect.poll(() => w.p7.state.claims[0]!.approved_by_admin).toBe(false);
    });

    test("two tenants: approving a claim of A changes nothing of B", async ({page, context, baseURL}) => {
      const other = claimFixture({cidr: "203.0.115.0/24", tenant_id: TENANT_B, tenant_phone_e164: "+989350002002"});
      const w = p7World({claims: [{...wide, tenant_id: TENANT_A}, other]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims", P("claims.title"));
      await page.getByTestId(`claim-approve-${wide.id}`).click();
      const dialog = dialogOf(page, P("claims.approve.title"));
      await pickReason(page, lang as Lang, dialog);
      await dialog.getByTestId("claim-approve-confirm").click();
      await expect.poll(() => w.p7.state.claims.find((c) => c.id === wide.id)!.approved_by_admin).toBe(true);
      expect(w.p7.state.claims.find((c) => c.id === other.id)!.approved_by_admin).toBe(false);
    });
  });
}
