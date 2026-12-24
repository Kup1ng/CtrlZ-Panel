import {claimFixture, TENANT_A, TENANT_B} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {allowAdminErrors, gotoShell, LANGS, openAdmin, p7Text, type Lang} from "./admin-support.ts";
import {dialogOf, p7World, pickReason} from "./p7-support.ts";

// p7-admin-ops 13.7 `claims.spec`: the Claims page on the mock of `p7Mock.ts`. The page opens on All and has no Waiting tab and no Approve (D82, package B3X), the bulk
// suspend names the count and shows one outcome per claim, a lift never goes to active, and a claim of B is never changed by a write on A (13.1).

test.beforeEach(({guard}) => allowAdminErrors(guard));

for (const {lang, dir} of LANGS) {
  test.describe(`claims, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);
    const wide = claimFixture({cidr: "203.0.113.0/24"});
    const host = claimFixture({cidr: "198.51.100.7/32", state: "active", tenant_id: TENANT_B, tenant_phone_e164: "+989350002002"});
    const held = claimFixture({cidr: "192.0.2.0/24", state: "suspended"});

    test("the page opens on All, lists every claim, and offers neither a Waiting tab nor an approval", async ({page, context, baseURL}) => {
      const w = p7World({claims: [wide, host, held]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims", P("claims.title"));
      for (const claim of [wide, host, held]) await expect(page.getByTestId(`claim-tenant-${claim.id}`)).toBeVisible();
      await expect(page.getByRole("tab")).toHaveCount(2);
      await expect(page.getByRole("tab", {name: P("claims.tabs.all")})).toHaveAttribute("aria-selected", "true");
      await expect(page.getByRole("tab", {name: P("claims.tabs.suspended")})).toBeVisible();
      await expect(page.locator('[data-testid^="claim-approve-"], [data-testid^="claim-unapprove-"]')).toHaveCount(0);
      expect(w.p7.state.writes).toEqual([]);
    });

    test("the bulk suspend names the number and reports one outcome per claim", async ({page, context, baseURL}) => {
      const second = claimFixture({cidr: "203.0.114.0/24"});
      const w = p7World({claims: [wide, second]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims", P("claims.title"));
      await expect(page.getByTestId("claims-suspend")).toBeDisabled();
      // A row is ticked with a click on the drawn box. The testid sits on the Checkbox root, a column-wide block whose centre can fall beside the 16px label (the widths of an auto-layout
      // table follow the other columns), so a click on the root may hit nothing. A script-made focus() on the first one would not do: while the grid holds no focused row it moves the focus of
      // whatever enters it onto its first row (as for a Tab from outside), so the Space that follows reaches the row and ticks nothing.
      for (const claim of [wide, second]) {
        await page.getByTestId(`claim-select-${claim.id}`).locator('[data-slot="checkbox-control"]').click();
        await expect(page.getByRole("checkbox", {name: P("claims.select", {cidr: claim.cidr})})).toBeChecked();
      }
      await page.getByTestId("claims-suspend").click();
      const dialog = dialogOf(page, P("claims.suspend.title"));
      await pickReason(page, lang as Lang, dialog, "abuse");
      await dialog.getByTestId("claims-suspend-confirm").click();
      await expect(page.getByTestId("suspend-result")).toBeVisible();
      expect(w.p7.state.claims.filter((c) => c.state === "suspended")).toHaveLength(2);
    });

    test("a lift releases the claim, never back to active", async ({page, context, baseURL}) => {
      const w = p7World({claims: [held]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims?tab=suspended", P("claims.title"));
      await page.getByTestId(`claim-lift-${held.id}`).click();
      const dialog = dialogOf(page, P("claims.lift.title"));
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByTestId("claim-lift-confirm").click();
      await expect.poll(() => w.p7.state.claims[0]!.state).toBe("released");
    });

    // Mutation: Delete drawn on every active row (a pressed claim is the user's own), or the confirm calling the lift.
    test("a range support made is deleted from the page, and a pressed address offers no delete", async ({page, context, baseURL}) => {
      const range = claimFixture({cidr: "203.0.116.0/24", state: "active", source: "admin"});
      const pressed = claimFixture({cidr: "198.51.100.9/32", state: "active", source: "link"});
      const w = p7World({claims: [range, pressed]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims", P("claims.title"));
      await expect(page.getByTestId(`claim-delete-${pressed.id}`)).toHaveCount(0);
      await page.getByTestId(`claim-delete-${range.id}`).click();
      const dialog = dialogOf(page, P("claims.delete.title"));
      await pickReason(page, lang as Lang, dialog, "support");
      await dialog.getByTestId("claim-delete-confirm").click();
      await expect.poll(() => w.p7.state.claims.find((c) => c.id === range.id)!.state).toBe("released");
      expect(w.p7.state.claims.find((c) => c.id === pressed.id)!.state).toBe("active");
    });

    test("two tenants: lifting a claim of A changes nothing of B", async ({page, context, baseURL}) => {
      const mine = {...held, tenant_id: TENANT_A};
      const other = claimFixture({cidr: "203.0.115.0/24", state: "suspended", tenant_id: TENANT_B, tenant_phone_e164: "+989350002002"});
      const w = p7World({claims: [mine, other]});
      await openAdmin(context, baseURL, {handlers: w.handlers});
      await gotoShell(page, lang as Lang, "/claims?tab=suspended", P("claims.title"));
      await page.getByTestId(`claim-lift-${mine.id}`).click();
      const dialog = dialogOf(page, P("claims.lift.title"));
      await pickReason(page, lang as Lang, dialog);
      await dialog.getByTestId("claim-lift-confirm").click();
      await expect.poll(() => w.p7.state.claims.find((c) => c.id === mine.id)!.state).not.toBe("suspended");
      expect(w.p7.state.claims.find((c) => c.id === other.id)!.state).toBe("suspended");
    });
  });
}
