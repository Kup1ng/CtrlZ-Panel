import type {Page} from "@playwright/test";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {callsTo, openList, tick} from "./endpoint-screens-support.ts";
import {nf, text as endpointText} from "./endpoint-pages-support.ts";
import {AUTHORIZED, ENDPOINT, endpointPath} from "./endpoints-support.ts";
import {LANGS, PROFILE, text as profileText} from "./profiles-support.ts";

// The IPs page, spec p3 10, 5 (T-262, T-263, T-272): the Authorized IPs with their protections, add and batch delete, and the Dynamic DNS hosts. The
// Plain DNS part (the claim link and the addresses it made, D82) is ip-claims.spec.ts. Home router has four authorized addresses (the first is
// the address of this browser) and a Dynamic DNS host.

test.use({viewport: {width: 1280, height: 900}, allowConsole: [/status of 4\d\d/]});

const ipsPath = (lang: "fa" | "en", dialog = "") => `${endpointPath(lang, ENDPOINT.home, "ips")}${dialog ? `?ipDialog=${dialog}` : ""}`;

for (const {lang, dir} of LANGS) {
  const text = (path: string, values: Record<string, string | number> = {}) => endpointText(lang, path, values);
  const dialogOf = (page: Page, title: string) => page.getByRole("dialog", {name: title});
  const authorizedRow = (page: Page, cidr: string) => page.locator(".authorized-list").getByRole("listitem").filter({hasText: cidr});

  test.describe(`${lang} (${dir})`, () => {
    test("T-262: the authorized addresses show their kind, place and time, and the current one is marked and cannot be deleted", async ({page, context, baseURL}) => {
      await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      const current = authorizedRow(page, "203.0.113.7/32");
      await expect(current).toContainText(text("ips.authorized.source.manual"));
      await expect(current).toContainText("Tehran");
      await expect(current).toContainText("Example ISP");
      await expect(current).toContainText(text("ips.authorized.currentChip"));
      await expect(current.getByRole("button", {name: text("ips.authorized.deleteAria", {cidr: "203.0.113.7/32"})})).toBeDisabled();
      await expect(authorizedRow(page, "2001:db8::/48")).toContainText(text("ips.authorized.source.secure_dns"));
      await expect(authorizedRow(page, "192.0.2.9/32")).toContainText(text("ips.authorized.source.ddns"));
      await expect(authorizedRow(page, "198.51.100.0/24").getByRole("button", {name: text("ips.authorized.deleteAria", {cidr: "198.51.100.0/24"})})).toBeEnabled();
      // Only a hand-made address has the clean-up switch.
      await expect(authorizedRow(page, "2001:db8::/48").getByRole("switch")).toHaveCount(0);
    });

    test("T-262: the list is searched on the server and copied from", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await context.grantPermissions(["clipboard-read", "clipboard-write"]);
      await page.goto(ipsPath(lang));
      await page.getByRole("searchbox", {name: text("ips.authorized.searchLabel")}).fill("198.51");
      await expect.poll(() => callsTo(mock.calls, "GET", `/endpoints/${ENDPOINT.home}/authorized-ips`).some((c) => c.query.get("q") === "198.51")).toBe(true);
      await expect(authorizedRow(page, "203.0.113.7/32")).toHaveCount(0);
      await authorizedRow(page, "198.51.100.0/24").getByRole("button", {name: text("ips.authorized.copyAria", {cidr: "198.51.100.0/24"})}).click();
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("198.51.100.0/24");
      await page.getByRole("searchbox", {name: text("ips.authorized.searchLabel")}).fill("nothing like it");
      await expect(page.getByText(text("ips.authorized.emptyFiltered"))).toBeVisible();
    });

    test("T-262: add takes an address, a subnet or a list, checks each before a request, and names the entry the server refuses", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      await page.getByRole("button", {name: text("ips.authorized.add"), exact: true}).first().click();
      const dialog = dialogOf(page, text("ips.add.title"));
      await expect(page).toHaveURL(/ipDialog=add$/);
      const field = dialog.getByRole("textbox", {name: text("ips.add.field")});
      await field.fill("203.0.113.200/32\n198.51.100.128/25, nonsense");
      await dialog.getByRole("button", {name: text("ips.add.submit"), exact: true}).click();
      await expect(dialog.getByText(text("ips.add.badEntry", {n: nf(lang, 3), text: "nonsense"}))).toBeVisible();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/authorized-ips`)).toHaveLength(0);

      await field.fill("203.0.113.200/32\n198.51.100.0/24");
      await dialog.getByRole("button", {name: text("ips.add.submit"), exact: true}).click();
      await expect(dialog.getByRole("alert").getByText(new RegExp("198\\.51\\.100\\.0/24"))).toBeVisible();

      await field.fill("203.0.113.200/32, ۱۹۸.۵۱.۱۰۰.۱۲۸/۲۵");
      await dialog.getByRole("button", {name: text("ips.add.submit"), exact: true}).click();
      await expect(dialog).toBeHidden();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/authorized-ips`).at(-1)!.body).toEqual({cidrs: ["203.0.113.200/32", "198.51.100.128/25"]});
      await expect(authorizedRow(page, "198.51.100.128/25")).toBeVisible();
    });

    test("T-262: select several and delete them after a confirmation", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      await page.getByRole("button", {name: text("ips.authorized.menu")}).click();
      await page.getByRole("menuitem", {name: text("ips.authorized.select")}).click();
      // The current address cannot be ticked.
      await expect(page.getByRole("checkbox", {name: text("ips.authorized.selectAria", {cidr: "203.0.113.7/32"})})).toBeDisabled();
      await tick(page.getByRole("checkbox", {name: text("ips.authorized.selectAria", {cidr: "198.51.100.0/24"})}));
      await tick(page.getByRole("checkbox", {name: text("ips.authorized.selectAria", {cidr: "192.0.2.9/32"})}));
      await page.getByRole("toolbar").getByRole("button", {name: new RegExp(text("ips.authorized.deleteSelected"))}).click();
      const dialog = dialogOf(page, text("ips.delete.title", {count: nf(lang, 2)}));
      await dialog.getByRole("button", {name: text("ips.delete.submit"), exact: true}).click();
      await expect(dialog).toBeHidden();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/authorized-ips:delete`)[0]!.body).toEqual({ids: [expect.any(String), expect.any(String)]});
      await expect(authorizedRow(page, "198.51.100.0/24")).toHaveCount(0);
      await expect(authorizedRow(page, "203.0.113.7/32")).toBeVisible();
    });

    test("T-263: under Require the last address is marked and kept, and a selection that would empty the list cannot be sent", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, require_authorized_ips: true} : e));
      const keep = mock.screens.authorized.get(ENDPOINT.home)!;
      mock.screens.authorized.set(ENDPOINT.home, keep.filter((r) => r.id !== AUTHORIZED.current && r.cidr !== "192.0.2.9/32" && r.cidr !== "2001:db8::/48"));
      await page.goto(ipsPath(lang));
      const last = authorizedRow(page, "198.51.100.0/24");
      await expect(last).toContainText(text("ips.authorized.lastChip"));
      await expect(last.getByRole("button", {name: text("ips.authorized.deleteAria", {cidr: "198.51.100.0/24"})})).toBeDisabled();
      await expect(page.getByText(text("ips.authorized.requireOn"))).toBeVisible();
      expect(callsTo(mock.calls, "POST", /authorized-ips:delete$/)).toHaveLength(0);

      // With two, a selection of both is refused on the page, and one of them is not.
      mock.screens.authorized.set(ENDPOINT.home, keep.filter((r) => r.id !== AUTHORIZED.current && r.cidr !== "192.0.2.9/32"));
      await page.reload();
      await page.getByRole("button", {name: text("ips.authorized.menu")}).click();
      await page.getByRole("menuitem", {name: text("ips.authorized.select")}).click();
      await tick(page.getByRole("checkbox", {name: text("ips.authorized.selectAria", {cidr: "198.51.100.0/24"})}));
      await tick(page.getByRole("checkbox", {name: text("ips.authorized.selectAria", {cidr: "2001:db8::/48"})}));
      await page.getByRole("toolbar").getByRole("button", {name: new RegExp(text("ips.authorized.deleteSelected"))}).click();
      const dialog = dialogOf(page, text("ips.delete.title", {count: nf(lang, 2)}));
      await expect(dialog.getByRole("button", {name: text("ips.delete.submit"), exact: true})).toBeDisabled();
      await expect(dialog).toContainText(lang === "fa" ? "آخرین نشانی حذف نمی‌شود" : /last address/i);
      expect(callsTo(mock.calls, "POST", /authorized-ips:delete$/)).toHaveLength(0);
    });

    test("T-263: a refusal of the server (a protection the page did not know of) is said in words and keeps the dialog", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.on("POST /endpoints/{id}/authorized-ips:delete", {status: 422, body: errorBody("validation_failed", {fields: [{name: "/ids/0", code: "current_address"}]})});
      await page.goto(ipsPath(lang));
      await page.getByRole("button", {name: text("ips.authorized.deleteAria", {cidr: "198.51.100.0/24"})}).click();
      const dialog = dialogOf(page, text("ips.delete.title", {count: nf(lang, 1)}));
      await dialog.getByRole("button", {name: text("ips.delete.submit"), exact: true}).click();
      await expect(dialog.getByRole("alert")).toContainText(lang === "fa" ? "این نشانی فعلی شماست" : /current address/i);
      await expect(dialog).toBeVisible();
    });

    test("T-262: the switch of a hand-made address turns its clean-up on", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      const row = authorizedRow(page, "203.0.113.7/32");
      await row.getByText(text("ips.authorized.cleanup"), {exact: true}).click();
      await expect.poll(() => callsTo(mock.calls, "PATCH", /authorized-ips\/[^/]+$/).length).toBe(1);
      expect(callsTo(mock.calls, "PATCH", /authorized-ips\/[^/]+$/)[0]!.body).toEqual({cleanup_opt_in: true});
    });

    test("T-272: Dynamic DNS hosts are listed when the Endpoint uses them, added, and deleted with a confirmation", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang));
      await expect(page.getByTestId("ddns-section")).toHaveCount(0);
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, authorize_ddns: true} : e));
      await page.reload();
      const section = page.getByTestId("ddns-section");
      await expect(section).toContainText("home.example.org");
      await section.getByRole("textbox", {name: text("ips.ddns.field")}).fill("office.example.org");
      await section.getByRole("button", {name: text("ips.ddns.add"), exact: true}).click();
      await expect(section).toContainText("office.example.org");
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/ddns-hosts`)[0]!.body).toEqual({hostname: "office.example.org"});
      await section.getByRole("textbox", {name: text("ips.ddns.field")}).fill("office.example.org");
      await section.getByRole("button", {name: text("ips.ddns.add"), exact: true}).click();
      await expect(section.getByText(lang === "fa" ? "از قبل وجود دارد." : /already exists/i)).toBeVisible();

      await section.getByRole("button", {name: text("ips.ddns.deleteAria", {name: "home.example.org"})}).click();
      const dialog = dialogOf(page, text("ips.ddns.deleteTitle", {name: "home.example.org"}));
      await dialog.getByRole("button", {name: text("ips.ddns.deleteSubmit")}).click();
      await expect(dialog).toBeHidden();
      await expect(section).not.toContainText("home.example.org");
    });

    test("S6-r1-5: a bare address is sent as typed and the server makes it a host prefix", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      await page.goto(ipsPath(lang, "add"));
      const dialog = dialogOf(page, text("ips.add.title"));
      await dialog.getByRole("textbox", {name: text("ips.add.field")}).fill("203.0.113.201");
      await dialog.getByRole("button", {name: text("ips.add.submit"), exact: true}).click();
      await expect(dialog).toBeHidden();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/authorized-ips`).at(-1)!.body).toEqual({cidrs: ["203.0.113.201"]});
      await expect(authorizedRow(page, "203.0.113.201/32")).toBeVisible();
    });

    test("S6-r1-5: a Dynamic DNS host delete the server refuses names the protection and keeps the dialog", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, authorize_ddns: true} : e));
      await page.goto(ipsPath(lang));
      const section = page.getByTestId("ddns-section");
      const cancel = lang === "fa" ? "انصراف" : "Cancel";
      const refusal = async (code: string, words: RegExp) => {
        mock.on("POST /endpoints/{id}/ddns-hosts/{hid}:delete", {status: 422, body: errorBody("validation_failed", {fields: [{name: "/hostname", code}]})});
        await section.getByRole("button", {name: text("ips.ddns.deleteAria", {name: "home.example.org"})}).click();
        const dialog = dialogOf(page, text("ips.ddns.deleteTitle", {name: "home.example.org"}));
        await dialog.getByRole("button", {name: text("ips.ddns.deleteSubmit")}).click();
        await expect(dialog.getByRole("alert")).toContainText(words);
        await expect(dialog).toBeVisible();
        await dialog.getByRole("button", {name: cancel}).click();
        await expect(dialog).toBeHidden();
      };
      await refusal("current_address", lang === "fa" ? /این نشانی فعلی شماست/ : /current address/i);
      await refusal("last_authorized", lang === "fa" ? /آخرین نشانی حذف نمی‌شود/ : /last address/i);
    });

    // Under Require, a delete of authorized rows, a host delete and the clean-up switched on take every profile of the slots away, so the server
    // needs the password of each locked one (spec p3 5): the first ask says every password is needed, not that one may be enough (S6-r1-8).
    test("S6-r1-8: with Require on and two locked slot profiles, deleting an address and turning clean-up on ask for every password", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.screens.profiles = mock.screens.profiles.map((p) => (p.id === PROFILE.travel ? {...p, locked: true} : p));
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, require_authorized_ips: true, profile_id: PROFILE.office, profile2_id: PROFILE.travel} : e));
      const needsBoth = (call: {body: unknown}) => {
        const sent = (call.body as {lock_passwords?: {profile_id: string; password: string}[]}).lock_passwords ?? [];
        return sent.length < 2 ? {status: 423, body: errorBody("profile_locked", {fields: [{name: "/lock_passwords", code: "required"}]})} : {status: 204};
      };
      mock.on("POST /endpoints/{id}/authorized-ips:delete", needsBoth);
      mock.on("PATCH /endpoints/{id}/authorized-ips/{aid}", needsBoth);
      await page.goto(ipsPath(lang));
      const needed = page.getByRole("dialog", {name: profileText(lang, "profiles", "lock.dialog.needTitle")});
      const cancel = lang === "fa" ? "انصراف" : "Cancel";

      await page.getByRole("button", {name: text("ips.authorized.deleteAria", {cidr: "198.51.100.0/24"})}).click();
      const confirm = dialogOf(page, text("ips.delete.title", {count: nf(lang, 1)}));
      await confirm.getByRole("button", {name: text("ips.delete.submit"), exact: true}).click();
      await expect(needed).toBeVisible();
      await expect(needed).toContainText(profileText(lang, "profiles", "lock.dialog.needText"));
      await expect(needed).not.toContainText(profileText(lang, "profiles", "lock.dialog.needAnyText"));
      await needed.getByRole("button", {name: cancel}).click();
      await expect(needed).toBeHidden();
      await confirm.getByRole("button", {name: cancel}).click();
      await expect(confirm).toBeHidden();

      await authorizedRow(page, "203.0.113.7/32").getByText(text("ips.authorized.cleanup"), {exact: true}).click();
      await expect(needed).toBeVisible();
      await expect(needed).toContainText(profileText(lang, "profiles", "lock.dialog.needText"));
      await expect(needed).not.toContainText(profileText(lang, "profiles", "lock.dialog.needAnyText"));
    });

    test("S6-r3-3: a prefix wider than the allowed width is refused with the limit named, and the hint names it before", async ({page, context, baseURL}) => {
      const mock = await openList(context, baseURL);
      mock.on("POST /endpoints/{id}/authorized-ips", {status: 422, body: errorBody("validation_failed", {fields: [{name: "/cidrs/0", code: "out_of_range"}]})});
      await page.goto(ipsPath(lang));
      await page.getByRole("button", {name: text("ips.authorized.add"), exact: true}).first().click();
      const dialog = dialogOf(page, text("ips.add.title"));
      await expect(dialog.getByText(/\/16/)).toBeVisible();
      await dialog.getByRole("textbox", {name: text("ips.add.field")}).fill("10.0.0.0/8");
      await dialog.getByRole("button", {name: text("ips.add.submit"), exact: true}).click();
      await expect(dialog.getByRole("alert")).toContainText(text("ips.add.outOfRange"));
      await expect(dialog.getByRole("alert")).toContainText("10.0.0.0/8");
    });

    test("an Endpoint with nothing of either kind offers both first steps", async ({page, context, baseURL}) => {
      await openList(context, baseURL);
      await page.goto(endpointPath(lang, ENDPOINT.laptop, "ips"));
      await expect(page.getByText(text("ips.claims.empty"), {exact: true})).toBeVisible();
      await expect(page.getByText(text("ips.authorized.empty"), {exact: true})).toBeVisible();
    });
  });
}
