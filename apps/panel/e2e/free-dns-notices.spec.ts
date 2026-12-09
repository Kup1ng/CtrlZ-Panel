import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {flip} from "./endpoint-screens-support.ts";
import {ENDPOINT, deviceDialogPath, endpointPath, endpointsText} from "./endpoints-support.ts";
import {LANGS, openProfiles, type Handlers} from "./profiles-support.ts";

// Plan T-557 (D55), as D82 changes it: what the pages say about free DNS, by the switch the browser reads from GET /public/free-dns. Free DNS has its own
// pair of addresses (`primary_free_ip`), so the delete dialog and the Legacy DNS texts say that a device on an unlinked network gets no answer, and that free
// DNS is the separate pair. The add-address reminder, the IPv6 pair warning and the suspended-address sentence went with the manual add. When the route
// cannot be read, no text that depends on the switch is drawn. The incomplete state of the verify wizard is in verify.spec.ts.

test.use({viewport: {width: 1280, height: 900}});

const PAIR = {primary_free_ip: "203.0.113.53", fallback_free_ip: "203.0.113.54"};
const session = (ip: string) => ({
  id: "00000000-0000-4000-8000-0000000000e1",
  current: true,
  created_at: "2026-11-10T09:00:00Z",
  last_seen_at: "2026-11-25T09:00:00Z",
  auth_method: "password",
  ip,
  user_agent: "test",
});
const around = (ip: string, free: unknown = {enabled: true, ...PAIR}): Handlers => ({
  "GET /account/sessions": {body: {sessions: [session(ip)]}},
  "GET /public/free-dns": {body: free},
});

/** One mock for a whole case: the address and the switch are read at each request, so a case changes them between visits without removing the routes (the guard's own are on the context). */
function changing(initial: {ip: string; free: unknown}) {
  const now = {...initial};
  const handlers: Handlers = {
    "GET /account/sessions": () => ({body: {sessions: [session(now.ip)]}}),
    "GET /public/free-dns": () => ({body: now.free}),
  };
  return {now, handlers};
}

for (const {lang, dir} of LANGS) {
  const text = (path: string, values: Record<string, string | number> = {}) => endpointsText(lang, path, values);

  test.describe(`${lang} (${dir})`, () => {
    test("T-233, T-557: the delete dialog says what a Plain DNS device gets, by the switch, and nothing for an Endpoint with Plain DNS off", async ({page, context, baseURL}) => {
      const seen = changing({ip: "2001:db8::77", free: {enabled: true}});
      const mock = await openProfiles(context, baseURL, {handlers: seen.handlers});
      await page.goto(deviceDialogPath(lang, "delete", ENDPOINT.home));
      await expect(page.getByTestId("delete-free-dns")).toHaveText(text("dialogs.delete.freeDnsOn"));

      seen.now.free = {enabled: false};
      await page.goto(deviceDialogPath(lang, "delete", ENDPOINT.home));
      await expect(page.getByTestId("delete-free-dns")).toHaveText(text("dialogs.delete.freeDnsOff"));

      seen.now.free = {enabled: true};
      mock.screens.endpoints = mock.screens.endpoints.map((e) => (e.id === ENDPOINT.laptop ? {...e, legacy_dns: false} : e));
      await page.goto(deviceDialogPath(lang, "delete", ENDPOINT.laptop));
      await expect(page.getByRole("dialog")).toContainText(text("dialogs.delete.text", {name: "Laptop"}));
      await expect(page.getByTestId("delete-free-dns")).toHaveCount(0);
    });

    test("T-223, T-557: turning Plain DNS off in the edit dialog, and the Addresses page of an Endpoint that has it off, say what its devices get", async ({page, context, baseURL}) => {
      const seen = changing({ip: "2001:db8::77", free: {enabled: true}});
      const off = await openProfiles(context, baseURL, {handlers: seen.handlers});
      await page.goto(deviceDialogPath(lang, "edit", ENDPOINT.laptop));
      const dialog = page.getByRole("dialog", {name: text("dialogs.edit.title", {name: "Laptop"})});
      await dialog.getByRole("button", {name: text("dialogs.fields.advanced")}).click();
      await expect(dialog.getByTestId("legacy-off-free-dns")).toHaveCount(0);
      await flip(dialog, text("dialogs.fields.legacy"), false);
      await expect(dialog.getByTestId("legacy-off-free-dns")).toHaveText(text("freeDns.legacyOff.on"));

      seen.now.free = {enabled: false};
      off.screens.endpoints = off.screens.endpoints.map((e) => (e.id === ENDPOINT.home ? {...e, legacy_dns: false} : e));
      await page.goto(endpointPath(lang, ENDPOINT.home, "ips"));
      await expect(page.getByTestId("claims-section").getByTestId("legacy-off-free-dns")).toHaveText(text("freeDns.legacyOff.off"));
    });

    test.describe("the route cannot be read", () => {
      test.use({allowConsole: [/status of (429|5\d\d)/]});

      test("T-557: with no good answer (429, then 503) no text that depends on the switch is drawn, and the link of the page stays", async ({page, context, baseURL}) => {
        let status = 429;
        await openProfiles(context, baseURL, {
          handlers: {...around("203.0.113.200"), "GET /public/free-dns": () => ({status, body: {code: status === 429 ? "rate_limited" : "service_unavailable"}})},
        });
        for (status of [429, 503]) {
          await page.goto(endpointPath(lang, ENDPOINT.home, "ips"));
          await expect(page.getByTestId("claims-section")).toBeVisible();
          // The link and its buttons do not wait for the switch.
          await expect(page.getByTestId("claim-link-card")).toBeVisible();
          await page.goto(deviceDialogPath(lang, "delete", ENDPOINT.home));
          await expect(page.getByRole("dialog")).toContainText(text("dialogs.delete.text", {name: "Home router"}));
          await expect(page.getByTestId("delete-free-dns")).toHaveCount(0);
        }
      });
    });
  });
}
