// @vitest-environment jsdom
import {adminClockKeys} from "@ctrlz/api-client/admin/clockSkew.ts";
import type * as TenantHooks from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {ApiError} from "@ctrlz/api-client/errors.ts";
import {claimFixture, tenantFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {createAppFormat} from "@ctrlz/i18n/format.ts";
import {QueryClient, QueryClientProvider} from "@tanstack/react-query";
import {cleanup, fireEvent, render, screen} from "@testing-library/react";
import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {I18nProvider} from "react-aria-components";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import adminEn from "../../../../i18n/messages/en/admin.json";
import adminFa from "../../../../i18n/messages/fa/admin.json";
import commonEn from "../../../../i18n/messages/en/common.json";
import commonFa from "../../../../i18n/messages/fa/common.json";
import errorsEn from "../../../../i18n/messages/en/errors.json";
import errorsFa from "../../../../i18n/messages/fa/errors.json";
import p7En from "../../../../i18n/messages/en/p7.json";
import p7Fa from "../../../../i18n/messages/fa/p7.json";

// The dialog of "Add a range" (p7-admin-ops 6.5) on its own: the write, the fresh-code wrapper and the reason picker are other units, so ReasonAction is a stand-in
// that shows what the dialog hands it (`blocked`, the label and `run`). What is under test is the dialog's own part: Confirm stays off until the cidr reads, the
// page lists the presses it can see (each with its time, one made after the dialog opened too) or says there are none, and a refusal of the route reads in its own words, with the way to the Nodes page for a node's address.

const mutate = vi.fn();
const refetch = vi.fn();
vi.mock("@ctrlz/api-client/admin/hooks/tenants.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof TenantHooks>()),
  useAddIpRange: () => ({mutateAsync: mutate}),
  useTenant: () => ({refetch, isFetching: false, error: null}),
}));
vi.mock("@ctrlz/i18n/navigation.ts", () => ({Link: ({href, children, ...rest}: {href: string; children: ReactNode}) => <a href={href} {...rest}>{children}</a>}));

const shown: {run?: (v: {reason: string}) => Promise<unknown>} = {};
vi.mock("../shared/ReasonAction.tsx", () => ({
  ReasonAction: ({blocked, confirmLabel, children, run}: {blocked?: boolean; confirmLabel: string; children?: ReactNode; run: (v: {reason: string}) => Promise<unknown>}) => {
    shown.run = run;
    return (
      <div>
        {children}
        <button type="button" disabled={blocked} data-testid="confirm">
          {confirmLabel}
        </button>
      </div>
    );
  },
}));

const {RangeDialog} = await import("./TenantDialogs.tsx");

const ENDPOINT = "00000000-0000-4000-8000-0000000a2001";
const messages = {en: {p7: p7En, admin: adminEn, common: commonEn, errors: errorsEn}, fa: {p7: p7Fa, admin: adminFa, common: commonFa, errors: errorsFa}};
const tree = (lang: "en" | "fa", claims: ReturnType<typeof claimFixture>[], client: QueryClient) => (
  <QueryClientProvider client={client}>
    <I18nProvider locale={lang}>
      <NextIntlClientProvider locale={lang} messages={messages[lang]}>
        <RangeDialog view={tenantFixture({claims})} endpointId={ENDPOINT} onClose={() => undefined} />
      </NextIntlClientProvider>
    </I18nProvider>
  </QueryClientProvider>
);
/** `offset` is how far the server is ahead of this browser, as the `/me` fetch records it. */
const mount = (lang: "en" | "fa", claims = [] as ReturnType<typeof claimFixture>[], offset?: number) => {
  const client = new QueryClient();
  if (offset !== undefined) client.setQueryData(adminClockKeys.skew, offset);
  const view = render(tree(lang, claims, client));
  return {update: (next: ReturnType<typeof claimFixture>[]) => view.rerender(tree(lang, next, client))};
};
const type = (value: string) => fireEvent.change(screen.getByTestId("range-cidr"), {target: {value}});
const press = (cidr: string, over = {}) => claimFixture({endpoint_id: ENDPOINT, cidr, source: "link", proven_at: new Date(Date.now() - 3_600_000).toISOString(), ...over});

beforeEach(() => {
  mutate.mockReset();
  refetch.mockReset();
});
afterEach(cleanup);

for (const lang of ["en", "fa"] as const) {
  describe(`the range dialog, ${lang}`, () => {
    it("keeps Confirm off until the text is a canonical range, and never lets a host bit through", () => {
      mount(lang);
      const confirm = screen.getByTestId("confirm") as HTMLButtonElement;
      expect(confirm.disabled).toBe(true);
      type("203.0.113.5/24");
      expect(confirm.disabled).toBe(true);
      type("203.0.113.0/24");
      expect(confirm.disabled).toBe(false);
    });

    it("lists the recent presses inside the range, and says there are none when there are not", () => {
      mount(lang, [press("203.0.113.9/32"), press("198.51.100.9/32")]);
      type("203.0.113.0/24");
      expect(screen.getByTestId("range-presses").textContent).toContain("203.0.113.9/32");
      expect(screen.getByTestId("range-presses").textContent).not.toContain("198.51.100.9");
      type("192.0.2.0/24");
      expect(screen.queryByTestId("range-presses")).toBeNull();
      expect(screen.getByTestId("range-no-press")).toBeTruthy();
    });

    // Catches: the time left out of the row (6.5 asks for the address and the time).
    it("shows each press with its time, in the calendar and digits of the language", () => {
      const at = new Date(Date.now() - 3_600_000).toISOString();
      mount(lang, [press("203.0.113.9/32", {proven_at: at})]);
      type("203.0.113.0/24");
      expect(screen.getByTestId("range-presses").textContent).toContain(createAppFormat(lang).dateTime(at));
      expect(screen.getByTestId("range-presses").querySelector("time")?.getAttribute("dateTime")).toBe(at);
    });

    // Catches: no way to ask again, and a press that arrives after the dialog read the clock being dropped as "from the future".
    it("asks for the account again on the button, and lists a press made while the dialog was open", () => {
      const dialog = mount(lang);
      type("203.0.113.0/24");
      expect(screen.getByTestId("range-no-press")).toBeTruthy();
      fireEvent.click(screen.getByTestId("range-check-again"));
      expect(refetch).toHaveBeenCalledTimes(1);
      dialog.update([press("203.0.113.9/32", {proven_at: new Date(Date.now() + 60_000).toISOString()})]);
      expect(screen.getByTestId("range-presses").textContent).toContain("203.0.113.9/32");
    });

    // Catches: the server offset ignored. This browser runs two hours ahead, so a press 23 hours old by the server's clock reads as 25 hours old by its own.
    it("measures the age by the server's clock, not the browser's", () => {
      mount(lang, [press("203.0.113.9/32", {proven_at: new Date(Date.now() - 25 * 3_600_000).toISOString()})], -2 * 3_600_000);
      type("203.0.113.0/24");
      expect(screen.getByTestId("range-presses").textContent).toContain("203.0.113.9/32");
    });

    it("sends the trimmed cidr with the Endpoint, and a refusal for a node's address links to the Nodes page and still reaches the caller", async () => {
      mutate.mockRejectedValueOnce(new ApiError(409, "ip_unavailable", undefined, undefined, [{name: "cidr", code: "node_address"}]));
      mount(lang);
      type(" 203.0.113.0/24 ");
      await expect(shown.run!({reason: "support"})).rejects.toBeInstanceOf(ApiError);
      expect(mutate).toHaveBeenCalledWith({reason: "support", cidr: "203.0.113.0/24", endpointId: ENDPOINT});
      expect((await screen.findByTestId("range-node-link")).getAttribute("href")).toBe("/nodes");
      expect(screen.queryByTestId("range-unavailable")).toBeNull();
    });

    it("says in words that part of the range is held when the refusal names no field", async () => {
      mutate.mockRejectedValueOnce(new ApiError(409, "ip_unavailable"));
      mount(lang);
      type("203.0.113.0/24");
      await expect(shown.run!({reason: "support"})).rejects.toBeInstanceOf(ApiError);
      expect(await screen.findByTestId("range-unavailable")).toBeTruthy();
      expect(screen.queryByTestId("range-node-link")).toBeNull();
    });
  });
}
