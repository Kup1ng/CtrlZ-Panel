// @vitest-environment jsdom
import type * as TenantHooks from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {ApiError} from "@ctrlz/api-client/errors.ts";
import {claimFixture, tenantFixture} from "@ctrlz/api-client/testing/p7Fixtures.ts";
import {cleanup, fireEvent, render, screen} from "@testing-library/react";
import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {I18nProvider} from "react-aria-components";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import adminEn from "../../../../i18n/messages/en/admin.json";
import adminFa from "../../../../i18n/messages/fa/admin.json";
import errorsEn from "../../../../i18n/messages/en/errors.json";
import errorsFa from "../../../../i18n/messages/fa/errors.json";
import p7En from "../../../../i18n/messages/en/p7.json";
import p7Fa from "../../../../i18n/messages/fa/p7.json";

// The dialog of "Add a range" (p7-admin-ops 6.5) on its own: the write, the fresh-code wrapper and the reason picker are other units, so ReasonAction is a stand-in
// that shows what the dialog hands it (`blocked`, the label and `run`). What is under test is the dialog's own part: Confirm stays off until the cidr reads, the
// page lists the presses it can see or says there are none, and a refusal of the route reads in its own words, with the way to the Nodes page for a node's address.

const mutate = vi.fn();
vi.mock("@ctrlz/api-client/admin/hooks/tenants.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof TenantHooks>()),
  useAddIpRange: () => ({mutateAsync: mutate}),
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
const messages = {en: {p7: p7En, admin: adminEn, errors: errorsEn}, fa: {p7: p7Fa, admin: adminFa, errors: errorsFa}};
const mount = (lang: "en" | "fa", claims = [] as ReturnType<typeof claimFixture>[]) =>
  render(
    <I18nProvider locale={lang}>
      <NextIntlClientProvider locale={lang} messages={messages[lang]}>
        <RangeDialog view={tenantFixture({claims})} endpointId={ENDPOINT} onClose={() => undefined} />
      </NextIntlClientProvider>
    </I18nProvider>,
  );
const type = (value: string) => fireEvent.change(screen.getByTestId("range-cidr"), {target: {value}});
const press = (cidr: string, over = {}) => claimFixture({endpoint_id: ENDPOINT, cidr, source: "link", proven_at: new Date(Date.now() - 3_600_000).toISOString(), ...over});

beforeEach(() => mutate.mockReset());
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
