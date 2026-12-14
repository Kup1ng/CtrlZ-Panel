import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import accountEn from "../../../i18n/messages/en/account.json";
import accountFa from "../../../i18n/messages/fa/account.json";
import {ConfirmedUntil} from "./ConfirmedUntil.tsx";

// The line names the end of the reauth window in the product's zone (Asia/Tehran, p1-frontend 424), whatever the zone of the browser, and in
// the language's own digits. 11:37 UTC is 15:07 in Tehran (UTC+3:30, no daylight saving).
const render = (locale: "en" | "fa", reauthUntil: string | undefined) =>
  renderToString(
    <NextIntlClientProvider locale={locale} messages={{account: locale === "en" ? accountEn : accountFa}}>
      <ConfirmedUntil me={{security: {reauth_until: reauthUntil} as never}} />
    </NextIntlClientProvider>,
  );

describe("ConfirmedUntil", () => {
  it("shows the time in Tehran, with the digits of the language", () => {
    expect(render("en", "2026-12-05T11:37:00Z")).toMatch(/Confirmed until 3:07\sPM/);
    expect(render("fa", "2026-12-05T11:37:00Z")).toContain("۱۵:۰۷");
  });

  it("says nothing when no window is open or the value is not a time", () => {
    expect(render("en", undefined)).toBe("");
    expect(render("en", "not a time")).toBe("");
  });
});
