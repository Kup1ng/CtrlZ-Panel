import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import errorsEn from "../../../i18n/messages/en/errors.json";
import errorsFa from "../../../i18n/messages/fa/errors.json";
import {MaintenanceNotice} from "./MaintenanceNotice.tsx";

const render = (node: ReactNode, locale: "en" | "fa" = "en") =>
  renderToString(
    <NextIntlClientProvider locale={locale} messages={{errors: locale === "en" ? errorsEn : errorsFa}}>
      {node}
    </NextIntlClientProvider>,
  );

describe("MaintenanceNotice (p7-admin-ops 8.3)", () => {
  it("shows nothing when the admin has no banner on", () => {
    expect(render(<MaintenanceNotice notice={undefined} />)).toBe("");
  });

  it("shows the admin's words, then the fixed sentence that DNS filtering is not affected", () => {
    const html = render(<MaintenanceNotice notice={{text: "Statistics are being rebuilt."}} testId="n" />);
    expect(html).toContain("Statistics are being rebuilt.");
    expect(html).toContain("DNS filtering is not affected.");
    expect(html.indexOf("Statistics are being rebuilt.")).toBeLessThan(html.indexOf("DNS filtering is not affected."));
    expect(html).toContain('data-testid="n"');
    // No end, no "until".
    expect(html).not.toContain("Until");
  });

  it("names the end when there is one, and says the same in Persian", () => {
    const en = render(<MaintenanceNotice notice={{text: "Work", until: "2026-12-10T12:00:00Z"}} />);
    expect(en).toContain("Until ");
    const fa = render(<MaintenanceNotice notice={{text: "کار", until: "2026-12-10T12:00:00Z"}} />, "fa");
    expect(fa).toContain("فیلترینگ DNS تحت تاثیر نیست.");
    expect(fa).toContain("تا ");
  });

  it("gives the admin's text its own direction and keeps markup out of it", () => {
    const html = render(<MaintenanceNotice notice={{text: "<b>bold</b>"}} />);
    expect(html).toContain('dir="auto"');
    expect(html).not.toContain("<b>");
  });
});
