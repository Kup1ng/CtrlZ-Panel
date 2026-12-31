import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import analyticsEn from "../../../../i18n/messages/en/analytics.json";
import analyticsFa from "../../../../i18n/messages/fa/analytics.json";
import {LogCutAlert} from "./LogCutAlert.tsx";

const render = (node: ReactNode, locale: "en" | "fa") =>
  renderToString(
    <NextIntlClientProvider locale={locale} messages={{analytics: locale === "en" ? analyticsEn : analyticsFa}}>
      {node}
    </NextIntlClientProvider>,
  );

// 2026-12-02 00:00 UTC.
const day = 1_796_169_600;

// Mutations: the disk's text blaming the plan; the resume sentence on a disk cut or on an old day; that sentence promising that the log
// comes back only at midnight; a placeholder left in the text; a plan of zero told as a cut of some day.
describe("LogCutAlert (p5-analytics 5.6)", () => {
  it("shows nothing without a notice", () => {
    expect(render(<LogCutAlert notice={null} />, "en")).toBe("");
  });

  it("tells a cut of today by the plan with the time its limit starts over, in both languages", () => {
    const notice = {kind: "plan", day, resumesAt: day + 86_400} as const;
    const en = render(<LogCutAlert notice={notice} />, "en");
    expect(en).toContain("reached your plan");
    expect(en).toContain("query counts are complete");
    expect(en).toContain("The daily limit starts over at");
    // An admin who raises the limit brings the log back before that time (review CLC-3-2).
    expect(en).toContain("sooner");
    expect(en).not.toContain("{");
    const fa = render(<LogCutAlert notice={notice} />, "fa");
    expect(fa).toContain("به سقف روزانه‌ی پلن شما رسید");
    expect(fa).toContain("شمارش سقف روزانه از ساعت");
    expect(fa).toContain("زودتر");
    expect(fa).not.toContain("{");
  });

  it("tells an old day without a time, and a disk cut without the plan", () => {
    const old = render(<LogCutAlert notice={{kind: "plan", day, resumesAt: undefined}} />, "en");
    expect(old).not.toContain("starts over");
    const en = render(<LogCutAlert notice={{kind: "disk", day}} />, "en");
    expect(en).toContain("short of storage");
    expect(en).not.toContain("your plan");
    expect(en).not.toContain("starts over");
    expect(render(<LogCutAlert notice={{kind: "disk", day}} />, "fa")).toContain("فضای ذخیره‌سازی سرویس");
  });

  it("says that a plan of zero keeps no log, in both languages", () => {
    expect(render(<LogCutAlert notice={{kind: "none"}} />, "en")).toContain("keeps no query log");
    expect(render(<LogCutAlert notice={{kind: "none"}} />, "fa")).toContain("پلن شما لاگ کوئری نگه نمی‌دارد");
  });
});
