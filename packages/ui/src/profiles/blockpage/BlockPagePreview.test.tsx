import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import enRules from "../../../../i18n/messages/en/rules.json";
import faRules from "../../../../i18n/messages/fa/rules.json";
import {emptyDraft, type PageDraft} from "./blockPageModel.ts";
import {BlockPagePreview} from "./BlockPagePreview.tsx";

// The preview says what the node's block page says. These are the strings of `textFA` and `textEN` in `internal/blockpage/page.go` of the Node
// repository (Ctrl Z Node), copied here by hand: nothing in this repository reads that file, so a change there is made in both places.
const NODE_PAGE = {
  fa: {
    title: "این نشانی مسدود شده است",
    message: "دسترسی به این نشانی از طریق تنظیمات DNS شما مسدود شده است.",
    blocked: "نشانی مسدودشده",
    label: "پیام شما (اختیاری)",
    button: "درخواست رفع انسداد",
    link: "درخواست رفع انسداد",
  },
  en: {
    title: "This address is blocked",
    message: "Access to this address is blocked by your DNS settings.",
    blocked: "Blocked address",
    label: "Your message (optional)",
    button: "Request unblock",
    link: "Request unblock",
  },
};

const render = (lang: "en" | "fa", draft: Partial<PageDraft>) =>
  renderToString(
    <NextIntlClientProvider locale={lang} messages={{rules: lang === "en" ? enRules : faRules}}>
      <BlockPagePreview draft={{...emptyDraft, ...draft}} />
    </NextIntlClientProvider>,
  );

/** Each text is in the markup, after the one before it. */
function inOrder(html: string, texts: readonly string[]) {
  let at = 0;
  for (const text of texts) {
    const found = html.indexOf(`>${text}<`, at);
    expect(found, text).toBeGreaterThanOrEqual(0);
    at = found + text.length;
  }
}

describe.each(["en", "fa"] as const)("BlockPagePreview (%s)", (lang) => {
  const page = NODE_PAGE[lang];

  it("has the node's texts in the node's order, with the message box and the button for requests and our name below", () => {
    const html = render(lang, {mode: "default"});
    inOrder(html, [page.title, page.message, page.blocked, "blocked.example", page.label, page.button, "Ctrl Z"]);
    expect(html).toContain("<textarea");
  });

  it("has the node's link and no message box for a link of the user's own", () => {
    const html = render(lang, {mode: "custom"});
    inOrder(html, [page.title, page.message, page.blocked, "blocked.example", page.link, "Ctrl Z"]);
    expect(html).not.toContain("<textarea");
  });

  it("has neither with no unblock reporting, and not our name under a logo", () => {
    const html = render(lang, {logo: "00000000-0000-4000-8000-000000000001"});
    expect(html).not.toContain('data-testid="preview-action"');
    expect(html).not.toContain("<textarea");
    expect(html).not.toContain('data-testid="preview-brand"');
  });
});
