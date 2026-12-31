import {NextIntlClientProvider} from "next-intl";
import {renderToStaticMarkup} from "react-dom/server";
import {describe, expect, it} from "vitest";

import en from "../../../i18n/messages/en/rules.json";
import fa from "../../../i18n/messages/fa/rules.json";
import {RequestedName} from "./RequestedName.tsx";

// The name of an unblock request (WEB-1). The press that shows the whole name, and the question before a long one is allowed, are blockpage.spec.ts.

const LOOKALIKE = "www.khanacademy.org.math.lessons.grade7.chapter3.fractions.unit2.exercises.worksheet.answers.blockedsite.example";

const render = (lang: "en" | "fa", name: string) =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={lang} messages={{rules: lang === "en" ? en : fa}}>
      <RequestedName name={name} />
    </NextIntlClientProvider>,
  );
const words = (html: string) => html.replace(/<[^>]*>/g, "");

describe.each(["en", "fa"] as const)("the requested name (%s)", (lang) => {
  const unblock = (lang === "en" ? en : fa).unblock;

  // Catches: a name that fits put behind a press.
  it("is written whole when it fits, with nothing to press", () => {
    const html = render(lang, "www.khanacademy.org.evil.com");
    expect(words(html)).toBe("www.khanacademy.org.evil.com");
    expect(html).not.toContain("<button");
  });

  // Catches: a long name kept by its start, and a button named with what is shown, which leaves a screen reader without the rest.
  it("keeps the end of a long one, and names the press with the whole of it", () => {
    const html = render(lang, LOOKALIKE);
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain(`aria-label="${unblock.wholeName}: ${LOOKALIKE}"`);
    expect(words(html)).toContain("….");
    expect(words(html)).not.toContain("khanacademy");
    expect(html).toContain('data-name-end="">blockedsite.example</span>');
    expect(html).not.toMatch(/\btruncate\b/);
  });
});
