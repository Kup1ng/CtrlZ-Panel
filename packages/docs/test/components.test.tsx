import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import commonEn from "../../i18n/messages/en/common.json";
import commonFa from "../../i18n/messages/fa/common.json";
import docsEn from "../../i18n/messages/en/docs.json";
import docsFa from "../../i18n/messages/fa/docs.json";
import {Note, Warning} from "../src/components/Callout.tsx";
import {PreCode} from "../src/components/Code.tsx";
import {Figure} from "../src/components/Figure.tsx";
import {Steps} from "../src/components/Steps.tsx";

// What the components put on the page, rendered in both languages. The cases name what a reader or a screen reader must be able to rely on.

const render = (node: ReactNode, locale: "en" | "fa" = "en") =>
  renderToString(
    <NextIntlClientProvider locale={locale} messages={locale === "en" ? {common: commonEn, docs: docsEn} : {common: commonFa, docs: docsFa}}>
      {node}
    </NextIntlClientProvider>,
  );

describe("Note and Warning", () => {
  it("are notes with a name of their own, so the kind is said in words and not only in colour", () => {
    const html = render(
      <>
        <Note>A note.</Note>
        <Warning>Be careful.</Warning>
      </>,
    );
    expect(html).toContain('data-docs-callout="note"');
    expect(html).toContain('data-docs-callout="warning"');
    expect(html.match(/role="note"/g)).toHaveLength(2);
    expect(html).toContain('aria-label="Warning"');
    expect(html).toContain("Be careful.");
  });

  it("say their name in Persian", () => {
    expect(render(<Warning>x</Warning>, "fa")).toContain(`aria-label="${docsFa.callout.warning}"`);
  });
});

describe("Steps", () => {
  const list = (
    <ol>
      <li>
        <p>one</p>
      </li>
      <li>two</li>
      <li>three</li>
    </ol>
  );

  it("numbers each item of the list, hides the badge from a screen reader and names the step for one", () => {
    const html = render(<Steps>{list}</Steps>);
    expect(html).toContain('data-docs-steps="3"');
    expect(html.match(/<li /g)).toHaveLength(3);
    expect(html).toContain("Step 1");
    expect(html).toContain("Step 3");
    expect(html).toContain('aria-hidden="true"');
  });

  it("draws the numbers in the digits of the language", () => {
    const html = render(<Steps>{list}</Steps>, "fa");
    expect(html).toContain("\u06f1");
    expect(html).toContain("\u06f3");
  });

  it("draws what it was given when there is no list, instead of an empty box", () => {
    expect(render(<Steps>just words</Steps>)).toContain("just words");
  });
});

describe("PreCode", () => {
  it("takes the text of the code element inside the pre, without the last line break, and draws it left to right with a Copy button", () => {
    const html = render(
      <PreCode>
        <code className="language-sh">{"dig example.test\nsecond line\n"}</code>
      </PreCode>,
    );
    expect(html).toContain("dig example.test");
    expect(html).toContain("second line");
    expect(html).toContain('dir="ltr"');
    expect(html).toContain("Copy");
    expect(html).toContain('data-docs-code');
  });
});

describe("Figure", () => {
  it("refuses a drawing that is not in content/images, so a typo is a failed build and not an empty box", () => {
    expect(() => render(<Figure name="no-such-drawing" alt="x" />)).toThrow(/no-such-drawing/);
  });
});
