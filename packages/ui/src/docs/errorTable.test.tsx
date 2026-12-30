import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import {TIME_ZONE} from "@ctrlz/i18n/locale.ts";

import apiEn from "../../../i18n/messages/en/api.json";
import apiFa from "../../../i18n/messages/fa/api.json";
import {ErrorTable} from "./ApiReferenceSections.tsx";
import {ROUTE_ERRORS} from "./errorCatalog.ts";

// p7 11.5 (T-457): the error table as a reader of /docs/api sees it. errorCatalog.test.ts holds the messages to the rows; this draws them, so an argument a
// message names and the component does not pass is seen, and so is the recovery a row gives. That the server confirms on `confirm_destinations: true` and on
// nothing else is TestDestinationsLost (internal/endpoints), and that each operation which can answer the code takes the member is
// internal/publicapi/wording_test.go.

// The zone is the one the app configures. Without one next-intl reports ENVIRONMENT_FALLBACK on its first server-side use, and the throwing onError below (which
// is what fails a missing argument) would then fail the first case for that.
const render = (locale: "en" | "fa") =>
  renderToString(
    <NextIntlClientProvider
      locale={locale}
      timeZone={TIME_ZONE}
      messages={{api: locale === "en" ? apiEn : apiFa}}
      onError={(error) => {
        throw error;
      }}
    >
      <ErrorTable />
    </NextIntlClientProvider>,
  ).replaceAll("<!-- -->", "");

const rowOf = (html: string, code: string) => new RegExp(`<tr data-code="${code}">([\\s\\S]*?)</tr>`).exec(html)?.[1] ?? "";
const literals = (html: string) => [...html.matchAll(/<bdi[^>]*>([^<]*)<\/bdi>/g)].map((m) => m[1] ?? "");

describe("the error table of /docs/api as drawn", () => {
  // Mutation caught: a message names an argument that ErrorTable does not pass (next-intl would draw the key of the message in its place).
  it.each(["en", "fa"] as const)("draws every row in %s with each argument filled", (locale) => {
    const html = render(locale);
    for (const {code} of ROUTE_ERRORS) {
      expect(rowOf(html, code), code).not.toBe("");
      expect(rowOf(html, code), code).not.toContain("errorTable.codes");
    }
  });

  // Mutation caught: the row of destinations_lost tells the reader to send the same request again, which the server refuses for ever, or names the member
  // without the value that confirms.
  it.each(["en", "fa"] as const)("says in %s that destinations_lost is confirmed with confirm_destinations set to true", (locale) => {
    const got = literals(rowOf(render(locale), "destinations_lost"));
    expect(got).toContain("confirm_destinations");
    expect(got).toContain("true");
  });
});
