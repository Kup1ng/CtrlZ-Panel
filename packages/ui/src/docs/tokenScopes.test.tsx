import {readFileSync} from "node:fs";
import path from "node:path";

import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import {ERROR_CODES} from "@ctrlz/api-client/errors.ts";

import apiEn from "../../../i18n/messages/en/api.json";
import apiFa from "../../../i18n/messages/fa/api.json";
import {groupsOf, type PublicApi} from "./apiDocsModel.ts";
import data from "./publicApi.generated.json";
import {ROUTE_ERRORS} from "./errorCatalog.ts";
import {TokenScopes} from "./ApiReferenceSections.tsx";

// p7 11.5 (T-457): the token section of /docs/api says what a read and a write token may do, the address limit, the life of a token, the one kind of token that
// is not allowed everywhere and what a suspended account gets. The words are messages in two languages, so a number or a code in them could drift from the
// code unseen. Each statement is held here to the thing it comes from: the life to the constant of the keyring, each (status, code) pair to the error table and
// to the preamble of api/public-openapi.yaml, and the counts of the table to the document.

const api = data as unknown as PublicApi;
const REPO = path.resolve(import.meta.dirname, "../../../..");

const render = (locale: "en" | "fa") =>
  renderToString(
    <NextIntlClientProvider locale={locale} messages={{api: locale === "en" ? apiEn : apiFa}}>
      <TokenScopes api={api} />
    </NextIntlClientProvider>,
  ).replaceAll("<!-- -->", "");

const items = (html: string): string[] => [...html.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => m[1] ?? "");
const text = (html: string) => html.replace(/<[^>]*>/g, "");
// "403 and the code <bdi>x</bdi>", "401 with the code <bdi>x</bdi>" and the Persian "403 و کد <bdi>x</bdi>": the status and the code a sentence gives.
const pairsOf = (html: string): string[] => [...html.matchAll(/(\d{3})\s+(?:(?:and|with)\s+the\s+code|و\s+کد)\s+<bdi[^>]*>([^<]+)<\/bdi>/g)].map((m) => `${m[1]} ${m[2]}`);
const persianDigits = (n: number) => String(n).replace(/\d/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[Number(d)] ?? d);

// One entry for each statement, in the order the section draws them. `pairs` are what the sentence says is refused and with which code.
const STATEMENTS = [
  {name: "a read token may only read", pairs: ["403 token_read_only"]},
  {name: "a write token may call every operation, within the profile locks", pairs: ["423 profile_locked", "403 token_not_allowed"]},
  {name: "a token may be limited to some addresses", pairs: ["403 token_ip_not_allowed"]},
  {name: "a token lives 365 days and an ended one is 401", pairs: ["401 token_invalid"]},
  {name: "the token goes in the header only, and one operation kind is not allowed for a token", pairs: ["400 bad_request", "403 token_not_allowed"]},
  {name: "a suspended account's tokens are refused", pairs: ["403 account_suspended"]},
] as const;

// The pairs that the preamble of the public document states in the same words. `bad_request` for a cookie beside a token is the router's own answer and is
// held to the error table and the client's code list only.
const IN_PREAMBLE = ["423 profile_locked", "403 token_read_only", "403 token_ip_not_allowed", "403 token_not_allowed", "403 account_suspended", "401 token_invalid"];

describe("the token section of /docs/api (spec 11.5)", () => {
  // Mutation caught: a bullet is dropped (the suspended account, the one kind not allowed), a status or a code in a message or in the component changes.
  it.each(["en", "fa"] as const)("states the six things in %s, each with the status and the code it comes with", (locale) => {
    const got = items(render(locale));
    expect(got).toHaveLength(STATEMENTS.length);
    STATEMENTS.forEach((statement, index) => expect(pairsOf(got[index] ?? ""), `${locale}: ${statement.name}`).toEqual(statement.pairs));
  });

  // Mutation caught: a sentence that names a status or code which is not a row of the error table, not a code of the client, or not in the preamble of
  // the public document.
  it("holds each status and code to the error table, to the codes of the api client and to the preamble of the public document", () => {
    const yaml = readFileSync(path.join(REPO, "api", "public-openapi.yaml"), "utf8");
    for (const pair of STATEMENTS.flatMap((s) => s.pairs)) {
      const [status, code] = pair.split(" ") as [string, string];
      expect(ROUTE_ERRORS.some((row) => row.status === Number(status) && row.code === code), `the error table has a row ${pair}`).toBe(true);
      expect((ERROR_CODES as readonly string[]).includes(code), `${code} is a code of the api client`).toBe(true);
      if (IN_PREAMBLE.includes(pair)) expect(yaml, `the public document says \`${pair}\``).toContain(`\`${pair}\``);
    }
  });

  // Mutation caught: the life changed in labels.go, in a message of either language or in the preamble, and not in the others.
  it("gives the life of a token as the life the keyring gives an API token", () => {
    const source = readFileSync(path.join(REPO, "internal", "keyring", "labels.go"), "utf8");
    const days = /LifeAPIToken\s*=\s*(\d+)\s*\*\s*24\s*\*\s*time\.Hour/.exec(source)?.[1];
    expect(days, "the constant LifeAPIToken of internal/keyring/labels.go, in days").toBeDefined();
    const life = (locale: "en" | "fa") => text(items(render(locale))[3] ?? "");
    expect(life("en")).toContain(`${days} days`);
    expect(life("fa")).toContain(`${persianDigits(Number(days))} روز`);
    // The public document's own preamble says the same number.
    expect(readFileSync(path.join(REPO, "api", "public-openapi.yaml"), "utf8")).toContain(`lives ${days} days`);
  });

  // Mutation caught: the read statement pointing at operations that are not all GET, a write token that reaches nothing, or the words of either statement swapped.
  it("says a read token calls the operations marked for any token, and a write token every operation", () => {
    const en = items(render("en")).map(text);
    expect(en[0]).toMatch(/^Read only: calls the operations marked Any token/);
    expect(en[1]).toMatch(/^Read and write: calls every operation/);
    // The marks it points at are real: every `read` operation of the document is a GET, and the write token reaches the rest.
    expect(api.operations.filter((op) => op.token === "read").every((op) => op.method === "GET")).toBe(true);
    expect(api.operations.some((op) => op.token === "write")).toBe(true);
    const fa = items(render("fa")).map(text);
    expect(fa[0]).toContain("فقط خواندن");
    expect(fa[1]).toContain("خواندن و نوشتن");
  });

  // Mutation caught: a count of the table that is not the count of the generated document: a group left out, read and all swapped, or the total wrong.
  it("counts the read and all operations of each group and of the whole document from the generated document", () => {
    const html = render("en");
    const rows = new Map([...html.matchAll(/data-group="([^"]+)"[^>]*>[\s\S]*?<\/th><td[^>]*>(\d+)<\/td><td[^>]*>(\d+)<\/td>/g)].map((m) => [m[1] ?? "", [Number(m[2]), Number(m[3])]] as const));
    for (const group of groupsOf(api)) {
      expect(rows.get(group.tag), group.tag).toEqual([group.operations.filter((op) => op.token === "read").length, group.operations.length]);
    }
    expect(rows.get("total")).toEqual([api.operations.filter((op) => op.token === "read").length, api.operations.length]);
    expect(rows.size).toBe(groupsOf(api).length + 1);
  });
});
