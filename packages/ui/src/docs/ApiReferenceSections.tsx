"use client";

import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../data/Tech.tsx";
import {groupsOf, type PublicApi} from "./apiDocsModel.ts";
import {COMMON_FIELD_CODES, LITERALS, ROUTE_ERRORS} from "./errorCatalog.ts";

// The two reading sections of /docs/api that are not an operation (p7 11.5): what a token may do, and the errors of the API. Both are drawn from data that
// already exists, so they cannot say something the API does not do: the token table counts the operations of the generated document, the error table is
// errorCatalog.ts (held by its test to the codes of the api client and to the `Errors:` lines of the document).
//
// A literal of the protocol (a code, a header, a member) is passed into the message as an argument and drawn as `Tech`, so a Persian sentence holds no Latin
// text of its own and the literal keeps its reading order.

const tech = (chunks: ReactNode) => <Tech>{chunks}</Tech>;

/** The ids of the sections, which the in-page links, the search entries and the hash of the address name. */
export const SECTION_IDS = {tokens: "tokens", errors: "errors", operations: "operations"} as const;

function Table({caption, head, children}: {caption: string; head: ReactNode[]; children: ReactNode}) {
  return (
    // A table that scrolls sideways at 375 px takes the keyboard, or its far columns are out of reach (axe scrollable-region-focusable).
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
    <div role="region" tabIndex={0} aria-label={caption} className="overflow-x-auto">
      <table className="w-full min-w-80 text-start text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="text-muted border-separator border-b text-xs">
            {head.map((cell, index) => (
              <th key={index} scope="col" className="py-2 pe-3 text-start font-medium">
                {cell}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-separator divide-y">{children}</tbody>
      </table>
    </div>
  );
}

export function TokenScopes({api}: {api: PublicApi}) {
  const t = useTranslations("api");
  const groups = groupsOf(api);
  const readTotal = api.operations.filter((op) => op.token === "read").length;
  return (
    <section id={SECTION_IDS.tokens} aria-labelledby="api-tokens-title" className="bg-surface flex scroll-mt-4 flex-col gap-3 rounded-(--radius-box) p-4" data-testid="api-token-scopes">
      <h2 id="api-tokens-title" className="text-base font-semibold">
        {t("tokenScopes.title")}
      </h2>
      <p className="text-sm">{t("tokenScopes.intro")}</p>
      <ul className="flex list-disc flex-col gap-1.5 ps-5 text-sm">
        <li>{t.rich("tokenScopes.read", {tech, code: "token_read_only"})}</li>
        <li>{t.rich("tokenScopes.write", {tech, code: "profile_locked", awayCode: "token_not_allowed"})}</li>
        <li>{t.rich("tokenScopes.ips", {tech, code: "token_ip_not_allowed"})}</li>
        <li>{t.rich("tokenScopes.life", {tech, code: "token_invalid"})}</li>
        <li>{t.rich("tokenScopes.only", {tech, code: "token_not_allowed", cookieCode: "bad_request"})}</li>
        <li>{t.rich("tokenScopes.suspended", {tech, code: "account_suspended"})}</li>
      </ul>
      <Table caption={t("tokenScopes.table")} head={[t("tokenScopes.group"), t("tokenScopes.readCol"), t("tokenScopes.writeCol")]}>
        {groups.map((group) => (
          <tr key={group.tag} data-group={group.tag}>
            <th scope="row" className="py-2 pe-3 text-start font-normal">
              <Tech>{group.tag}</Tech>
            </th>
            <td className="py-2 pe-3 tabular-nums">{group.operations.filter((op) => op.token === "read").length}</td>
            <td className="py-2 pe-3 tabular-nums">{group.operations.length}</td>
          </tr>
        ))}
        <tr data-group="total" className="font-medium">
          <th scope="row" className="py-2 pe-3 text-start">
            {t("tokenScopes.total")}
          </th>
          <td className="py-2 pe-3 tabular-nums">{readTotal}</td>
          <td className="py-2 pe-3 tabular-nums">{api.operations.length}</td>
        </tr>
      </Table>
    </section>
  );
}

export function ErrorTable() {
  const t = useTranslations("api");
  const literals = {tech, body: LITERALS.body, keys: LITERALS.keys, retry: LITERALS.retry, header: LITERALS.header, fields: LITERALS.fields, validation: LITERALS.validation, confirm: LITERALS.confirm, confirmValue: LITERALS.confirmValue};
  // The meanings that name a literal of their own (the wait, the key of a repeated request) get it as an argument too.
  // The key is built from the code, so next-intl's typed key (which would type the values as `undefined`) is widened once here.
  const rich = t.rich as unknown as (key: string, values: Record<string, unknown>) => ReactNode;
  const meaning = (code: string) => rich(`errorTable.codes.${code}`, {...literals, field: LITERALS.retry, header: code === "idempotency_key_reused" ? "Idempotency-Key" : LITERALS.header});
  return (
    <section id={SECTION_IDS.errors} aria-labelledby="api-errors-title" className="bg-surface flex scroll-mt-4 flex-col gap-3 rounded-(--radius-box) p-4" data-testid="api-error-table">
      <h2 id="api-errors-title" className="text-base font-semibold">
        {t("errorTable.title")}
      </h2>
      <p className="text-sm">{t.rich("errorTable.intro", literals)}</p>
      <Table caption={t("errorTable.table")} head={[t("errorTable.status"), t("errorTable.code"), t("errorTable.meaning")]}>
        {ROUTE_ERRORS.map((row) => (
          <tr key={row.code} data-code={row.code}>
            <td className="py-2 pe-3 align-top tabular-nums">{row.status}</td>
            <th scope="row" className="py-2 pe-3 text-start align-top font-normal">
              <Tech className="[overflow-wrap:anywhere]">{row.code}</Tech>
            </th>
            <td className="py-2 pe-3 align-top">{meaning(row.code)}</td>
          </tr>
        ))}
      </Table>
      <h3 className="text-sm font-semibold">{t("errorTable.fieldsTitle")}</h3>
      <p className="text-sm">{t.rich("errorTable.fieldsIntro", literals)}</p>
      <Table caption={t("errorTable.fieldsTable")} head={[t("errorTable.code"), t("errorTable.meaning")]}>
        {COMMON_FIELD_CODES.map((code) => (
          <tr key={code} data-field-code={code}>
            <th scope="row" className="py-2 pe-3 text-start align-top font-normal">
              <Tech>{code}</Tech>
            </th>
            <td className="py-2 pe-3 align-top">{t(`errorTable.fields.${code}`)}</td>
          </tr>
        ))}
      </Table>
    </section>
  );
}
