"use client";

import {useDataSources} from "@ctrlz/api-client/hooks/dataSources.ts";
import {LOGO_CREDITS} from "@ctrlz/icons/logoCredits.generated.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";

import {DbipLink} from "../data/DbipCredit.tsx";
import {Tech} from "../data/Tech.tsx";
import {SectionEmpty} from "../feedback/SectionEmpty.tsx";
import {SectionError} from "../feedback/SectionError.tsx";
import {PageHeader} from "../shell/PageHeader.tsx";

// p6-catalog 16.3, `/preferences/account/data-sources`: where the panel's lists and location data come from, with the licence and the notice each one
// asks for. It is public in the sense of 15.2 (a tenant reads it; it holds no tenant data and no list of names) and it is the page that carries the
// DB-IP attribution the licence requires: the credit is text with one link, and a source's address is text and never a link. Loading, an error with
// Retry, and "nothing yet" before the first release are the three states.
//
// It is also where the service logos are credited (8.8, D167): they ship in the app and not with a release, so their lines stand in every state.

export function DataSourcesScreen() {
  const t = useTranslations("account");
  const f = useAppFormat();
  const query = useDataSources();
  const sources = query.data?.sources ?? [];
  return (
    <div data-screen="data-sources">
      <PageHeader icon="account" title={t("dataSources.title")} subtitle={t("dataSources.subtitle")} />
      <div className="flex w-full max-w-4xl flex-col gap-4 pb-8">
        {query.isPending ? (
          <div role="status" aria-busy="true" aria-label={t("dataSources.loading")} className="flex flex-col gap-3">
            {Array.from({length: 3}, (_, i) => (
              <Skeleton key={i} className="h-16 w-full rounded-(--radius-box)" />
            ))}
          </div>
        ) : null}
        {!query.data && !query.isPending ? <SectionError error={query.error} onRetry={() => void query.refetch()} /> : null}
        {query.data && sources.length === 0 ? (
          <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="data-sources-empty">
            <SectionEmpty icon="info" title={t("dataSources.empty.title")} description={t("dataSources.empty.text")} size="md" className="py-10" />
          </div>
        ) : null}
        {sources.length > 0 ? (
          // A table that scrolls sideways at 375 px takes the keyboard, or its far columns are out of reach (axe scrollable-region-focusable).
          // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
          <div role="region" tabIndex={0} aria-label={t("dataSources.table.caption")} className="bg-surface overflow-x-auto rounded-(--radius-box) shadow-surface">
            <table className="w-full min-w-[44rem] text-sm" data-testid="data-sources-table">
              <caption className="sr-only">{t("dataSources.table.caption")}</caption>
              <thead>
                <tr className="text-muted text-xs">
                  <th scope="col" className="p-3 text-start font-normal">
                    {t("dataSources.table.name")}
                  </th>
                  <th scope="col" className="p-3 text-start font-normal">
                    {t("dataSources.table.address")}
                  </th>
                  <th scope="col" className="p-3 text-start font-normal">
                    {t("dataSources.table.licence")}
                  </th>
                  <th scope="col" className="p-3 text-start font-normal">
                    {t("dataSources.table.version")}
                  </th>
                  <th scope="col" className="p-3 text-start font-normal">
                    {t("dataSources.table.updated")}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-separator divide-y">
                {sources.map((s) => (
                  <tr key={s.name} className="align-top" data-testid="data-source">
                    <th scope="row" className="p-3 text-start font-medium">
                      <span className="[overflow-wrap:anywhere]">{s.name}</span>
                      {/* The notice is the licence's own words, in its own language. */}
                      {s.notice ? (
                        <span dir="auto" className="text-muted mt-1 block text-xs font-normal [overflow-wrap:anywhere]">
                          {s.notice}
                        </span>
                      ) : null}
                    </th>
                    <td className="p-3">
                      <Tech className="text-xs [overflow-wrap:anywhere]">{s.address_text}</Tech>
                    </td>
                    <td className="p-3">
                      <Tech>{s.licence}</Tech>
                    </td>
                    <td className="p-3">
                      <Tech>{s.version}</Tech>
                    </td>
                    <td className="p-3">{f.date(s.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        <p className="text-muted text-sm" data-testid="data-sources-dbip">
          {t.rich("dataSources.dbip", {
            link: (chunks) => <DbipLink>{chunks}</DbipLink>,
          })}
        </p>
        <section aria-labelledby="data-sources-logos-title" className="flex flex-col gap-2" data-testid="data-sources-logos">
          <h2 id="data-sources-logos-title" className="text-sm font-medium">
            {t("dataSources.logos.title")}
          </h2>
          <p className="text-muted text-sm">{t("dataSources.logos.text")}</p>
          <ul className="text-muted flex flex-col gap-1 text-xs">
            {LOGO_CREDITS.map((c) => (
              <li key={c.title} className="[overflow-wrap:anywhere]">
                <Tech>{c.title}</Tech>
                {" · "}
                {c.licence ? <Tech>{c.licence}</Tech> : t("dataSources.logos.ownTerms")}
                {" · "}
                {/* An address as text, like a source's: nothing on this page links out but the DB-IP credit. */}
                <Tech>{c.address}</Tech>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
