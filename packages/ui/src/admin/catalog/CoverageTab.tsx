"use client";

import {useCatalogCoverage} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useLocale, useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {gateLook} from "./catalogParts.ts";
import {Block, EmptyBox, QueryStates, StateChip, Surface} from "./CatalogChrome.tsx";

// p6-catalog 16.1, tab "Coverage" (8.7): the lines of the gate that the panel computes for the current version (a failed line marked R stops a
// release, any other is a note), the services of each category, the Iranian services and the services with one domain. The names that no service
// covers are in the offline report of `scripts/service-gate`, not here (8.7), and the page says so.

export function CoverageTab() {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const locale = useLocale();
  const query = useCatalogCoverage();
  const data = query.data;
  return (
    <div className="flex flex-col gap-8" data-testid="catalog-coverage">
      <QueryStates query={query} loadingLabel={t("coverage.loading")} rows={3} height="h-32" />
      {data && data.version === undefined ? <EmptyBox testId="coverage-empty" title={t("coverage.empty.title")} text={t("coverage.empty.text")} icon="analytics" /> : null}
      {data && data.version !== undefined ? (
        <>
          <Block id="gate" title={t("coverage.gate.title", {version: data.version})} text={t("coverage.gate.text")}>
            <Surface>
              <ul className="divide-separator flex flex-col divide-y" data-testid="coverage-gate">
                {data.gate.map((line) => {
                  const look = gateLook(line);
                  return (
                    <li key={line.id} className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`gate-${line.id}`} data-look={look}>
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <div className="flex items-center gap-2">
                          <Tech className="font-medium">{line.id}</Tech>
                          {line.required ? <StateChip color="default" label={t("coverage.gate.required")} /> : null}
                        </div>
                        <p className="text-muted text-sm">{t.has(`coverage.gate.lines.${line.id}` as never) ? t(`coverage.gate.lines.${line.id}` as never) : t("coverage.gate.lines.unknown")}</p>
                      </div>
                      <div className="flex items-center gap-3">
                        {line.count !== undefined ? <span className="text-sm">{t("coverage.gate.count", {count: line.count, formatted: format.number(line.count)})}</span> : null}
                        <StateChip color={look === "pass" ? "success" : look === "fail_stops" ? "danger" : "warning"} icon={look === "pass" ? "check" : look === "fail_stops" ? "error" : "warning"} label={t(`coverage.gate.look.${look}`)} />
                      </div>
                    </li>
                  );
                })}
              </ul>
            </Surface>
          </Block>

          <Block id="categories" title={t("coverage.categories.title")} text={t("coverage.categories.text")}>
            <Surface className="overflow-x-auto" scrollLabel={t("coverage.categories.title")}>
              <table className="w-full min-w-[28rem] text-sm" data-testid="coverage-categories">
                <caption className="sr-only">{t("coverage.categories.title")}</caption>
                <thead>
                  <tr className="text-muted text-xs">
                    <th scope="col" className="p-3 text-start font-normal">
                      {t("coverage.categories.category")}
                    </th>
                    <th scope="col" className="p-3 text-end font-normal">
                      {t("coverage.categories.services")}
                    </th>
                    <th scope="col" className="p-3 text-end font-normal">
                      {t("coverage.categories.oneDomain")}
                    </th>
                    <th scope="col" className="p-3 text-end font-normal">
                      {t("coverage.categories.iranian")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-separator divide-y">
                  {data.categories.map((c) => (
                    <tr key={c.id} data-testid={`coverage-category-${c.id}`}>
                      <th scope="row" className="p-3 text-start font-medium">
                        <Tech>{c.id}</Tech>
                      </th>
                      <td className="p-3 text-end">{format.number(c.services)}</td>
                      <td className="p-3 text-end">{format.number(c.one_domain)}</td>
                      <td className="p-3 text-end">{format.number(c.iranian)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Surface>
          </Block>

          <Block id="iranian" title={t("coverage.iranian.title")} text={t("coverage.iranian.text")}>
            {data.iranian.length === 0 ? (
              <EmptyBox testId="coverage-iranian-empty" title={t("coverage.iranian.empty")} icon="check" />
            ) : (
              <Surface>
                <ul className="divide-separator flex flex-col divide-y" data-testid="coverage-iranian">
                  {data.iranian.map((s) => (
                    <li key={s.slug} className="flex flex-wrap items-center justify-between gap-3 p-4">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{locale === "fa" ? s.name_fa : s.name_en}</span>
                        <Tech className="text-muted text-xs">{s.slug}</Tech>
                      </span>
                      <span className="text-muted text-sm">{t("coverage.iranian.domains", {count: s.domains, formatted: format.number(s.domains)})}</span>
                    </li>
                  ))}
                </ul>
              </Surface>
            )}
          </Block>

          <Block id="one" title={t("coverage.one.title")} text={t("coverage.one.text")}>
            {data.one_domain.length === 0 ? (
              <EmptyBox testId="coverage-one-empty" title={t("coverage.one.empty")} icon="check" />
            ) : (
              <Surface>
                <ul className="divide-separator flex flex-col divide-y" data-testid="coverage-one">
                  {data.one_domain.map((s) => (
                    <li key={s.slug} className="flex flex-wrap items-center justify-between gap-3 p-4" data-reviewed={s.single_reviewed}>
                      <Tech className="font-medium">{s.slug}</Tech>
                      <StateChip color={s.single_reviewed ? "success" : "warning"} icon={s.single_reviewed ? "check" : "warning"} label={s.single_reviewed ? t("coverage.one.reviewed") : t("coverage.one.unreviewed")} />
                    </li>
                  ))}
                </ul>
              </Surface>
            )}
          </Block>

          <p className="text-muted text-sm" data-testid="coverage-offline">
            {t("coverage.offline")}
          </p>
        </>
      ) : null}
    </div>
  );
}
