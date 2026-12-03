"use client";

import {useNodeReports} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useId, useMemo} from "react";

import {SectionError} from "../../feedback/SectionError.tsx";
import {Tech} from "../../data/Tech.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {NodeCard} from "./NodeCard.tsx";
import {reportsFrom} from "./nodeParts.ts";

// p4-nodes 4.5, as D82 changes it: no claim is taken on a node's observation any more, so the page of a revoked node no longer lists claims or asks for a
// window. What stays is the learned rows the `node_revoked` job could not delete, which the runbook's next step clears. The route still wants a start
// time, so the page asks for the longest window it keeps (30 days); the page names tenants and endpoints by id only: the panel holds nothing more.

export function NodeReports({nodeId}: {nodeId: string}) {
  const t = useTranslations("nodes");
  const labelId = useId();
  // The start of a day, so the key is the same on every render and every poll.
  const from = useMemo(() => reportsFrom(30), []);
  const query = useNodeReports(nodeId, from);
  const kept = query.data?.pages[0];

  return (
    <NodeCard title={t("node.reports.title")} description={t("node.reports.text")} testId="node-reports" className="lg:col-span-2">
      {query.isPending ? (
        <Skeleton className="h-16 w-full rounded-(--radius-box)" />
      ) : !kept ? (
        <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} />
      ) : (
        <section aria-labelledby={`${labelId}-kept`} className="flex flex-col gap-2" data-testid="reports-kept">
          <h3 id={`${labelId}-kept`} className="text-sm font-medium">
            {t("node.reports.kept.title")}
          </h3>
          <p className="text-muted text-sm">{t("node.reports.kept.text")}</p>
          {kept.kept_rows.length === 0 ? (
            <p className="text-sm">{t("node.reports.kept.none")}</p>
          ) : (
            <ul className="flex flex-col gap-1 text-sm">
              {kept.kept_rows.map((r) => (
                <li key={`${r.tenant_id}/${r.endpoint_id}`}>
                  {t.rich("node.reports.kept.row", {tenant: r.tenant_id, endpoint: r.endpoint_id, tech: (chunks) => <Tech className="text-xs">{chunks}</Tech>})}
                </li>
              ))}
            </ul>
          )}
          {kept.kept_truncated ? <p className="text-muted text-sm">{t("node.reports.kept.cut")}</p> : null}
        </section>
      )}
    </NodeCard>
  );
}
