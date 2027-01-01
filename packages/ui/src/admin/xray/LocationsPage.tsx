"use client";

import {useNodes, type NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {useLocations, type XrayLocationRow} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Flag} from "@ctrlz/icons/Flag.tsx";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Chip, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useMemo} from "react";

import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {isStale, placeName} from "./xrayParts.ts";

// p4b-proxy 14.1, "Locations" (`/locations`): every location by node, whether the pair shares it and, when not, which node lacks it, and the
// health each node reported. A location is shared by a pair only when both of its nodes have an exit of it that is turned on (6.1), and a
// user sees only what the pair shares. Nothing here holds a fragment or an address of an exit. A cell carries the time of the node's last
// report of it, in the warning colour with words once it is older than 6.4 allows, so a node that is cut off does not read as a fresh one.

export function LocationsPage() {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const locations = useLocations();
  const nodes = useNodes();
  const nodeList = useMemo(() => (nodes.data?.pages.flatMap((p) => p.items) ?? []).filter((n) => n.status !== "revoked").sort((a, b) => a.slot - b.slot), [nodes.data]);
  const byId = useMemo(() => new Map(nodeList.map((n) => [n.id, n])), [nodeList]);
  const rows = useMemo(
    () => [...(locations.data ?? [])].sort((a, b) => (a.location.country_code ?? "~").localeCompare(b.location.country_code ?? "~") || format.compare(placeName(a.location), placeName(b.location))),
    [locations.data, format],
  );

  return (
    <>
      <PageHeader icon="globe" title={t("pages.locations.title")} subtitle={t("pages.locations.subtitle")} />
      {locations.isPending || nodes.isPending ? (
        <div role="status" aria-busy="true" aria-label={t("xray.locations.loading")} className="flex flex-col gap-2">
          {Array.from({length: 5}, (_, i) => (
            <Skeleton key={i} className="h-12 w-full rounded-(--radius-box)" />
          ))}
        </div>
      ) : null}
      {!locations.data && !locations.isPending ? <SectionError error={locations.error} onRetry={keepRetry(() => locations.refetch())} /> : null}
      {/* The columns are the nodes: without their list the table would name nothing. */}
      {locations.data && !nodes.data && !nodes.isPending ? <SectionError error={nodes.error} onRetry={keepRetry(() => nodes.refetch())} /> : null}
      {locations.data && locations.error ? <RefreshFailed error={locations.error} onRetry={() => locations.refetch()} /> : null}
      {locations.data && rows.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="locations-empty">
          <SectionEmpty icon="globe" title={t("xray.page.locations.empty.title")} description={t("xray.page.locations.empty.text")} size="md" className="py-10" />
        </div>
      ) : null}
      {rows.length > 0 && nodes.data ? (
        <div className="bg-surface overflow-x-auto rounded-(--radius-box) p-4 shadow-surface">
          <table className="w-full min-w-[40rem] text-sm" data-testid="locations-table">
            <caption className="sr-only">{t("pages.locations.title")}</caption>
            <thead>
              <tr className="text-muted text-xs">
                <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.page.locations.columns.location")}</th>
                {nodeList.map((n) => (
                  <th key={n.id} scope="col" className="py-1 pe-3 text-start font-normal">
                    <Link href={`/nodes/${n.id}?tab=locations`} className="underline-offset-2 hover:underline">
                      {n.name}
                    </Link>
                  </th>
                ))}
                <th scope="col" className="py-1 text-start font-normal">{t("xray.page.locations.columns.pairs")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <LocationRow key={row.location.id} row={row} nodes={nodeList} byId={byId} readAt={locations.dataUpdatedAt} />
              ))}
            </tbody>
          </table>
          <p className="text-muted mt-3 text-xs">{t("xray.page.locations.stale")}</p>
        </div>
      ) : null}
    </>
  );
}

function LocationRow({row, nodes, byId, readAt}: {row: XrayLocationRow; nodes: NodeView[]; byId: ReadonlyMap<string, NodeView>; readAt: number}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const l = row.location;
  const name = l.country_code ? format.regionName(l.country_code) : (l.label ?? "");
  return (
    <tr className="border-border border-t align-top" data-testid={`location-${l.wire_id}`}>
      <th scope="row" className="py-2 pe-3 text-start font-medium">
        <span className="flex items-center gap-2">
          {l.country_code ? <Flag code={l.country_code} /> : <Icon name="globe" className="size-4" />}
          <span className="flex flex-col">
            <span>{name}</span>
            {l.city ? <span className="text-muted text-xs font-normal">{l.city}</span> : null}
            <span className="text-muted text-xs font-normal">
              {t("xray.page.locations.columns.wire")} {format.number(l.wire_id)}
            </span>
          </span>
        </span>
      </th>
      {nodes.map((n) => {
        const cell = row.nodes.find((x) => x.node_id === n.id);
        return (
          <td key={n.id} className="py-2 pe-3">
            {cell ? (
              <span className="flex flex-col items-start gap-1 text-xs">
                <Chip size="sm" variant="soft" color={cell.available ? "success" : "default"}>
                  <Icon name={cell.available ? "check" : "close"} className="size-3.5" />
                  <Chip.Label>{t(cell.available ? "xray.page.locations.available" : "xray.page.locations.unavailable")}</Chip.Label>
                </Chip>
                <span className="text-muted">{t("xray.page.locations.node", {configs: format.number(cell.configs), enabled: format.number(cell.enabled_configs)})}</span>
                {cell.healthy !== undefined ? (
                  <span>
                    {t(cell.healthy ? "xray.locations.health.healthy" : "xray.locations.health.unhealthy")}
                    {cell.healthy && cell.latency_ms !== undefined ? ` · ${t("xray.locations.latencyMs", {ms: format.number(cell.latency_ms)})}` : ""}
                  </span>
                ) : cell.enabled_configs > 0 ? (
                  // Enabled exits that no report has judged yet: said, as the node page says it, not left blank.
                  <span className="text-muted">{t("xray.locations.health.unknown")}</span>
                ) : null}
                {cell.reported_at ? <ReportTime at={cell.reported_at} readAt={readAt} /> : null}
              </span>
            ) : (
              <span className="text-muted text-xs">{t("xray.page.locations.noNode")}</span>
            )}
          </td>
        );
      })}
      <td className="py-2">
        <div className="flex flex-col items-start gap-1">
          {row.pairs.map((p) => (
            <Chip key={p.pair_id} size="sm" variant="soft" color={p.shared ? "success" : "warning"} data-shared={p.shared}>
              <Chip.Label>
                {p.is_global ? t("xray.page.locations.global") : t("xray.page.locations.pair")}: {t(p.shared ? "xray.page.locations.shared" : "xray.page.locations.notShared")}
                {!p.shared ? ` (${p.missing_node_id ? t("xray.page.locations.missingOn", {node: byId.get(p.missing_node_id)?.name ?? "?"}) : t("xray.page.locations.missingBoth")})` : ""}
              </Chip.Label>
            </Chip>
          ))}
        </div>
      </td>
    </tr>
  );
}

// Judged against the time the data was read, not the running clock: the page stops polling while nobody is at it, and a clock that went on would
// then call every healthy node out of date. A node that is cut off still reads as old at each successful read.
function ReportTime({at, readAt}: {at: string; readAt: number}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const old = isStale(at, readAt);
  return (
    <time dateTime={at} title={format.dateTime(at)} data-stale={old} className={old ? "flex items-center gap-1 text-(--warning-text)" : "text-muted"}>
      {old ? <Icon name="warning" className="size-3.5 shrink-0" /> : null}
      {t(old ? "xray.page.locations.reportedOld" : "xray.page.locations.reported", {time: format.relative(at, Math.max(readAt, Date.parse(at)))})}
    </time>
  );
}
