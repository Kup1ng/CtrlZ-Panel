"use client";

import {useNodeBundles} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {useNodeXrayConfigs, useXrayReleases, type XrayNodeRelease} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Card, Chip, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {nodeCommand} from "../updates/opsParts.ts";
import {coreView, downloadedXrayTag, refusedCount} from "./xrayParts.ts";

// p4b-proxy 14.1, "Xray" (`/xray`) and 7.7: the releases this panel can check, what each node runs, has downloaded, the result
// of its last upgrade, and the stored exits that the allow-list of each release would refuse, so they are edited before the upgrade. The
// owner runs the upgrade on the host, one node at a time and the fallback first; the page gives the command with a copy button. The fetch of a release is
// asked for in the Versions tab of the node (p6-ops 10.2, O13b); this page only points there, and it names a release in the command only once the
// node says it has downloaded it.

export function XrayReleasesPage() {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const query = useXrayReleases();
  const data = query.data;
  const nodes = (data?.nodes ?? []).filter((n) => n.status !== "revoked");
  return (
    <>
      <PageHeader icon="download" title={t("pages.xray.title")} subtitle={t("pages.xray.subtitle")} />
      {query.isPending ? (
        <div role="status" aria-busy="true" aria-label={t("xray.page.xray.loading")} className="flex flex-col gap-3">
          <Skeleton className="h-28 w-full rounded-(--radius-box)" />
          <Skeleton className="h-28 w-full rounded-(--radius-box)" />
        </div>
      ) : null}
      {!data && !query.isPending ? <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} /> : null}
      {data && query.error ? <RefreshFailed error={query.error} onRetry={() => query.refetch()} /> : null}
      {data && nodes.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface">
          <SectionEmpty icon="nodes" title={t("xray.page.xray.empty.title")} description={t("xray.page.xray.empty.text")} size="md" className="py-10" />
        </div>
      ) : null}
      {data && nodes.length > 0 ? (
        <div className="flex flex-col gap-6" data-testid="xray-releases">
          <p className="text-muted text-sm">{t("xray.page.xray.known", {list: format.list(data.releases)})}</p>
          {nodes.map((n) => (
            <NodeRelease key={n.node_id} n={n} />
          ))}
        </div>
      ) : null}
    </>
  );
}

function NodeRelease({n}: {n: XrayNodeRelease}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const configs = useNodeXrayConfigs(n.node_id);
  const tagOf = (id: string) => configs.data?.find((c) => c.id === id)?.tag;
  const bundles = useNodeBundles(n.node_id);
  const downloaded = bundles.data ? downloadedXrayTag(bundles.data.items) : undefined;
  const failedCount = n.upgrade_failed_ids?.length ?? 0;
  // The rule of the node's Versions tab: no command once what was downloaded is installed.
  const bundle = bundles.data?.items.find((r) => r.kind === "xray");
  const command = downloaded === undefined || !bundle ? null : nodeCommand(bundle);

  return (
    <Card className="gap-4 p-6" role="group" aria-label={n.name} data-testid={`xray-node-${n.name}`}>
      <Card.Header className="flex flex-wrap items-center justify-between gap-2">
        <Card.Title className="text-base">
          <Link href={`/nodes/${n.node_id}?tab=locations`} className="underline-offset-2 hover:underline">
            {n.name}
          </Link>
        </Card.Title>
      </Card.Header>
      <Card.Content className="flex flex-col gap-4">
        <CoreStatus n={n} />
        <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
          <Fact label={t("xray.page.xray.columns.installed")} value={n.installed} none={t("xray.page.xray.notReported")} />
          <Fact label={t("xray.page.xray.columns.fetched")} value={downloaded} none={bundles.data ? t("xray.page.xray.none") : "—"} />
          <div className="flex min-w-0 flex-col gap-0.5">
            <dt className="text-muted text-xs">{t("xray.page.xray.columns.upgrade")}</dt>
            <dd className="text-sm" data-testid={`xray-upgrade-${n.name}`}>
              {n.upgrade_version === undefined
                ? t("xray.page.xray.noUpgrade")
                : n.upgrade_ok
                  ? t("xray.page.xray.upgradeOk", {version: n.upgrade_version})
                  : failedCount > 0
                    ? t("xray.page.xray.upgradeFailed", {version: n.upgrade_version, count: format.number(failedCount)})
                    : t("xray.page.xray.upgradeFailedNoIds", {version: n.upgrade_version})}
            </dd>
          </div>
        </dl>

        <div className="flex flex-col gap-2" data-testid={`xray-refused-${n.name}`}>
          <p className="text-sm font-medium">{t("xray.page.xray.refusedTitle", {count: format.number(refusedCount(n.refused))})}</p>
          {n.refused.length === 0 ? (
            <p className="text-muted text-sm">{t("xray.page.xray.refusedNone")}</p>
          ) : (
            n.refused.map((r) => (
              <p key={r.release} className="text-sm">
                {t("xray.page.xray.refusedBy", {release: r.release})}:{" "}
                {r.config_ids.map((id, i) => (
                  <span key={id}>
                    {i > 0 ? ", " : ""}
                    <Link href={`/nodes/${n.node_id}?tab=locations`} className="underline-offset-2 hover:underline">
                      <Tech>{tagOf(id) ?? id.slice(0, 8)}</Tech>
                    </Link>
                  </span>
                ))}
              </p>
            ))
          )}
        </div>

        <div className="flex flex-col gap-2">
          <p className="text-sm font-medium">{t("xray.page.xray.fetchTitle")}</p>
          <p className="text-muted text-xs">{t("xray.page.xray.fetchInVersions")}</p>
          <Link href={`/nodes/${n.node_id}?tab=versions`} className="text-sm underline-offset-2 hover:underline" data-testid={`xray-versions-${n.name}`}>
            {t("xray.page.xray.openVersions", {name: n.name})}
          </Link>
        </div>

        <div className="flex flex-col gap-2" data-testid={`xray-command-${n.name}`}>
          <p className="text-sm font-medium">{t("xray.page.xray.commandTitle")}</p>
          {bundles.isPending ? <Skeleton className="h-12 w-full rounded-(--radius-box)" role="status" aria-busy="true" aria-label={t("xray.page.xray.commandLoading", {name: n.name})} /> : null}
          {!bundles.data && !bundles.isPending ? <SectionError error={bundles.error} onRetry={keepRetry(() => bundles.refetch())} /> : null}
          {command !== null ? (
            <>
              <div className="bg-default flex flex-wrap items-center justify-between gap-2 rounded-(--radius-box) p-3">
                <Tech className="text-sm [overflow-wrap:anywhere]">{command}</Tech>
                <CopyButton text={command} label={t("xray.page.xray.copyCommand")} />
              </div>
              <p className="text-muted text-xs">{t("xray.page.xray.commandText")}</p>
            </>
          ) : bundles.data ? (
            <p className="text-muted text-sm">{t(downloaded === undefined ? "xray.page.xray.notFetched" : "xray.page.xray.alreadyInstalled")}</p>
          ) : null}
        </div>
      </Card.Content>
    </Card>
  );
}

// Whether the node's Xray core runs: what the node last reported (its xray_down and nft_failed faults) says, not a probe of the process. A stopped core
// is the one state that costs service (the locations of the node do not serve), so it is the one in the danger colour; the page polls like the rest.
function CoreStatus({n}: {n: XrayNodeRelease}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const view = coreView(n);
  return (
    <div className="flex flex-col gap-1.5" data-testid={`xray-core-${n.name}`} data-state={n.core} data-reason={n.core_reason}>
      <div>
        <Chip size="sm" variant="soft" color={view.color}>
          <Icon name={view.icon} className="size-3.5" />
          <Chip.Label>{t(`xray.page.xray.core.${view.label}`)}</Chip.Label>
        </Chip>
      </div>
      <p className="text-sm">{t(`xray.page.xray.core.${view.text}`, view.since ? {since: format.dateTime(view.since)} : undefined)}</p>
    </div>
  );
}

function Fact({label, value, none}: {label: string; value: string | undefined; none: string}) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="text-sm">{value ? <Tech>{value}</Tech> : <span className="text-muted">{none}</span>}</dd>
    </div>
  );
}
