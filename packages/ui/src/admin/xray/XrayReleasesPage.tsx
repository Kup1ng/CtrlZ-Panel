"use client";

import {useFetchXray, useNodeXrayConfigs, useXrayReleases, type XrayNodeRelease} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Card, Skeleton, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {refusedCount} from "./xrayParts.ts";

// p4b-proxy 14.1, "Xray" (`/xray`) and 7.7: the releases this panel can check, what each node runs, has fetched and was asked for, the result
// of its last upgrade, and the stored exits that the allow-list of each release would refuse, so they are edited before the upgrade. The
// owner runs the upgrade on the host, one node at a time and the fallback first; the page gives the command with a copy button. Asking a node
// to fetch a release is the one write here and is admin-fresh.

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
        <div role="status" aria-busy="true" aria-label={t("xray.locations.loading")} className="flex flex-col gap-3">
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
            <NodeRelease key={n.node_id} n={n} releases={data.releases} />
          ))}
        </div>
      ) : null}
    </>
  );
}

function NodeRelease({n, releases}: {n: XrayNodeRelease; releases: string[]}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const errorText = useErrorText();
  const fetchRelease = useFetchXray();
  const {send, pending} = useCheckedWrite();
  const configs = useNodeXrayConfigs(n.node_id);
  const [version, setVersion] = useState<string | null>(releases.at(-1) ?? null);
  const active = n.status === "active";
  const tagOf = (id: string) => configs.data?.find((c) => c.id === id)?.tag;
  const target = version ?? releases.at(-1) ?? "";
  const failedCount = n.upgrade_failed_ids?.length ?? 0;
  const command = `sudo ctrlz-node upgrade xray ${target}`;

  async function ask() {
    if (version === null) return;
    try {
      await send(() => fetchRelease.mutateAsync({node: n.node_id, version}));
      toast.success(t("xray.page.xray.fetchAsked", {name: n.name, version}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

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
        <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label={t("xray.page.xray.columns.installed")} value={n.installed} none={t("xray.page.xray.notReported")} />
          <Fact label={t("xray.page.xray.columns.fetched")} value={n.fetched} none={t("xray.page.xray.none")} />
          <Fact label={t("xray.page.xray.columns.requested")} value={n.fetch_requested} none={t("xray.page.xray.none")} />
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

        <div className="flex flex-col gap-3">
          <p className="text-sm font-medium">{t("xray.page.xray.fetchTitle")}</p>
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-48">
              <FieldSelect label={t("xray.page.xray.fetchVersion")} value={version} onChange={setVersion} options={releases.map((r) => ({id: r, label: <Tech>{r}</Tech>, textValue: r}))} isDisabled={!active || pending} />
            </div>
            <Button variant="secondary" isDisabled={!active || version === null || pending} isPending={pending} onPress={() => void ask()} data-testid={`xray-fetch-${n.name}`}>
              <Icon name="download" className="size-4" />
              {t("xray.page.xray.fetch", {name: n.name})}
            </Button>
          </div>
          {!active ? <p className="text-muted text-xs">{t("xray.page.xray.fetchNeedsActive")}</p> : null}
          {/* D92: until the catalog release builds the fetch (P6), the bundle is carried to the node by hand. */}
          <p className="text-muted text-xs">{t("xray.page.xray.fetchByHand")}</p>
        </div>

        <div className="flex flex-col gap-2">
          <p className="text-sm font-medium">{t("xray.page.xray.commandTitle")}</p>
          <div className="bg-default flex flex-wrap items-center justify-between gap-2 rounded-(--radius-box) p-3">
            <Tech className="text-sm [overflow-wrap:anywhere]">{command}</Tech>
            <CopyButton text={command} label={t("xray.page.xray.copyCommand")} />
          </div>
          <p className="text-muted text-xs">{t("xray.page.xray.commandText")}</p>
        </div>
      </Card.Content>
    </Card>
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
