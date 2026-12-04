"use client";

import {useBundles, useFetchOnNode, useNodeBundles, type NodeBundleRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import type {NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {BUNDLE_KINDS} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Chip, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {NodeCard} from "../nodes/NodeCard.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {ListSkeleton} from "./OpsChrome.tsx";
import {errorKey, NODE_FETCH_KINDS, nodeCommand, nodeKindState, type NodeKindState} from "./opsParts.ts";

// p6-ops 10.2, the node page's tab `?tab=versions`. For each kind the node fetches: the version the panel wants, the one the node has downloaded
// and the one that runs, with the exact command to run on the node (7.3); the state of its local root zone (8.3), its root version (4.2) and
// whether it needs a reboot (7.3). The node only downloads (R16): nothing here installs, and the page says so. Asking a node to fetch a version is
// the one write and is `admin-fresh`. The node's own figures are as old as its last Heartbeat.

const STATE_COLOR: Record<NodeKindState, "success" | "accent" | "warning" | "danger" | "default"> = {installed: "success", ready: "accent", fetching: "warning", failed: "danger", wanted: "default", none: "default"};

export function NodeVersionsTab({node}: {node: NodeView}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const query = useNodeBundles(node.id);
  const data = query.data;
  const rows = data ? mergeKinds(data.items) : [];
  return (
    <div className="flex flex-col gap-6" data-testid="node-versions">
      {query.isPending ? <ListSkeleton label={t("versions.loading")} rows={3} /> : null}
      {!data && !query.isPending ? <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} /> : null}
      {data && query.error ? <RefreshFailed error={query.error} onRetry={() => query.refetch()} /> : null}
      {data ? (
        <>
          <NodeCard title={t("versions.status.title")} description={t("versions.status.text")} testId="versions-status">
            <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
              <div className="flex flex-col gap-0.5">
                <dt className="text-muted text-xs">{t("versions.status.root")}</dt>
                <dd className="text-sm">{data.root_version !== undefined ? <Tech>{data.root_version}</Tech> : <span className="text-muted">{t("versions.notReported")}</span>}</dd>
              </div>
              <div className="flex flex-col gap-0.5">
                <dt className="text-muted text-xs">{t("versions.status.os")}</dt>
                <dd className="text-sm">{data.os_version ? <Tech mono={false}>{data.os_version}</Tech> : <span className="text-muted">{t("versions.notReported")}</span>}</dd>
              </div>
              <div className="flex flex-col gap-0.5 sm:col-span-2" data-testid="versions-root-zone" data-state={data.root_zone?.state ?? "none"}>
                <dt className="text-muted text-xs">{t("versions.status.rootZone")}</dt>
                <dd className="flex flex-wrap items-center gap-2 text-sm">
                  <Chip size="sm" variant="soft" color={data.root_zone?.state === "fresh" ? "success" : data.root_zone?.state === "stale_isolated" ? "danger" : data.root_zone?.state === "stale_online" ? "warning" : "default"}>
                    <Chip.Label>{t(`versions.rootZone.${data.root_zone?.state ?? "none"}`)}</Chip.Label>
                  </Chip>
                  {data.root_zone?.serial !== undefined ? <Tech className="text-xs">{data.root_zone.serial}</Tech> : null}
                  {data.root_zone?.expires_at ? <span className="text-muted text-xs">{t("versions.rootZone.expires", {when: format.relative(data.root_zone.expires_at)})}</span> : null}
                </dd>
              </div>
            </dl>
            {data.reboot_required ? (
              <Alert status="warning" data-testid="versions-reboot">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Title>{t("versions.reboot.title")}</Alert.Title>
                  <Alert.Description>{t("versions.reboot.text")}</Alert.Description>
                </Alert.Content>
              </Alert>
            ) : null}
          </NodeCard>
          <ul className="flex flex-col gap-4" aria-label={t("versions.listLabel")}>
            {rows.map((row) => (
              <li key={row.kind}>
                <KindCard node={node} row={row} />
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}

/** The kinds a node can be asked for are always listed, so an admin can ask for one the node has never reported; any other kind only when reported. */
function mergeKinds(items: readonly NodeBundleRow[]): NodeBundleRow[] {
  const by = new Map(items.map((i) => [i.kind, i] as const));
  return BUNDLE_KINDS.filter((k) => by.has(k) || NODE_FETCH_KINDS.includes(k)).map((k) => by.get(k) ?? {kind: k});
}

function KindCard({node, row}: {node: NodeView; row: NodeBundleRow}) {
  const t = useTranslations("ops");
  const errorText = useErrorText();
  const bundles = useBundles(null);
  const fetchOnNode = useFetchOnNode(node.id);
  const {send, pending} = useCheckedWrite();
  const fetchable = NODE_FETCH_KINDS.includes(row.kind);
  const offered = (bundles.data?.pages.flatMap((p) => p.items) ?? []).filter((b) => b.kind === row.kind && (b.state === "staged" || b.state === "active")).sort((a, b) => b.version - a.version);
  const [chosen, setChosen] = useState<string | null>(null);
  const version = chosen ?? (offered[0] ? String(offered[0].version) : null);
  const state = nodeKindState(row);
  const command = nodeCommand(row);
  const name = t(`kinds.${row.kind}`);
  const active = node.status === "active";
  const failKey = row.fetch_state === "failed" ? errorKey(row.fetch_code) : null;

  async function ask() {
    if (version === null) return;
    try {
      await send(() => fetchOnNode.mutateAsync({kind: row.kind, version: Number(version)}));
      toast.success(t("versions.fetchAsked", {name: node.name, kind: name}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  return (
    <NodeCard title={name} testId={`versions-${row.kind}`} className="gap-3">
      <div className="flex flex-wrap items-center gap-2" data-state={state}>
        <Chip size="sm" variant="soft" color={STATE_COLOR[state]} data-testid={`versions-state-${row.kind}`}>
          <Chip.Label>{t(`versions.state.${state}`)}</Chip.Label>
        </Chip>
        {!fetchable ? <span className="text-muted text-xs">{t("versions.selfInstalled")}</span> : null}
      </div>
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-3">
        <Cell label={t("versions.columns.wanted")} value={row.wanted} none={t("versions.none")} />
        <Cell label={t("versions.columns.fetched")} value={row.fetched} none={t("versions.none")} />
        <Cell label={t("versions.columns.installed")} value={row.installed} none={t("versions.notReported")} />
      </dl>
      {failKey ? (
        <p role="alert" className="text-sm text-(--danger-text)">
          {t("versions.fetchFailed", {error: t(`lastError.${failKey}` as never)})}
        </p>
      ) : null}
      {command ? (
        <div className="flex flex-col gap-2" data-testid={`versions-command-${row.kind}`}>
          <p className="text-sm font-medium">{t("versions.commandTitle")}</p>
          <div className="bg-default flex flex-wrap items-center justify-between gap-2 rounded-(--radius-box) p-3">
            <Tech className="text-sm [overflow-wrap:anywhere]">{command}</Tech>
            <CopyButton text={command} label={t("versions.copyCommand", {kind: name})} />
          </div>
          <p className="text-muted text-xs">{t("versions.commandText")}</p>
        </div>
      ) : null}
      {fetchable ? (
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-48">
              <FieldSelect
                label={t("versions.fetchVersion")}
                value={version}
                onChange={setChosen}
                isDisabled={!active || pending || offered.length === 0}
                options={offered.map((b) => ({id: String(b.version), label: <Tech>{b.tag ?? b.version}</Tech>, textValue: String(b.tag ?? b.version)}))}
              />
            </div>
            <Button variant="secondary" isDisabled={!active || version === null || pending} isPending={pending} onPress={() => void ask()} data-testid={`versions-fetch-${row.kind}`}>
              <Icon name="download" className="size-4" />
              {t("versions.fetch", {name: node.name})}
            </Button>
          </div>
          {!active ? <p className="text-muted text-xs">{t("versions.needsActive")}</p> : null}
          {active && offered.length === 0 && bundles.data ? <p className="text-muted text-xs">{t("versions.noneStaged")}</p> : null}
        </div>
      ) : null}
    </NodeCard>
  );
}

function Cell({label, value, none}: {label: string; value: number | undefined; none: string}) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="text-sm">{value !== undefined ? <Tech>{value}</Tech> : <span className="text-muted">{none}</span>}</dd>
    </div>
  );
}
