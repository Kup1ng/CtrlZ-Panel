"use client";

import {useNode, useNodes} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {usePairs} from "@ctrlz/api-client/admin/hooks/pairs.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {buttonVariants, Skeleton, Tabs} from "@heroui/react";
import {useSearchParams} from "next/navigation";
import {useTranslations} from "next-intl";

import {urlWith} from "../../dialog/useUrlDialog.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {NodeResolveTab} from "../resolver/NodeResolveTab.tsx";
import {NodeLocationsTab} from "../xray/NodeLocationsTab.tsx";
import {NodeProxyCard} from "../xray/NodeProxyCard.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {NodeAddressesCard} from "./NodeAddressesCard.tsx";
import {NodeAddressesTab} from "./NodeAddressesTab.tsx";
import {NodeFailover} from "./NodeFailover.tsx";
import {NodeLifecycle} from "./NodeLifecycle.tsx";
import {NodeReports} from "./NodeReports.tsx";
import {NodeSettingsCard} from "./NodeSettingsCard.tsx";
import {NodeSummary} from "./NodeSummary.tsx";
import {NodeVersionsTab} from "../updates/NodeVersionsTab.tsx";

// p4-nodes 10.1, T-542: one node. Its state and the hub's view, the failover and the three requests, approve, revoke and remove with
// their conditions, its addresses and name, and after a revoke the claims its reports hold. The page asks for the node every 30 s, as the
// list does, and a refresh that fails keeps what is on screen and says so.

export function BackToNodes() {
  const t = useTranslations("nodes");
  return (
    <Link href="/nodes" className={buttonVariants({variant: "ghost", size: "sm", className: "mb-2 self-start"})} data-testid="back-to-nodes">
      <Icon name="chevron" className="size-4 ltr:rotate-180" />
      {t("node.back")}
    </Link>
  );
}

// The sections of the node page (p4b-proxy 14.1): `?tab=locations` is the exits of the node, `?tab=resolve` its resolver and `?tab=addresses` its
// addresses (B10) and `?tab=versions` its bundles and root (p6-ops 10.2); anything else is the overview, the cards below.
// A tab is the address, replaced and not pushed, so a link opens it and Back leaves the page.
const NODE_TABS = ["overview", "locations", "resolve", "addresses", "versions"] as const;
type NodeTab = (typeof NODE_TABS)[number];
const tabOf = (value: string | null): NodeTab => (NODE_TABS as readonly string[]).includes(value ?? "") ? (value as NodeTab) : "overview";

export function NodeDetailPage({id}: {id: string}) {
  const t = useTranslations("nodes");
  const tab = tabOf(useSearchParams().get("tab"));
  const selectTab = (next: NodeTab) => window.history.replaceState(null, "", urlWith(window.location.href, "tab", next === "overview" ? null : next));
  const format = useAppFormat();
  const node = useNode(id);
  const all = useNodes();
  const pairsQuery = usePairs();
  const peerId = node.data?.pair_peer_id;
  const peerName = peerId ? all.data?.pages.flatMap((p) => p.items).find((n) => n.id === peerId)?.name : undefined;

  if (node.isPending) {
    return (
      <>
        <BackToNodes />
        <div role="status" aria-busy="true" aria-label={t("node.loadingLabel")} className="flex flex-col gap-4">
          <Skeleton className="h-16 w-full rounded-(--radius-box)" />
          <Skeleton className="h-64 w-full rounded-(--radius-box)" />
        </div>
      </>
    );
  }

  if (!node.data) {
    return (
      <>
        <BackToNodes />
        {hasCode(node.error, "not_found") ? (
          <SectionEmpty icon="nodes" title={t("node.notFound.title")} description={t("node.notFound.text")} size="md" />
        ) : (
          <SectionError error={node.error} onRetry={keepRetry(() => node.refetch())} />
        )}
      </>
    );
  }

  const n = node.data;
  // The role of the node in its pair comes from the pairs list, so a node is called advertised only when the pair says it is (PG-r1-3).
  const pairList = pairsQuery.data?.pages.flatMap((p) => p.items);
  const inGlobalPair = pairList?.some((p) => p.is_global && (p.primary_node_id === n.id || p.fallback_node_id === n.id)) ?? false;
  const nodeList = all.data?.pages.flatMap((p) => p.items);
  return (
    <>
      <BackToNodes />
      <PageHeader icon="nodes" title={n.name} subtitle={t("nodes.slot", {slot: format.number(n.slot)})} />
      <RefreshFailed error={node.error} onRetry={() => node.refetch()} />
      <Tabs selectedKey={tab} onSelectionChange={(key) => selectTab(key as NodeTab)} className="w-full">
        <Tabs.ListContainer className="overflow-x-auto">
          <Tabs.List aria-label={t("node.tabs.label")}>
            {NODE_TABS.map((tabId) => (
              <Tabs.Tab key={tabId} id={tabId}>
                {t(`node.tabs.${tabId}`)}
                <Tabs.Indicator />
              </Tabs.Tab>
            ))}
          </Tabs.List>
        </Tabs.ListContainer>
        <Tabs.Panel id="overview" className="pt-6">
          <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="node-detail" data-node-status={n.status}>
            <NodeSummary node={n} peerName={peerName} />
            <NodeFailover node={n} pairs={pairList} nodes={nodeList} />
            <NodeLifecycle node={n} peerName={peerName} others={nodeList} />
            <NodeAddressesCard key={`addresses-${n.id}`} node={n} inGlobalPair={inGlobalPair} />
            <NodeSettingsCard key={`settings-${n.id}`} node={n} />
            <NodeProxyCard node={n} />
            {n.status === "revoked" ? <NodeReports nodeId={n.id} /> : null}
          </div>
        </Tabs.Panel>
        <Tabs.Panel id="locations" className="pt-6">
          <NodeLocationsTab node={n} />
        </Tabs.Panel>
        <Tabs.Panel id="resolve" className="pt-6">
          <NodeResolveTab node={n} />
        </Tabs.Panel>
        <Tabs.Panel id="addresses" className="pt-6">
          <NodeAddressesTab node={n} />
        </Tabs.Panel>
        <Tabs.Panel id="versions" className="pt-6">
          <NodeVersionsTab node={n} />
        </Tabs.Panel>
      </Tabs>
    </>
  );
}
