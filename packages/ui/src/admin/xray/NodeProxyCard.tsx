"use client";

import type {NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Chip} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {Facts, NodeCard, NotReported} from "../nodes/NodeCard.tsx";

// p4b-proxy 14.1, the last paragraph: the proxy state of a node (the `proxy` and `xray_version` keys the hub keeps in `version_info`) and
// whether an alert says its PROXY_IP is unreachable. The `proxy_blocked` switch is on the card beside it (name and proxy). A value the hub
// has not written yet reads "not reported yet"; the page never guesses one.

export function NodeProxyCard({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const none = <NotReported text={t("notReported")} />;
  return (
    <NodeCard title={t("node.proxy.title")} testId="node-proxy">
      <Facts
        rows={[
          {id: "xray-version", label: t("node.proxy.xrayVersion"), value: node.xray_version ? <Tech>{node.xray_version}</Tech> : none},
          {
            id: "listening",
            label: t("node.proxy.listening"),
            value:
              node.proxy_listening === undefined ? (
                none
              ) : (
                <Chip size="sm" variant="soft" color={node.proxy_listening ? "success" : "warning"}>
                  <Chip.Label>{t(node.proxy_listening ? "node.proxy.listeningYes" : "node.proxy.listeningNo")}</Chip.Label>
                </Chip>
              ),
          },
          {id: "connections", label: t("node.proxy.connections"), value: node.proxy_open_connections === undefined ? none : format.number(node.proxy_open_connections)},
          {
            id: "reachability",
            label: t("node.proxy.reachability"),
            value:
              node.proxy_unreachable === undefined ? (
                none
              ) : (
                <Chip size="sm" variant="soft" color={node.proxy_unreachable ? "danger" : "success"} data-testid="proxy-unreachable">
                  <Chip.Label>{t(node.proxy_unreachable ? "node.proxy.unreachable" : "node.proxy.reachable")}</Chip.Label>
                </Chip>
              ),
          },
        ]}
      />
    </NodeCard>
  );
}
