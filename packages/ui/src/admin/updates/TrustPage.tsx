"use client";

import {useTrust, type TrustGrant} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Chip} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {TechDocLink} from "../shared/TechDocLink.tsx";
import {NodeCard} from "../nodes/NodeCard.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useNow} from "./useNow.ts";
import {ListSkeleton, OpsAlerts, OpsNav} from "./OpsChrome.tsx";
import {nodeRootStatus, rotationCommands, trustLevel, UPDATE_ALERT_KINDS, worstTrust, type TrustLevel} from "./opsParts.ts";

// p6-ops 10.2, "Trust" (`/updates/trust`). What the panel's root says: its version and expiry, each grant (the role, the key ids that may sign for
// it, how many must, when it ends) and the root version each node reports, then the steps of 4.2 with the commands to copy. A key id is shown and
// never a key. The levels are the ones the worker's daily judgement raises alerts for (4.2 item 5): 90 days left, 30 days left or expired.

const LEVEL_COLOR: Record<TrustLevel, "success" | "warning" | "danger"> = {ok: "success", expiring: "warning", critical: "danger", expired: "danger"};

export function TrustPage() {
  const t = useTranslations("ops");
  const query = useTrust();
  const data = query.data;
  const now = useNow();
  return (
    <>
      <PageHeader icon="shield" title={t("pages.trust.title")} subtitle={t("pages.trust.subtitle")} />
      <TechDocLink id="key-rotation" />
      <OpsNav />
      <OpsAlerts kinds={UPDATE_ALERT_KINDS} testId="trust-alerts" />
      {query.isPending ? <ListSkeleton label={t("trust.loading")} rows={3} /> : null}
      {!data && !query.isPending ? <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} /> : null}
      {data && query.error ? <RefreshFailed error={query.error} onRetry={() => query.refetch()} /> : null}
      {data ? (
        <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="trust" data-level={worstTrust(data.root_expires_at, data.grants, now)}>
          <RootCard data={data} now={now} />
          <NodesCard data={data} />
          <GrantsCard grants={data.grants} now={now} />
          <StepsCard rootVersion={data.root_version} />
        </div>
      ) : null}
    </>
  );
}

function LevelChip({expiresAt, now, testId}: {expiresAt: string; now: number; testId: string}) {
  const t = useTranslations("ops");
  const level = trustLevel(expiresAt, now);
  return (
    <Chip size="sm" variant="soft" color={LEVEL_COLOR[level]} data-testid={testId} data-level={level}>
      <Icon name={level === "ok" ? "check" : "warning"} className="size-3.5" />
      <Chip.Label>{t(`trust.level.${level}`)}</Chip.Label>
    </Chip>
  );
}

function RootCard({data, now}: {data: NonNullable<ReturnType<typeof useTrust>["data"]>; now: number}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  return (
    <NodeCard title={t("trust.root.title")} description={t("trust.root.text")} testId="trust-root">
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
        <div className="flex flex-col gap-0.5">
          <dt className="text-muted text-xs">{t("trust.root.version")}</dt>
          <dd className="text-sm">
            <Tech>{data.root_version}</Tech>
          </dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-muted text-xs">{t("trust.root.expires")}</dt>
          <dd className="flex flex-wrap items-center gap-2 text-sm">
            <time dateTime={data.root_expires_at}>{format.date(data.root_expires_at)}</time>
            <LevelChip expiresAt={data.root_expires_at} now={now} testId="trust-root-level" />
          </dd>
        </div>
      </dl>
    </NodeCard>
  );
}

function GrantsCard({grants, now}: {grants: readonly TrustGrant[]; now: number}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  return (
    <NodeCard title={t("trust.grants.title")} description={t("trust.grants.text")} testId="trust-grants">
      {grants.length === 0 ? (
        <SectionEmpty icon="key" title={t("trust.grants.empty")} size="sm" />
      ) : (
        <ul className="divide-separator flex flex-col divide-y">
          {grants.map((g) => (
            <li key={g.role} className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0" data-testid={`grant-${g.role}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-medium">{t(`trust.roles.${g.role}`)}</span>
                <LevelChip expiresAt={g.expires_at} now={now} testId={`grant-level-${g.role}`} />
              </div>
              <p className="text-muted text-xs">{t("trust.grants.threshold", {need: g.threshold, of: g.key_ids.length})}</p>
              <ul className="flex flex-wrap gap-2" aria-label={t("trust.grants.keys", {role: t(`trust.roles.${g.role}`)})}>
                {g.key_ids.map((id) => (
                  <li key={id}>
                    <Tech className="bg-default rounded-(--radius-box) px-2 py-0.5 text-xs">{id}</Tech>
                  </li>
                ))}
              </ul>
              <p className="text-muted text-xs">{t("trust.grants.expires", {when: format.date(g.expires_at)})}</p>
            </li>
          ))}
        </ul>
      )}
    </NodeCard>
  );
}

function NodesCard({data}: {data: NonNullable<ReturnType<typeof useTrust>["data"]>}) {
  const t = useTranslations("ops");
  return (
    <NodeCard title={t("trust.nodes.title")} description={t("trust.nodes.text")} testId="trust-nodes">
      {data.nodes.length === 0 ? (
        <SectionEmpty icon="nodes" title={t("trust.nodes.empty")} size="sm" />
      ) : (
        <ul className="divide-separator flex flex-col divide-y">
          {data.nodes.map((n) => {
            const status = nodeRootStatus(n.root_version, data.root_version);
            return (
              <li key={n.node_id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0 last:pb-0" data-testid={`trust-node-${n.name}`} data-root-status={status}>
                <Link href={`/nodes/${n.node_id}?tab=versions`} className="text-sm underline-offset-2 hover:underline">
                  {n.name}
                </Link>
                <span className="flex items-center gap-2 text-sm">
                  {n.root_version !== undefined ? <Tech>{n.root_version}</Tech> : <span className="text-muted">{t("trust.nodes.unknown")}</span>}
                  <Chip size="sm" variant="soft" color={status === "current" ? "success" : status === "behind" ? "warning" : "default"}>
                    <Chip.Label>{t(`trust.nodes.${status}`)}</Chip.Label>
                  </Chip>
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </NodeCard>
  );
}

function Step({n, title, text, command, copy}: {n: number; title: string; text: ReactNode; command?: string; copy?: string}) {
  const format = useAppFormat();
  return (
    <li className="flex flex-col gap-2" data-testid={`rotation-step-${n}`}>
      <p className="text-sm font-medium">
        {format.number(n)}. {title}
      </p>
      <p className="text-muted text-sm">{text}</p>
      {command && copy ? (
        <div className="bg-default flex flex-wrap items-center justify-between gap-2 rounded-(--radius-box) p-3">
          <Tech className="text-sm [overflow-wrap:anywhere]">{command}</Tech>
          <CopyButton text={command} label={copy} />
        </div>
      ) : null}
    </li>
  );
}

function StepsCard({rootVersion}: {rootVersion: number}) {
  const t = useTranslations("ops");
  const commands = rotationCommands(rootVersion);
  // The names are arguments, so that the Persian sentence holds no Latin words of its own.
  const rotateText = t.rich("trust.steps.rotate.text", {root: "root.json", init: "ctrlz-root init", chain: "--chain", tech: (chunks) => <Tech>{chunks}</Tech>});
  return (
    <NodeCard title={t("trust.steps.title")} description={t("trust.steps.text")} testId="trust-steps" className="lg:col-span-2">
      <ol className="flex flex-col gap-4">
        <Step n={1} title={t("trust.steps.rotate.title")} text={rotateText} command={commands.rotate} copy={t("trust.steps.rotate.copy")} />
        <Step n={2} title={t("trust.steps.install.title")} text={t("trust.steps.install.text")} command={commands.install} copy={t("trust.steps.install.copy")} />
        <Step n={3} title={t("trust.steps.nodes.title")} text={t("trust.steps.nodes.text")} />
        <Step n={4} title={t("trust.steps.catalog.title")} text={t("trust.steps.catalog.text")} command={commands.newCatalogKey} copy={t("trust.steps.catalog.copy")} />
      </ol>
    </NodeCard>
  );
}
