"use client";

import {useUpgrade, type UpgradeView} from "@ctrlz/api-client/admin/hooks/hostOps.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Chip, Spinner} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {Facts, NodeCard} from "../nodes/NodeCard.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {HostCommands} from "../shared/HostCommands.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {behind, nodeTone, stepsDone, upgradeTone} from "./upgradeParts.ts";

// p7-admin-ops 10.7: the upgrade, read only. The release in use, the staged ones, the schema number and `min_code`, each node's version, target, state and last result,
// the last run with its steps, whether a rollback is open and why not, and the commands to copy. While a run is going the page asks every 10 seconds (the hook does).

export function UpgradePage() {
  const t = useTranslations("p7");
  const upgrade = useUpgrade();
  return (
    <>
      <PageHeader icon="runbook" title={t("upgrade.title")} subtitle={t("upgrade.subtitle")} />
      {upgrade.isPending ? (
        <BlockSkeleton height="h-64" />
      ) : !upgrade.data ? (
        <SectionError error={upgrade.error} onRetry={keepRetry(() => upgrade.refetch())} />
      ) : (
        <>
          <RefreshFailed error={upgrade.error} onRetry={() => upgrade.refetch()} />
          <UpgradeBody view={upgrade.data} />
        </>
      )}
    </>
  );
}

function UpgradeBody({view}: {view: UpgradeView}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const run = view.last_run;
  const steps = run ? stepsDone(run.steps) : null;
  // A closed word of the host tool in words. A word this build does not know is shown as it came, so a newer host tool never leaves a blank.
  const word = (group: string, w: string) => (t.has(`${group}.${w}` as never) ? t(`${group}.${w}` as never) : <Tech>{w}</Tech>);
  return (
    <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="upgrade-page" data-state={view.state}>
      <NodeCard title={t("upgrade.state.title")} testId="upgrade-state">
        <p className="flex flex-wrap items-center gap-2">
          <Chip color={upgradeTone(view.state)} variant="soft" data-testid="upgrade-state-chip">
            <Chip.Label>{t(`upgrade.state.${view.state}`)}</Chip.Label>
          </Chip>
          {view.state === "running" ? (
            <span className="text-muted flex items-center gap-1 text-xs" role="status">
              <Spinner size="sm" />
              {t("upgrade.polling")}
            </span>
          ) : null}
        </p>
        <p className="text-sm">{t(`upgrade.state.${view.state}Text`)}</p>
        <Facts
          rows={[
            {id: "release", label: t("upgrade.release"), value: <Tech>{view.release}</Tech>},
            {id: "staged", label: t("upgrade.staged"), value: view.staged.length === 0 ? t("upgrade.noneStaged") : <span className="flex flex-wrap gap-2">{view.staged.map((s) => <Tech key={s}>{s}</Tech>)}</span>},
            {id: "schema", label: t("upgrade.schema"), value: <Tech>{format.number(view.schema_number, {useGrouping: false})}</Tech>},
            {id: "mincode", label: t("upgrade.minCode"), value: <Tech>{format.number(view.min_code, {useGrouping: false})}</Tech>},
          ]}
        />
      </NodeCard>
      <NodeCard title={t("upgrade.rollback.title")} testId="upgrade-rollback" description={t("upgrade.rollback.text")}>
        {view.rollback_open ? (
          <p className="flex items-center gap-2 text-sm" data-testid="rollback-open">
            <Icon name="check" className="size-4" />
            {t("upgrade.rollback.open")}
          </p>
        ) : (
          <Alert status="warning" data-testid="rollback-closed">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{t("upgrade.rollback.closed")}</Alert.Title>
              {view.rollback_closed_reason ? (
                <Alert.Description data-testid="rollback-closed-reason">
                  {word("upgrade.rollback.reasons", view.rollback_closed_reason)}
                </Alert.Description>
              ) : null}
            </Alert.Content>
          </Alert>
        )}
      </NodeCard>
      <NodeCard title={t("upgrade.nodes.title")} description={t("upgrade.nodes.text")} testId="upgrade-nodes" className="lg:col-span-2">
        {view.nodes.length === 0 ? (
          <p className="text-muted text-sm">{t("upgrade.nodes.none")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[34rem] text-sm">
              <caption className="sr-only">{t("upgrade.nodes.title")}</caption>
              <thead>
                <tr className="text-muted text-xs">
                  {(["node", "version", "target", "state"] as const).map((c) => (
                    <th key={c} scope="col" className="py-1 pe-3 text-start font-normal">
                      {t(`upgrade.nodes.columns.${c}`)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {view.nodes.map((n) => (
                  <tr key={n.node_id} data-testid={`upgrade-node-${n.node_id}`} data-behind={behind(n)}>
                    <th scope="row" className="py-1.5 pe-3 text-start font-medium">
                      <bdi dir="auto">{n.name}</bdi>
                    </th>
                    <td className="py-1.5 pe-3">
                      <Tech>{n.version}</Tech>
                      {behind(n) ? <span className="text-muted ms-2 text-xs">{t("upgrade.nodes.behind")}</span> : null}
                    </td>
                    <td className="py-1.5 pe-3">{n.target ? <Tech>{n.target}</Tech> : <span className="text-muted">-</span>}</td>
                    <td className="py-1.5">
                      <span className="flex flex-wrap items-center gap-2">
                        <Chip size="sm" variant="soft" color={nodeTone(n.state)}>
                          <Chip.Label>{t(`upgrade.nodes.state.${n.state}`)}</Chip.Label>
                        </Chip>
                        {n.error ? <bdi dir="auto" className="text-muted text-xs [overflow-wrap:anywhere]">{n.error}</bdi> : null}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </NodeCard>
      <NodeCard title={t("upgrade.run.title")} description={run ? t(`upgrade.run.kind.${run.kind}`) : undefined} testId="upgrade-run" className="lg:col-span-2">
        {!run ? (
          <p className="text-muted text-sm">{t("upgrade.run.none")}</p>
        ) : (
          <>
            <Facts
              rows={[
                {id: "state", label: t("upgrade.run.state"), value: t(`upgrade.run.states.${run.state}`)},
                {id: "version", label: t("upgrade.run.version"), value: run.version ? <Tech>{run.version}</Tech> : "-"},
                {id: "started", label: t("upgrade.run.started"), value: format.dateTime(run.started_at)},
                {id: "finished", label: t("upgrade.run.finished"), value: run.finished_at ? format.dateTime(run.finished_at) : t("upgrade.run.notFinished")},
              ]}
            />
            {steps ? <p className="text-muted text-xs">{t("upgrade.run.stepsOf", {done: format.number(steps.done), total: format.number(steps.total)})}</p> : null}
            <ol className="flex flex-col gap-1.5 text-sm" data-testid="upgrade-steps">
              {run.steps.map((s) => (
                <li key={s.name} className="flex items-center gap-2" data-state={s.state}>
                  <Icon name={s.state === "ok" ? "check" : s.state === "failed" ? "error" : "info"} className="size-4 shrink-0" />
                  <span className="text-xs" data-testid={`upgrade-step-${s.name}`}>{word("upgrade.run.steps", s.name)}</span>
                  <span className="text-muted text-xs">{t(`upgrade.run.stepState.${s.state}`)}</span>
                </li>
              ))}
            </ol>
          </>
        )}
      </NodeCard>
      <div className="lg:col-span-2">
        <HostCommands commands={view.commands} testId="upgrade-commands" />
      </div>
    </div>
  );
}
