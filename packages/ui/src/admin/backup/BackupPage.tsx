"use client";

import {useBackup, type BackupView} from "@ctrlz/api-client/admin/hooks/hostOps.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Chip} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {TechDocLink} from "../shared/TechDocLink.tsx";
import {Facts, NodeCard, NotReported} from "../nodes/NodeCard.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {HostCommands} from "../shared/HostCommands.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {sizeParts} from "../updates/opsParts.ts";
import {backupTone, objectsInOrder, rehearsalLate, usedFraction} from "./backupParts.ts";

// p7-admin-ops 9.11: the backup, read only. From the host's status: the recovery window, the newest object of each kind with its age and size, free space, off-site state,
// the fingerprints of the recipients, the rehearsal and when it is due, and the commands to copy. No restore button: a restore is a root act on the server.

export function BackupPage() {
  const t = useTranslations("p7");
  const backup = useBackup();
  return (
    <>
      <PageHeader icon="audit" title={t("backup.title")} subtitle={t("backup.subtitle")} />
      <TechDocLink id="backup" />
      <TechDocLink id="restore" />
      {backup.isPending ? (
        <BlockSkeleton height="h-64" />
      ) : !backup.data ? (
        <SectionError error={backup.error} onRetry={keepRetry(() => backup.refetch())} />
      ) : (
        <>
          <RefreshFailed error={backup.error} onRetry={() => backup.refetch()} />
          <BackupBody view={backup.data} />
        </>
      )}
    </>
  );
}

function Size({bytes}: {bytes: number}) {
  const format = useAppFormat();
  const s = sizeParts(bytes);
  return (
    <Tech>
      {format.number(s.value, {maximumFractionDigits: 1})} {s.unit}
    </Tech>
  );
}

function BackupBody({view}: {view: BackupView}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const used = usedFraction(view);
  const late = rehearsalLate(view);
  const none = <NotReported text={t("host.notReported")} />;
  return (
    <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="backup-page" data-state={view.state}>
      <NodeCard title={t("backup.state.title")} testId="backup-state">
        <p className="flex flex-wrap items-center gap-2">
          <Chip color={backupTone(view.state)} variant="soft" data-testid="backup-state-chip">
            <Chip.Label>{t(`backup.state.${view.state}`)}</Chip.Label>
          </Chip>
          {view.status_at ? <span className="text-muted text-xs">{t("backup.readAt", {when: format.relative(view.status_at)})}</span> : null}
        </p>
        <p className="text-sm">{t(`backup.state.${view.state}Text`)}</p>
        {/* A restore is a root act on the server (9.6). While one is open the minute run writes segments and its status row only (9.13 item 4), so the numbers below are older than they look. */}
        {view.restore_open ? (
          <Alert status="warning" data-testid="backup-restore-open">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{t("backup.restoreOpen")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {view.problems.length > 0 ? (
          <ul className="flex flex-wrap gap-1.5" aria-label={t("backup.problems")} data-testid="backup-problems">
            {view.problems.map((p) => (
              <li key={p}>
                <Chip size="sm" variant="soft" color={backupTone(p)}>
                  <Chip.Label>{t(`backup.state.${p}`)}</Chip.Label>
                </Chip>
              </li>
            ))}
          </ul>
        ) : null}
        <Facts
          rows={[
            {
              id: "window",
              label: t("backup.window"),
              value:
                view.window_from && view.window_to
                  ? // The newest window can be one second: the end of a base whose later log is not there.
                    view.window_from === view.window_to
                    ? t("backup.windowPoint", {when: format.dateTime(view.window_from)})
                    : t("backup.windowRange", {from: format.dateTime(view.window_from), to: format.dateTime(view.window_to)})
                  : none,
            },
            {id: "complete", label: t("backup.completeSet"), value: view.complete_set_at ? format.dateTime(view.complete_set_at) : none},
            {id: "acked", label: t("backup.offSite"), value: view.acked_at ? t("backup.ackedAt", {when: format.relative(view.acked_at)}) : none},
          ]}
        />
        {/* The page shows the newest window alone; older ones, the weekly points among them, are listed on the server. */}
        <p className="text-muted text-xs">{t("backup.windowOlder")}</p>
      </NodeCard>
      <NodeCard title={t("backup.objects.title")} description={t("backup.objects.text")} testId="backup-objects">
        {view.objects.length === 0 ? (
          <p className="text-muted text-sm">{t("backup.objects.none")}</p>
        ) : (
          <table className="w-full text-sm">
            <caption className="sr-only">{t("backup.objects.title")}</caption>
            <thead>
              <tr className="text-muted text-start text-xs">
                <th scope="col" className="py-1 pe-2 text-start font-normal">{t("backup.objects.kind")}</th>
                <th scope="col" className="py-1 pe-2 text-start font-normal">{t("backup.objects.age")}</th>
                <th scope="col" className="py-1 text-start font-normal">{t("backup.objects.size")}</th>
              </tr>
            </thead>
            <tbody>
              {objectsInOrder(view.objects).map((o) => (
                <tr key={o.kind} data-testid={`backup-object-${o.kind}`}>
                  <th scope="row" className="py-1 pe-2 text-start font-medium">{t(`backup.objects.kinds.${o.kind}`)}</th>
                  <td className="py-1 pe-2">{format.relative(o.at)}</td>
                  <td className="py-1">
                    <Size bytes={o.size_bytes} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {used !== null && view.free_bytes !== undefined && view.total_bytes !== undefined ? (
          <div className="flex flex-col gap-1" data-testid="backup-disk">
            <div className="flex justify-between gap-2 text-sm">
              <span>{t("backup.disk")}</span>
              <span className="text-muted">
                {t("backup.diskFree")} <Size bytes={view.free_bytes} /> / <Size bytes={view.total_bytes} />
              </span>
            </div>
            <div role="meter" aria-label={t("backup.disk")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(used * 100)} className="bg-default h-2 w-full overflow-hidden rounded-full">
              <div className={used > 0.9 ? "bg-danger h-full" : used > 0.8 ? "bg-warning h-full" : "bg-accent h-full"} style={{width: `${Math.round(used * 100)}%`}} />
            </div>
          </div>
        ) : null}
      </NodeCard>
      <NodeCard title={t("backup.security.title")} description={t("backup.security.text")} testId="backup-security">
        <Facts
          rows={[
            {
              id: "verify",
              label: t("backup.verify"),
              value: view.last_verify_at ? (
                <span className="inline-flex items-center gap-1">
                  <Icon name={view.last_verify_ok ? "check" : "warning"} className="size-4" />
                  {t(view.last_verify_ok ? "backup.verifyOk" : "backup.verifyFailed", {when: format.relative(view.last_verify_at)})}
                </span>
              ) : (
                none
              ),
            },
            {id: "chain", label: t("backup.chain"), value: view.audit_chain_ok === undefined ? none : t(view.audit_chain_ok ? "backup.chainOk" : "backup.chainBroken")},
            {id: "changed", label: t("backup.recipientsChanged"), value: view.recipients_changed_at ? format.dateTime(view.recipients_changed_at) : none},
          ]}
        />
        {view.recipients.length === 0 ? (
          <Alert status="warning" data-testid="backup-no-recipient">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{t("backup.noRecipient")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : (
          <ul className="flex flex-col gap-1" aria-label={t("backup.recipients")} data-testid="backup-recipients">
            {view.recipients.map((r) => (
              <li key={r}>
                <Tech className="text-xs">{r}</Tech>
              </li>
            ))}
          </ul>
        )}
      </NodeCard>
      <NodeCard title={t("backup.rehearsal.title")} description={t("backup.rehearsal.text")} testId="backup-rehearsal">
        <Facts
          rows={[
            {id: "last", label: t("backup.rehearsal.last"), value: view.rehearsal_at ? format.dateTime(view.rehearsal_at) : t("backup.rehearsal.never")},
            {
              id: "due",
              label: t("backup.rehearsal.due"),
              value: view.rehearsal_due_at ? (
                <span className="inline-flex flex-wrap items-center gap-2">
                  {format.dateTime(view.rehearsal_due_at)}
                  {late ? (
                    <Chip size="sm" variant="soft" color="warning" data-testid="rehearsal-late">
                      <Chip.Label>{t("backup.rehearsal.late")}</Chip.Label>
                    </Chip>
                  ) : null}
                </span>
              ) : (
                none
              ),
            },
            ...(view.old_data_volume_ends_at ? [{id: "oldvolume", label: t("backup.oldVolume"), value: format.dateTime(view.old_data_volume_ends_at)}] : []),
          ]}
        />
      </NodeCard>
      <div className="lg:col-span-2">
        <HostCommands commands={view.commands ?? []} testId="backup-commands" />
      </div>
    </div>
  );
}
