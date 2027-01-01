"use client";

import {useFetchUpdate, useSetUpdateEnabled, useUpdates, type UpdateRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, buttonVariants, Chip, Switch, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {BUNDLE_UPLOAD_DIALOG, BundleUploadDialog} from "./BundleUploadDialog.tsx";
import {ListSkeleton, OpsAlerts, OpsNav} from "./OpsChrome.tsx";
import {BINARY_CLASSES, canFetchNow, errorKey, hasOwnSwitch, hasVersions, IMPORT_COMMAND, orderedClasses, STATE_LOOK, UPDATE_ALERT_KINDS, uploadWay} from "./opsParts.ts";

// p6-ops 10.2, "Updates" (`/updates`). One row for each of the ten classes of 6.1: the state, the version in use and its age, the version that
// is available, the last success, the last error in words, the next try, and the actions Fetch now, On or off and Upload. A class with no online
// source says how to bring a bundle in by hand. The page asks again every 15 s while a person is at it; a refresh that fails keeps the last
// rows on screen and says so. Every action is `admin-fresh`, so each goes through `useCheckedWrite().send`.

export function UpdatesPage() {
  const t = useTranslations("ops");
  const query = useUpdates();
  const upload = useUrlDialog("dialog");
  const rows = orderedClasses(query.data?.items ?? []);
  return (
    <>
      <PageHeader
        icon="inbox"
        title={t("pages.updates.title")}
        subtitle={t("pages.updates.subtitle")}
        actions={[{id: "upload", label: t("updates.uploadBundle"), icon: "upload", direct: true, onAction: () => upload.open(BUNDLE_UPLOAD_DIALOG)}]}
      />
      <OpsNav />
      <OpsAlerts kinds={UPDATE_ALERT_KINDS} testId="update-alerts" />
      {query.isPending ? <ListSkeleton label={t("updates.loading")} rows={4} /> : null}
      {!query.data && !query.isPending ? <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} /> : null}
      {query.data && query.error ? <RefreshFailed error={query.error} onRetry={() => query.refetch()} /> : null}
      {query.data && rows.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="updates-empty">
          <SectionEmpty icon="inbox" title={t("updates.empty.title")} description={t("updates.empty.text")} size="md" className="py-10" />
        </div>
      ) : null}
      {rows.length > 0 ? (
        <ul className="bg-surface shadow-surface divide-separator flex flex-col divide-y rounded-(--radius-box)" data-testid="updates-list" aria-label={t("updates.listLabel")}>
          {rows.map((row) => (
            <li key={row.class}>
              <ClassRow row={row} onUpload={() => upload.open(BUNDLE_UPLOAD_DIALOG)} />
            </li>
          ))}
        </ul>
      ) : null}
      <BundleUploadDialog />
    </>
  );
}

function ClassRow({row, onUpload}: {row: UpdateRow; onUpload: () => void}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const errorText = useErrorText();
  const setEnabled = useSetUpdateEnabled();
  const fetchNow = useFetchUpdate();
  const {send, pending} = useCheckedWrite();
  const name = t(`classes.${row.class}.name`);
  const look = STATE_LOOK[row.state];
  const way = uploadWay(row.class);
  const errKey = errorKey(row.last_error);
  const offlineOnly = !row.online && row.class !== "certificate";

  async function toggle(next: boolean) {
    try {
      await send(() => setEnabled.mutateAsync({cls: row.class, enabled: next}));
      toast.success(t(next ? "updates.switchedOn" : "updates.switchedOff", {name}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }
  async function fetch() {
    try {
      await send(() => fetchNow.mutateAsync(row.class));
      toast.success(t("updates.fetchAsked", {name}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  return (
    <article className="grid gap-4 p-5 lg:grid-cols-[minmax(0,15rem)_minmax(0,1fr)_auto]" data-testid={`class-${row.class}`} data-state={row.state} aria-label={name}>
      <div className="flex min-w-0 flex-col gap-2">
        <h2 className="text-base font-medium">{name}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Chip size="sm" variant="soft" color={look.color} data-testid={`class-state-${row.class}`}>
            <Icon name={look.icon} className="size-3.5" />
            <Chip.Label>{t(`states.${row.state}`)}</Chip.Label>
          </Chip>
          {BINARY_CLASSES.includes(row.class) ? <span className="text-muted text-xs">{t("updates.binaryNote")}</span> : null}
        </div>
      </div>

      <div className="flex min-w-0 flex-col gap-3">
        <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-2">
          {hasVersions(row.class) ? (
            <>
              <Fact label={t("updates.row.active")}>
                {row.active_version !== undefined ? (
                  <span>
                    <Tech>{row.active_version}</Tech>
                    {row.activated_at ? <span className="text-muted"> · {t("updates.row.since", {when: format.relative(row.activated_at)})}</span> : null}
                  </span>
                ) : (
                  <span className="text-muted">{t("updates.row.activeNone")}</span>
                )}
              </Fact>
              <Fact label={t("updates.row.available")}>
                {row.available_version ? <Tech>{row.available_version}</Tech> : <span className="text-muted">{t("updates.row.availableNone")}</span>}
              </Fact>
            </>
          ) : null}
          <Fact label={t("updates.row.lastOk")}>{row.last_ok_at ? format.relative(row.last_ok_at) : <span className="text-muted">{t("updates.row.lastOkNone")}</span>}</Fact>
          <Fact label={t("updates.row.next")}>
            {row.next_try_at && row.enabled && row.online ? format.relative(row.next_try_at) : <span className="text-muted">{t("updates.row.nextNone")}</span>}
          </Fact>
        </dl>
        {errKey ? (
          <p className="text-sm text-(--danger-text)" data-testid={`class-error-${row.class}`}>
            {t("updates.row.lastError", {error: t(errKey as never)})}
            {row.failures > 0 ? <span className="text-muted"> · {t("updates.row.failures", {count: row.failures})}</span> : null}
            {row.last_error === "held" && row.held_reason ? (
              <>
                {" "}
                <Tech className="text-xs">{row.held_reason}</Tech>
              </>
            ) : null}
          </p>
        ) : null}
        {row.rollback_running ? (
          <p className="text-muted text-sm" role="status" data-testid={`class-rollback-running-${row.class}`}>
            {t("updates.row.rollbackRunning")}
          </p>
        ) : null}
        {row.rollback_error ? (
          <p className="text-sm text-(--danger-text)" data-testid={`class-rollback-${row.class}`}>
            {t("updates.row.rollbackFailed")}
          </p>
        ) : null}
        {offlineOnly || way === "host" ? (
          <div className="bg-default flex flex-col gap-2 rounded-(--radius-box) p-3 text-sm" data-testid={`class-offline-${row.class}`}>
            <p className="font-medium">{offlineOnly ? t("updates.offline.title") : t("updates.offline.serverTitle")}</p>
            <p className="text-muted">{t(`updates.path.${row.path}`)}</p>
            {way === "host" ? <p className="text-muted">{t("updates.offline.hostOnly")}</p> : null}
            {way === "page" ? (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Tech className="text-sm [overflow-wrap:anywhere]">{IMPORT_COMMAND}</Tech>
                <CopyButton text={IMPORT_COMMAND} label={t("updates.offline.copy", {name})} />
              </div>
            ) : null}
          </div>
        ) : null}
        {row.class === "certificate" ? <p className="text-muted text-sm">{t(`updates.path.${row.path}`)}</p> : null}
      </div>

      <div className="flex flex-wrap items-start gap-2 lg:flex-col lg:items-stretch">
        {canFetchNow(row) ? (
          <Button size="sm" variant="secondary" isDisabled={pending} isPending={pending && fetchNow.isPending} onPress={() => void fetch()} data-testid={`class-fetch-${row.class}`}>
            <Icon name="download" className="size-4" />
            {t("updates.fetchNow")}
          </Button>
        ) : null}
        {way === "page" ? (
          <Button size="sm" variant="tertiary" onPress={onUpload} data-testid={`class-upload-${row.class}`}>
            <Icon name="upload" className="size-4" />
            {t("updates.upload")}
          </Button>
        ) : null}
        {way === "certificates" ? (
          <Link href="/certificates" className={buttonVariants({variant: "tertiary", size: "sm"})} data-testid="class-certificates-link">
            <Icon name="shield" className="size-4" />
            {t("updates.toCertificates")}
          </Link>
        ) : null}
        {hasOwnSwitch(row.class) ? (
          <Switch aria-label={t("updates.switchLabel", {name})} isSelected={row.enabled} isDisabled={pending} onChange={(next) => void toggle(next)} data-testid={`class-switch-${row.class}`}>
            <Switch.Content className="text-sm">
              <Switch.Control>
                <Switch.Thumb />
              </Switch.Control>
              {row.enabled ? t("updates.on") : t("updates.off")}
            </Switch.Content>
          </Switch>
        ) : null}
      </div>
    </article>
  );
}

function Fact({label, children}: {label: string; children: ReactNode}) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="min-w-0 text-sm [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}
