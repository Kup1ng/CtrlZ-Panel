"use client";

import {useActivateBundle, useBundles, useRollbackBundle, useUpdates, type BundleKind, type BundleRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {BUNDLE_KINDS} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, buttonVariants, Chip, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState, type ReactNode} from "react";

import {WRAPPING_BUTTON} from "../../controls/wrappingButton.ts";
import {Tech} from "../../data/Tech.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {BUNDLE_UPLOAD_DIALOG, BundleUploadDialog} from "./BundleUploadDialog.tsx";
import {ListSkeleton, OpsNav} from "./OpsChrome.tsx";
import {useNow} from "./useNow.ts";
import {bundleExpired, canActivate, canRollback, errorKey, groupByKind, rollbackFailed, rollbackRunning, sizeParts} from "./opsParts.ts";

// p6-ops 10.2, "Bundles" (`/updates/bundles`). The bundle rows by kind: version, tag, origin, signer, size, state, built and expiry, with Activate
// and Rollback behind a confirm that names the effect. What `:activate` does differs by kind (6.2 item 5): a data kind goes into use, any other
// kind only changes the version that the node pages offer first and installs nothing, and `:rollback` exists for filters and GeoIP, which do
// different things. The confirm says which of these it is, so no admin expects an install from a name change. Services goes back source by
// source in the Catalogue, so its row links there instead of offering a button that would change nothing. A rollback is only queued when the dialog
// closes, so the page also reads the class rows (every 15 s, like its list) and says above a kind that a rollback of it waits or runs, with
// Rollback off until it ends, or that its last rollback did not happen.

const STATE_COLOR = {active: "success", previous: "default", staged: "accent", failed: "danger"} as const;

type Pending = {action: "activate" | "rollback"; row: BundleRow};

export function BundlesPage() {
  const t = useTranslations("ops");
  const upload = useUrlDialog("dialog");
  const [filter, setFilter] = useState<BundleKind | "all">("all");
  const list = useBundles(filter === "all" ? null : filter);
  const classes = useUpdates();
  const rows = list.data?.pages.flatMap((p) => p.items) ?? [];
  const groups = groupByKind(rows);
  return (
    <>
      <PageHeader
        icon="inbox"
        title={t("pages.bundles.title")}
        subtitle={t("pages.bundles.subtitle")}
        actions={[{id: "upload", label: t("updates.uploadBundle"), icon: "upload", direct: true, onAction: () => upload.open(BUNDLE_UPLOAD_DIALOG)}]}
      />
      <OpsNav />
      <div className="mb-6 max-w-xs">
        <FieldSelect
          label={t("bundles.filter")}
          value={filter}
          onChange={(next) => setFilter(next as BundleKind | "all")}
          options={[{id: "all", label: t("bundles.allKinds"), textValue: t("bundles.allKinds")}, ...BUNDLE_KINDS.map((k) => ({id: k, label: t(`kinds.${k}`), textValue: t(`kinds.${k}`)}))]}
        />
      </div>
      {list.isPending ? <ListSkeleton label={t("bundles.loading")} rows={3} /> : null}
      {!list.data && !list.isPending ? <SectionError error={list.error} onRetry={keepRetry(() => list.refetch())} /> : null}
      {list.data && list.error && !list.isFetchNextPageError ? <RefreshFailed error={list.error} onRetry={() => list.refetch()} /> : null}
      {/* Without the class rows a failed rollback cannot be shown, so their failure is told too, once. */}
      {list.data && !list.error && classes.error ? <RefreshFailed error={classes.error} onRetry={() => classes.refetch()} /> : null}
      {list.data && rows.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="bundles-empty">
          <SectionEmpty
            icon="inbox"
            title={t("bundles.empty.title")}
            description={t("bundles.empty.text")}
            size="md"
            className="py-10"
            action={
              <Button variant="secondary" size="sm" onPress={() => upload.open(BUNDLE_UPLOAD_DIALOG)}>
                <Icon name="upload" className="size-4" />
                {t("updates.uploadBundle")}
              </Button>
            }
          />
        </div>
      ) : null}
      {groups.length > 0 ? (
        <div className="flex flex-col gap-6" data-testid="bundles-list">
          {groups.map((g) => (
            <KindGroup key={g.kind} kind={g.kind} rows={g.rows} all={rows} failed={rollbackFailed(g.kind, classes.data?.items)} running={rollbackRunning(g.kind, classes.data?.items)} />
          ))}
          {list.hasNextPage ? (
            <Button variant="secondary" className="self-center" isPending={list.isFetchingNextPage} onPress={() => void list.fetchNextPage()}>
              {t("bundles.more")}
            </Button>
          ) : null}
        </div>
      ) : null}
      <BundleUploadDialog />
    </>
  );
}

function KindGroup({kind, rows, all, failed, running}: {kind: BundleKind; rows: BundleRow[]; all: readonly BundleRow[]; failed: boolean; running: boolean}) {
  const t = useTranslations("ops");
  const activate = useActivateBundle();
  const rollback = useRollbackBundle();
  const [pending, setPending] = useState<Pending | null>(null);
  // Kept while the dialog closes, so its words do not empty during the fade.
  const [last, setLast] = useState<Pending | null>(null);
  if (pending && pending !== last) setLast(pending);
  const shown = pending ?? last;
  const name = t(`kinds.${kind}`);
  const effect = shown?.action !== "rollback" ? "names_only" : kind === "geoip" ? "rollback_geoip" : "rollback_filters";

  return (
    <section aria-labelledby={`kind-${kind}`} className="flex flex-col gap-2" data-testid={`bundle-kind-${kind}`}>
      <h2 id={`kind-${kind}`} className="text-base font-medium">
        {name}
      </h2>
      {running ? (
        <Alert status="accent" role="status" data-testid={`rollback-running-${kind}`}>
          <Alert.Indicator />
          <Alert.Content className="min-w-0">
            <Alert.Title>{t("bundles.rollback.runningTitle", {name})}</Alert.Title>
            <Alert.Description>{t("bundles.rollback.runningText")}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {failed ? (
        <Alert status="danger" role="alert" data-testid={`rollback-failed-${kind}`}>
          <Alert.Indicator />
          <Alert.Content className="min-w-0">
            <Alert.Title>{t("bundles.rollback.failedTitle", {name})}</Alert.Title>
            <Alert.Description>{t("bundles.rollback.failedText")}</Alert.Description>
            <Link href="/updates" className={buttonVariants({variant: "ghost", size: "sm", className: `${WRAPPING_BUTTON} self-start`})}>
              {t("bundles.rollback.openUpdates")}
            </Link>
          </Alert.Content>
        </Alert>
      ) : null}
      <ul className="bg-surface shadow-surface divide-separator flex flex-col divide-y rounded-(--radius-box)">
        {rows.map((row) => (
          <li key={row.id}>
            <BundleItem row={row} all={all} running={running} onAction={(action) => setPending({action, row})} />
          </li>
        ))}
      </ul>
      <ActionDialog
        open={pending !== null}
        onClose={() => setPending(null)}
        status={shown?.action === "rollback" ? "danger" : "accent"}
        icon={<Icon name={shown?.action === "rollback" ? "move" : "check"} className="size-5" />}
        title={t(shown?.action === "rollback" ? "bundles.rollback.title" : "bundles.activate.title", {name, version: shown?.row.version ?? 0})}
        confirmLabel={t(shown?.action === "rollback" ? "bundles.rollback.confirm" : "bundles.activate.confirm")}
        run={() => (pending!.action === "rollback" ? rollback.mutateAsync(pending!.row.id) : activate.mutateAsync(pending!.row.id))}
        onDone={() => toast.success(t(pending?.action === "rollback" ? "bundles.rollback.asked" : "bundles.activate.asked", {name}))}
        testId="bundle-confirm"
      >
        <p className="text-sm" data-testid="bundle-effect" data-effect={effect}>
          {t(`bundles.effect.${effect}`, {name, version: shown?.row.version ?? 0})}
        </p>
      </ActionDialog>
    </section>
  );
}

function BundleItem({row, all, running, onAction}: {row: BundleRow; all: readonly BundleRow[]; running: boolean; onAction: (action: "activate" | "rollback") => void}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const size = sizeParts(row.size_bytes);
  const now = useNow();
  const expired = bundleExpired(row, now);
  const err = errorKey(row.error_code);
  return (
    <article className="grid gap-3 p-4 lg:grid-cols-[minmax(0,1fr)_auto]" data-testid={`bundle-${row.kind}-${row.version}`} data-state={row.state} aria-label={t("bundles.rowLabel", {name: t(`kinds.${row.kind}`), version: row.version})}>
      <div className="flex min-w-0 flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Tech className="text-base font-medium">{row.version}</Tech>
          {row.tag ? <Tech className="text-muted text-sm">{row.tag}</Tech> : null}
          <Chip size="sm" variant="soft" color={STATE_COLOR[row.state]}>
            <Chip.Label>{t(`bundles.state.${row.state}`)}</Chip.Label>
          </Chip>
          {expired ? (
            <Chip size="sm" variant="soft" color="warning" data-testid={`bundle-expired-${row.kind}-${row.version}`}>
              <Chip.Label>{t("bundles.expired")}</Chip.Label>
            </Chip>
          ) : null}
        </div>
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <Fact label={t("bundles.columns.origin")}>{t(`bundles.origin.${row.origin}`)}</Fact>
          <Fact label={t("bundles.columns.signer")}>{t(`bundles.signer.${row.signer}`)}</Fact>
          <Fact label={t("bundles.columns.size")}>
            <Tech>
              {format.number(size.value, {maximumFractionDigits: 1})} {size.unit}
            </Tech>
          </Fact>
          <Fact label={t("bundles.columns.built")}>{format.date(row.built_at)}</Fact>
          <Fact label={t("bundles.columns.expires")}>{row.expires_at ? format.date(row.expires_at) : <span className="text-muted">{t("bundles.noExpiry")}</span>}</Fact>
          {row.activated_at ? <Fact label={t("bundles.columns.activated")}>{format.relative(row.activated_at)}</Fact> : null}
          {row.min_version !== undefined ? (
            <Fact label={t("bundles.columns.minVersion")}>
              <Tech>{row.min_version}</Tech>
            </Fact>
          ) : null}
        </dl>
        {err ? <p className="text-sm text-(--danger-text)">{t("bundles.error", {error: t(err as never)})}</p> : null}
      </div>
      <div className="flex flex-wrap items-start gap-2 lg:flex-col lg:items-stretch">
        {canActivate(row) ? (
          <Button size="sm" variant="secondary" onPress={() => onAction("activate")} data-testid={`bundle-activate-${row.kind}-${row.version}`}>
            <Icon name="check" className="size-4" />
            {t("bundles.activate.open")}
          </Button>
        ) : null}
        {row.kind === "services" && row.state === "active" && all.some((r) => r.kind === "services" && r.state === "previous") ? (
          <Link href="/catalog" className={buttonVariants({variant: "ghost", size: "sm", className: WRAPPING_BUTTON})} data-testid="bundle-services-restore">
            <Icon name="move" className="size-4" />
            {t("bundles.rollback.inCatalog")}
          </Link>
        ) : null}
        {canRollback(row, all) ? (
          <Button size="sm" variant="tertiary" isDisabled={running} onPress={() => onAction("rollback")} data-testid={`bundle-rollback-${row.kind}-${row.version}`}>
            <Icon name="move" className="size-4" />
            {t("bundles.rollback.open")}
          </Button>
        ) : null}
      </div>
    </article>
  );
}

function Fact({label, children}: {label: string; children: ReactNode}) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}
