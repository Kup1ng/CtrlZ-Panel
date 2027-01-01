"use client";

import {useCatalogStatus, useRebuild, useRestore, type RestoreSource, type VersionSummary} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, buttonVariants, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {WRAPPING_BUTTON} from "../../controls/wrappingButton.ts";
import {Tech} from "../../data/Tech.tsx";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {behindCount, isPersonOnly, nodeLag, type CatalogTab} from "./catalogParts.ts";
import {Block, EmptyBox, Fact, QueryStates, StateChip, Surface, useTrackedRequest} from "./CatalogChrome.tsx";

// p6-catalog 16.1, tab "Status": the current version and what it changed, the previous one, the nodes and the version each reports, Build now, Restore
// previous and the restore of one source (6.5). Restore previous is offered whenever there is a previous version, and its confirm lists what goes back
// (`pair_sources`, judged by the server's own rule). With an empty list it says so and cannot be confirmed, because a button that is only off gives no
// reason. For the three sources of 6.5's last row the restore says how many never-proxied names leave, and the
// request names the accepted revision it replaces, so a revision that changed while the admin read is refused (`revision_state`) and not replaced
// blindly. Every write is `admin-fresh` and goes through the confirm dialog's own wrapper. A 202 is followed by the note of the request.

type Dialog = {kind: "rebuild"} | {kind: "pair"} | {kind: "source"; row: RestoreSource};

export function StatusTab({onOpenTab}: {onOpenTab: (tab: CatalogTab) => void}) {
  const t = useTranslations("catalog");
  const query = useCatalogStatus();
  const rebuild = useRebuild();
  const restore = useRestore();
  const tracked = useTrackedRequest();
  const [pending, setPending] = useState<Dialog | null>(null);
  // Kept while the dialog closes, so its words do not empty during the fade.
  const [last, setLast] = useState<Dialog | null>(null);
  if (pending && pending !== last) setLast(pending);
  const shown = pending ?? last;
  const status = query.data;
  const behind = status ? behindCount(status) : 0;
  const pairSources = status?.pair_sources ?? [];
  // The server answers `nothing_to_restore` to an empty pair, so the confirm stays off and the dialog says why.
  const nothingGoesBack = shown?.kind === "pair" && pairSources.length === 0;

  return (
    <div className="flex flex-col gap-6" data-testid="catalog-status">
      <QueryStates query={query} loadingLabel={t("status.loading")} rows={3} />
      {tracked.note}
      {status ? (
        <>
          {status.building ? (
            <Alert status="accent" data-testid="status-building">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title>{t("status.building.title")}</Alert.Title>
                <Alert.Description>{t("status.building.text")}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          {status.failed ? (
            <Alert status="danger" data-testid="status-failed">
              <Alert.Indicator />
              <Alert.Content className="min-w-0">
                <Alert.Title>{t("status.failed.title", {version: status.failed.version})}</Alert.Title>
                <Alert.Description>
                  {t.has(`buildErrors.${status.failed.error}` as never) ? t(`buildErrors.${status.failed.error}` as never) : t("buildErrors.unknown")} <Tech className="text-xs">{status.failed.error}</Tech>
                </Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          {status.restore_owed ? (
            <Alert status="danger" data-testid="status-owed">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title>{t("status.owed.title")}</Alert.Title>
                <Alert.Description>{t("status.owed.text", {count: status.restore_owed.never_proxied_missing})}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          {status.held_count > 0 ? (
            <Alert status="warning" data-testid="status-held">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title>{t("status.held.title", {count: status.held_count})}</Alert.Title>
                <Alert.Description>{t("status.held.text")}</Alert.Description>
              </Alert.Content>
              <Button size="sm" variant="tertiary" onPress={() => onOpenTab("changes")}>
                {t("status.held.open")}
              </Button>
            </Alert>
          ) : null}

          {status.current ? (
            <Block
              id="current"
              title={t("status.current.title")}
              actions={
                <>
                  <Button size="sm" variant="secondary" isDisabled={status.building} onPress={() => setPending({kind: "rebuild"})} data-testid="status-rebuild">
                    <Icon name="more" className="size-4" />
                    {t("status.rebuild.open")}
                  </Button>
                  <Button size="sm" variant="tertiary" isDisabled={status.building || !status.previous} onPress={() => setPending({kind: "pair"})} data-testid="status-restore">
                    <Icon name="move" className="size-4" />
                    {t("status.restore.open")}
                  </Button>
                </>
              }
            >
              <VersionCard version={status.current} testId="version-current" />
            </Block>
          ) : (
            <EmptyBox
              testId="status-empty"
              title={t("status.empty.title")}
              text={t("status.empty.text")}
              action={
                <Button size="sm" variant="secondary" isDisabled={status.building} onPress={() => setPending({kind: "rebuild"})}>
                  {t("status.rebuild.open")}
                </Button>
              }
            />
          )}

          {status.previous ? (
            <Block id="previous" title={t("status.previous.title")}>
              <VersionCard version={status.previous} testId="version-previous" />
            </Block>
          ) : null}

          <Block id="nodes" title={t("status.nodes.title")} text={behind > 0 ? t("status.nodes.behind", {count: behind}) : t("status.nodes.text")}>
            {status.nodes.length === 0 ? (
              <EmptyBox testId="nodes-empty" title={t("status.nodes.empty")} icon="nodes" />
            ) : (
              <Surface>
                <ul className="divide-separator flex flex-col divide-y" data-testid="status-nodes">
                  {status.nodes.map((node) => {
                    const lag = nodeLag(node, status.current?.version ?? null);
                    return (
                      <li key={node.id} className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`status-node-${node.name}`} data-lag={lag}>
                        <Tech className="font-medium">{node.name}</Tech>
                        <div className="flex items-center gap-3">
                          {node.catalog_version != null ? <Tech className="text-muted text-sm">{node.catalog_version}</Tech> : null}
                          <StateChip color={lag === "current" ? "success" : lag === "behind" ? "warning" : "default"} icon={lag === "current" ? "check" : lag === "behind" ? "warning" : "info"} label={t(`status.nodes.lag.${lag}`)} />
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </Surface>
            )}
          </Block>

          {status.restore_sources.length > 0 ? (
            <Block id="restore" title={t("status.restoreSources.title")} text={t("status.restoreSources.text")}>
              <Surface>
                <ul className="divide-separator flex flex-col divide-y" data-testid="restore-sources">
                  {status.restore_sources.map((row) => (
                    <li key={row.source} className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`restore-source-${row.source}`}>
                      <div className="flex min-w-0 flex-col gap-1">
                        <Tech className="font-medium">{row.source}</Tech>
                        {row.person_only ? <p className="text-sm text-(--warning-text)">{row.leaves == null ? t("status.restoreSources.leavesUnknown") : t("status.restoreSources.leaves", {count: row.leaves})}</p> : null}
                      </div>
                      <Button size="sm" variant="tertiary" isDisabled={status.building} onPress={() => setPending({kind: "source", row})} data-testid={`restore-source-open-${row.source}`}>
                        {t("status.restoreSources.open")}
                      </Button>
                    </li>
                  ))}
                </ul>
              </Surface>
            </Block>
          ) : null}

          <Link href="/updates" className={buttonVariants({variant: "ghost", size: "sm", className: `${WRAPPING_BUTTON} self-start`})} data-testid="status-updates-link">
            <Icon name="inbox" className="size-4" />
            {t("status.updatesLink")}
          </Link>
        </>
      ) : null}

      <ActionDialog
        open={pending !== null}
        onClose={() => setPending(null)}
        status={shown?.kind === "rebuild" ? "accent" : "danger"}
        icon={<Icon name={shown?.kind === "rebuild" ? "check" : "move"} className="size-5" />}
        title={shown?.kind === "rebuild" ? t("status.rebuild.title") : shown?.kind === "source" ? t("status.restoreSources.title") : t("status.restore.title")}
        confirmLabel={shown?.kind === "rebuild" ? t("status.rebuild.confirm") : t("status.restore.confirm")}
        testId="status-confirm"
        blocked={nothingGoesBack}
        run={async () => {
          if (!pending) return;
          const accepted =
            pending.kind === "rebuild"
              ? await rebuild.mutateAsync(undefined)
              : pending.kind === "pair"
                ? await restore.mutateAsync({})
                : await restore.mutateAsync(isPersonOnly(pending.row.source) ? {source: pending.row.source, replaces: pending.row.replaces} : {source: pending.row.source});
          tracked.track(accepted);
        }}
        onDone={() => toast.success(t("status.asked"))}
      >
        {shown?.kind === "rebuild" ? <p className="text-sm">{t("status.rebuild.text")}</p> : null}
        {shown?.kind === "pair" ? (
          <>
            {nothingGoesBack ? (
              <p className="text-sm" data-testid="restore-nothing">
                {t("status.restore.nothing", {version: status?.previous?.version ?? 0})}
              </p>
            ) : (
              <>
                <p className="text-sm" data-testid="restore-effect">
                  {t("status.restore.text", {version: status?.previous?.version ?? 0})}
                </p>
                <ul className="flex flex-wrap gap-2" data-testid="restore-list">
                  {pairSources.map((source) => (
                    <li key={source}>
                      <Tech className="bg-default rounded-(--radius-field) px-2 py-0.5 text-xs">{source}</Tech>
                    </li>
                  ))}
                </ul>
              </>
            )}
            {status?.restore_sources.some((r) => r.person_only) ? <p className="text-muted text-sm">{t("status.restore.personOnly")}</p> : null}
          </>
        ) : null}
        {shown?.kind === "source" ? (
          <>
            <p className="text-sm">
              <Tech>{shown.row.source}</Tech> {t("status.restoreSources.text")}
            </p>
            {shown.row.person_only ? (
              <p className="text-sm font-medium text-(--danger-text)" data-testid="restore-leaves">
                {shown.row.leaves == null ? t("status.restoreSources.leavesUnknown") : t("status.restoreSources.leaves", {count: shown.row.leaves})}
              </p>
            ) : null}
          </>
        ) : null}
      </ActionDialog>
    </div>
  );
}

function VersionCard({version, testId}: {version: VersionSummary; testId: string}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const c = version.changes;
  const delta = (n: number) => format.number(n, {signDisplay: "exceptZero"});
  return (
    <Surface className="flex flex-col gap-4 p-5" testId={testId}>
      <div className="flex flex-wrap items-center gap-2">
        <Tech className="text-base font-medium">{version.version}</Tech>
        <StateChip color={version.state === "current" ? "success" : "default"} label={t(`versionState.${version.state}`)} />
        <StateChip color="default" label={t(`trigger.${version.trigger}`)} />
      </div>
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
        <Fact label={t("status.facts.built")}>{version.built_at ? format.relative(version.built_at) : <span className="text-muted">{t("status.facts.notBuilt")}</span>}</Fact>
        <Fact label={t("status.facts.released")}>{version.released_at ? format.relative(version.released_at) : <span className="text-muted">{t("status.facts.notReleased")}</span>}</Fact>
        <Fact label={t("status.facts.buildTime")}>{t("status.facts.seconds", {count: Math.round(version.build_ms / 1000)})}</Fact>
        <Fact label={t("status.facts.sources")}>
          {c.sources_changed.length === 0 ? (
            <span className="text-muted">{t("status.facts.noSources")}</span>
          ) : (
            <span className="flex flex-wrap gap-x-2">
              {c.sources_changed.map((s) => (
                <Tech key={s} className="text-xs">
                  {s}
                </Tech>
              ))}
            </span>
          )}
        </Fact>
      </dl>
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4" aria-label={t("status.changes.label")}>
        <Fact label={t("status.changes.filters")}>{delta(c.filter_entries_delta)}</Fact>
        <Fact label={t("status.changes.services")}>{delta(c.services_delta)}</Fact>
        <Fact label={t("status.changes.neverAdded")}>{delta(c.never_proxied_added)}</Fact>
        <Fact label={t("status.changes.neverRemoved")}>{delta(-c.never_proxied_removed)}</Fact>
      </dl>
    </Surface>
  );
}
