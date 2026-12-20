"use client";

import {
  useCatalogSources,
  useCatalogStatus,
  useDecideRevision,
  useRebuild,
  useRevision,
  useSourceRevisions,
  useVersion,
  canTakeRows,
  type KeptService,
  type RevisionRow,
  type SourceRow,
} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, TextField, Input, Label, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {cleanProse} from "../../forms/invisible.ts";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {sortReasons} from "./catalogParts.ts";
import {Block, EmptyBox, Fact, Loading, QueryErrors, QueryStates, StateChip, Surface, useTrackedRequest} from "./CatalogChrome.tsx";

// p6-catalog 16.1, tab "Changes to confirm": the revisions that wait (a base and a GeoIP file too) with their counts, every reason, the sample, the
// never-proxied rows that leave and, where the reason is the licence, both texts side by side; the services whose import kept its previous rows
// (8.2 item 5), each with Take the new rows; and the rejected revisions with Reopen. A decision is `admin-fresh` and goes through the confirm.
// What the admin read is what the server judges: when the revision moved meanwhile the answer is `revision_state`, shown in the dialog.

type Decision = {verb: "accept" | "reject" | "reopen"; revision: RevisionRow; source: string};

export function ChangesTab() {
  const t = useTranslations("catalog");
  const sources = useCatalogSources();
  const status = useCatalogStatus();
  const decide = useDecideRevision();
  const rebuild = useRebuild();
  const tracked = useTrackedRequest();
  const [pending, setPending] = useState<Decision | null>(null);
  const [last, setLast] = useState<Decision | null>(null);
  const [note, setNote] = useState("");
  const [take, setTake] = useState<KeptService[] | null>(null);
  const [lastTake, setLastTake] = useState<KeptService[] | null>(null);
  if (pending && pending !== last) setLast(pending);
  if (take && take !== lastTake) setLastTake(take);
  const shown = pending ?? last;
  const shownTake = take ?? lastTake;

  const rows = sources.data?.items ?? [];
  const held = rows.filter((s) => s.held_revision_id != null);
  const rejected = rows.filter((s) => s.rejected_count > 0);
  const version = useVersion(status.data?.current?.version ?? null);
  const kept = version.data?.report.kept_services ?? [];
  // Only the rows that can be taken are offered; the over-limit ones are listed with their reason (8.2 item 5).
  const takeable = kept.filter(canTakeRows);
  // "Nothing waits" is told only when every read it rests on answered: a failed version read has no kept list, and an empty one would be a lie.
  const nothing = sources.data && status.data && held.length === 0 && rejected.length === 0 && kept.length === 0 && (!status.data.current || version.data);

  return (
    <div className="flex flex-col gap-8" data-testid="catalog-changes">
      <QueryStates query={sources} loadingLabel={t("changes.loading")} rows={2} height="h-40" />
      <QueryErrors query={status} />
      {status.data?.current ? <QueryErrors query={version} /> : null}
      {tracked.note}
      {nothing ? <EmptyBox testId="changes-empty" title={t("changes.empty.title")} text={t("changes.empty.text")} icon="check" /> : null}

      {held.length > 0 ? (
        <Block id="held" title={t("changes.held.title")} text={t("changes.held.text")}>
          <div className="flex flex-col gap-4" data-testid="changes-held">
            {held.map((source) => (
              <HeldCard
                key={source.id}
                source={source}
                onDecide={(verb, revision) => {
                  setNote("");
                  setPending({verb, revision, source: source.id});
                }}
              />
            ))}
          </div>
        </Block>
      ) : null}

      {kept.length > 0 ? (
        <Block
          id="kept"
          title={t("changes.kept.title")}
          text={t("changes.kept.text")}
          actions={
            takeable.length > 1 ? (
              <Button size="sm" variant="secondary" onPress={() => setTake(takeable.slice(0, 100))} data-testid="kept-take-all">
                {t("changes.kept.takeAll", {count: Math.min(takeable.length, 100)})}
              </Button>
            ) : null
          }
        >
          <Surface>
            <ul className="divide-separator flex flex-col divide-y" data-testid="changes-kept">
              {kept.map((k) => (
                <KeptRow key={k.slug} item={k} onTake={() => setTake([k])} />
              ))}
            </ul>
          </Surface>
        </Block>
      ) : null}

      {rejected.length > 0 ? (
        <Block id="rejected" title={t("changes.rejected.title")} text={t("changes.rejected.text")}>
          <Surface>
            <ul className="divide-separator flex flex-col divide-y" data-testid="changes-rejected">
              {rejected.map((source) => (
                <RejectedRows key={source.id} source={source} onReopen={(revision) => setPending({verb: "reopen", revision, source: source.id})} />
              ))}
            </ul>
          </Surface>
        </Block>
      ) : null}

      <ActionDialog
        open={pending !== null}
        onClose={() => setPending(null)}
        status={shown?.verb === "accept" ? "warning" : shown?.verb === "reject" ? "danger" : "accent"}
        icon={<Icon name={shown?.verb === "accept" ? "check" : shown?.verb === "reject" ? "close" : "move"} className="size-5" />}
        title={shown ? t(`changes.decision.${shown.verb}.title`, {source: shown.source}) : ""}
        confirmLabel={shown ? t(`changes.decision.${shown.verb}.confirm`) : ""}
        testId="changes-confirm"
        run={async () => {
          if (!pending) return;
          tracked.track(await decide.mutateAsync({id: pending.revision.id, verb: pending.verb, note: cleanProse(note) || undefined}));
        }}
        onDone={() => toast.success(t("changes.decision.asked"))}
      >
        <p className="text-sm" data-testid="changes-effect">
          {shown ? t(`changes.decision.${shown.verb}.text`, {source: shown.source}) : null}
        </p>
        {shown && shown.verb !== "reopen" ? (
          <TextField name="note" variant="secondary" fullWidth autoComplete="off" value={note} onChange={setNote}>
            <Label>{t("changes.decision.note")}</Label>
            <Input maxLength={500} />
          </TextField>
        ) : null}
      </ActionDialog>

      <ActionDialog
        open={take !== null}
        onClose={() => setTake(null)}
        status="warning"
        icon={<Icon name="check" className="size-5" />}
        title={t("changes.kept.confirmTitle", {count: shownTake?.length ?? 0})}
        confirmLabel={t("changes.kept.confirm")}
        testId="kept-confirm"
        run={async () => {
          if (!take) return;
          tracked.track(await rebuild.mutateAsync(take.map((k) => ({slug: k.slug, rows_sha256: k.rows_sha256}))));
        }}
        onDone={() => toast.success(t("changes.decision.asked"))}
      >
        <p className="text-sm">{t("changes.kept.confirmText")}</p>
        <ul className="flex flex-wrap gap-2">
          {(shownTake ?? []).map((k) => (
            <li key={k.slug}>
              <Tech className="bg-default rounded-(--radius-field) px-2 py-0.5 text-xs">{k.slug}</Tech>
            </li>
          ))}
        </ul>
      </ActionDialog>
    </div>
  );
}

// The two sources whose rows the never-proxied list takes from an import (9.1 item 2): only for these does an `uncompared` hold carry the number of rows an
// accept would take away (6.8). dbip is `uncompared` too and gives the list nothing.
const LACKS_SOURCES = ["bootmortis", "geosite/category-ir"];

function HeldCard({source, onDecide}: {source: SourceRow; onDecide: (verb: "accept" | "reject", revision: RevisionRow) => void}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const query = useRevision(source.held_revision_id ?? null);
  if (query.isPending) return <Loading label={t("changes.loading")} rows={1} height="h-40" />;
  const rev = query.data;
  if (!rev) return <QueryStates query={query} loadingLabel={t("changes.loading")} />;
  const reasons = sortReasons(rev.reasons);
  const licence = rev.reasons.includes("licence");
  return (
    <Surface className="flex flex-col gap-4 p-5" testId={`held-${source.id}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Tech className="text-base font-medium">{source.id}</Tech>
          {rev.upstream_version ? <Tech className="text-muted text-sm">{rev.upstream_version}</Tech> : null}
          <StateChip color="warning" icon="warning" label={t("changes.held.chip")} />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onPress={() => onDecide("accept", rev)} data-testid={`held-accept-${source.id}`}>
            <Icon name="check" className="size-4" />
            {t("changes.decision.accept.open")}
          </Button>
          <Button size="sm" variant="tertiary" onPress={() => onDecide("reject", rev)} data-testid={`held-reject-${source.id}`}>
            <Icon name="close" className="size-4" />
            {t("changes.decision.reject.open")}
          </Button>
        </div>
      </div>

      <ul className="flex flex-col gap-1" aria-label={t("changes.reasons.label")} data-testid={`held-reasons-${source.id}`}>
        {reasons.map((reason) => (
          <li key={reason} className="flex items-start gap-2 text-sm" data-reason={reason}>
            <Icon name="warning" className="mt-0.5 size-4 shrink-0 text-(--warning-text)" />
            <span>
              <span className="font-medium">{t(`changes.reasons.${reason}.title`)}</span> <span className="text-muted">{t(`changes.reasons.${reason}.text`)}</span>
            </span>
          </li>
        ))}
      </ul>

      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
        <Fact label={t("changes.facts.now")}>{rev.accepted_counts ? format.number(rev.accepted_counts.entries) : <span className="text-muted">{t("changes.facts.none")}</span>}</Fact>
        <Fact label={t("changes.facts.new")}>{format.number(rev.counts.entries)}</Fact>
        {/* A count that was never made is null, and "0" there would say nothing changed when nobody looked (p6-catalog 6.8 item 6). */}
        <Fact label={t("changes.facts.added")}>
          <span data-testid={`held-added-${source.id}`} className={rev.added_count == null ? "text-muted" : undefined}>
            {rev.added_count != null ? format.number(rev.added_count) : t("changes.facts.unknown")}
          </span>
        </Fact>
        <Fact label={t("changes.facts.removed")}>
          <span data-testid={`held-removed-${source.id}`} className={rev.removed_count == null ? "text-muted" : undefined}>
            {rev.removed_count != null ? format.number(rev.removed_count) : t("changes.facts.unknown")}
          </span>
        </Fact>
        <Fact label={t("changes.facts.fetched")}>{format.relative(rev.fetched_at)}</Fact>
        {rev.never_proxied_leaving != null ? (
          <Fact label={t("changes.facts.neverLeaving")}>
            <span className="font-medium text-(--danger-text)" data-testid={`held-leaving-${source.id}`}>
              {format.number(rev.never_proxied_leaving)}
            </span>
          </Fact>
        ) : null}
        {rev.never_proxied_lacking != null || (rev.reasons.includes("uncompared") && LACKS_SOURCES.includes(source.id)) ? (
          <Fact label={t("changes.facts.neverLacking")}>
            {rev.never_proxied_lacking != null ? (
              <span className={rev.never_proxied_lacking > 0 ? "font-medium text-(--danger-text)" : "font-medium"} data-testid={`held-lacking-${source.id}`}>
                {format.number(rev.never_proxied_lacking)}
              </span>
            ) : (
              <span className="text-muted" data-testid={`held-lacking-${source.id}`}>
                {t("changes.facts.unknown")}
              </span>
            )}
          </Fact>
        ) : null}
      </dl>

      {rev.sample.added.length > 0 || rev.sample.removed.length > 0 ? (
        <div className="grid gap-4 sm:grid-cols-2" data-testid={`held-sample-${source.id}`}>
          <Sample title={t("changes.sample.added")} names={rev.sample.added} />
          <Sample title={t("changes.sample.removed")} names={rev.sample.removed} />
        </div>
      ) : null}

      {licence ? (
        <div className="grid gap-4 sm:grid-cols-2" data-testid={`held-licence-${source.id}`}>
          <Text title={t("changes.licence.accepted")} text={rev.accepted_licence_text} empty={t("changes.licence.none")} />
          <Text title={t("changes.licence.new")} text={rev.licence_text} empty={t("changes.licence.none")} />
        </div>
      ) : null}
    </Surface>
  );
}

function Sample({title, names}: {title: string; names: string[]}) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <h3 className="text-muted text-xs">{title}</h3>
      {/* A box that scrolls must take the keyboard (axe scrollable-region-focusable). */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
      <ul tabIndex={0} aria-label={title} className="bg-default max-h-40 overflow-auto rounded-(--radius-box) p-3 text-sm">
        {names.map((name) => (
          <li key={name}>
            <Tech className="[overflow-wrap:anywhere]">{name}</Tech>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Text({title, text, empty}: {title: string; text: string | undefined; empty: string}) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <h3 className="text-muted text-xs">{title}</h3>
      {/* A licence text is the source's own words, in its own language and direction. */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
      <p dir="auto" role="region" tabIndex={0} aria-label={title} className="bg-default max-h-40 overflow-auto rounded-(--radius-box) p-3 text-sm whitespace-pre-wrap [overflow-wrap:anywhere]">
        {text ?? empty}
      </p>
    </div>
  );
}

function KeptRow({item, onTake}: {item: KeptService; onTake: () => void}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  return (
    <li className="flex flex-col gap-3 p-4" data-testid={`kept-${item.slug}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          <Tech className="font-medium">{item.slug}</Tech>
          <span className="text-sm">{t("changes.kept.counts", {added: format.number(item.added), removed: format.number(item.removed)})}</span>
        </div>
        {canTakeRows(item) ? (
          <Button size="sm" variant="secondary" onPress={onTake} data-testid={`kept-take-${item.slug}`}>
            {t("changes.kept.take")}
          </Button>
        ) : (
          <span className="text-muted text-sm" data-testid={`kept-limit-${item.slug}`}>
            {t("changes.kept.limit")}
          </span>
        )}
      </div>
      {item.added_sample.length + item.removed_sample.length > 0 ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Sample title={t("changes.sample.added")} names={item.added_sample} />
          <Sample title={t("changes.sample.removed")} names={item.removed_sample} />
        </div>
      ) : null}
    </li>
  );
}

function RejectedRows({source, onReopen}: {source: SourceRow; onReopen: (revision: RevisionRow) => void}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const query = useSourceRevisions(source.id);
  const rows = (query.data?.items ?? []).filter((r) => r.state === "rejected");
  return (
    <>
      {query.isPending ? (
        <li className="p-4">
          <Loading label={t("changes.loading")} rows={1} height="h-10" />
        </li>
      ) : null}
      {rows.map((rev) => (
        <li key={rev.id} className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`rejected-${rev.id}`}>
          <div className="flex min-w-0 flex-wrap items-center gap-3">
            <Tech className="font-medium">{source.id}</Tech>
            {rev.upstream_version ? <Tech className="text-muted text-sm">{rev.upstream_version}</Tech> : null}
            <span className="text-muted text-sm">{format.relative(rev.fetched_at)}</span>
          </div>
          <Button size="sm" variant="tertiary" onPress={() => onReopen(rev)} data-testid={`rejected-reopen-${rev.id}`}>
            {t("changes.decision.reopen.open")}
          </Button>
        </li>
      ))}
    </>
  );
}
