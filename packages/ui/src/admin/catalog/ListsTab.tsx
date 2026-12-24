"use client";

import {LIST_NAMES, useCatalogList, useCatalogOverrides, useDeleteOverride, useEditList, type ListName, type ListRow, type OverrideRow} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Input, Label, TextField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {cleanProse} from "../../forms/invisible.ts";
import {useDebouncedValue} from "../../hooks/useDebouncedValue.ts";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {cleanPattern} from "./catalogParts.ts";
import {Block, EmptyBox, QueryStates, StateChip, Surface} from "./CatalogChrome.tsx";

// p6-catalog 16.1, tab "Iranian lists" (9.1, 9.2, 8.2): the protected list, the never-proxied list and the infrastructure denylist, with search (the
// page header's field), the origin filter, add and remove with a note, and under them the overrides with undo. Every write is `admin-fresh` and
// audited. A tenant never sees any of this: the page says so for the never-proxied list (9.1 item 6). The route refuses what the rules refuse
// (`pattern_invalid`, `tld_rule`, `covers_service`, `iranian_name`), and the dialog shows its words; the page only keeps an empty pattern and an empty
// note from being sent.

// The page header's box shows what is typed; the list asks for what was typed a moment ago (as the Services tab does).
const SEARCH_DELAY_MS = 300;
const isBlank = (value: string): boolean => value === "";
const ORIGINS = ["", "base", "import", "admin"] as const;
const LIST_KEY = {protected: "protected", "no-redirect": "noRedirect", "infra-denylist": "infra"} as const;
const NOTE_MAX = 500;

type Edit = {kind: "add"} | {kind: "remove"; row: ListRow};

export function ListsTab({q}: {q: string}) {
  const t = useTranslations("catalog");
  const [list, setList] = useState<ListName>("no-redirect");
  const [origin, setOrigin] = useState("");
  // As the Services tab: one request for a name typed, not one for each key.
  const searched = useDebouncedValue(q.trim(), SEARCH_DELAY_MS, isBlank);
  const query = useCatalogList(list, {q: searched, origin});
  const edit = useEditList();
  const [pending, setPending] = useState<Edit | null>(null);
  const [last, setLast] = useState<Edit | null>(null);
  const [pattern, setPattern] = useState("");
  const [scope, setScope] = useState<"domain" | "host">("domain");
  const [note, setNote] = useState("");
  if (pending && pending !== last) setLast(pending);
  const shown = pending ?? last;
  const rows = query.data?.pages.flatMap((p) => p.items) ?? [];
  const key = LIST_KEY[list];
  const cleaned = cleanPattern(pattern);
  const cleanNote = cleanProse(note);
  const blocked = cleanNote === "" || (pending?.kind === "add" && cleaned === "");

  function open(next: Edit) {
    setPattern("");
    setNote("");
    setScope("domain");
    setPending(next);
  }

  return (
    <div className="flex flex-col gap-8" data-testid="catalog-lists">
      <Block
        id="list"
        title={t("lists.title")}
        text={t("lists.text")}
        actions={
          <Button size="sm" variant="secondary" onPress={() => open({kind: "add"})} data-testid="lists-add">
            <Icon name="plus" className="size-4" />
            {t("lists.add.open")}
          </Button>
        }
      >
        <nav aria-label={t("lists.switchLabel")} className="flex flex-wrap gap-2" data-testid="lists-switch">
          {LIST_NAMES.map((name) => (
            <Button key={name} size="sm" variant={name === list ? "secondary" : "ghost"} aria-pressed={name === list} onPress={() => setList(name)} data-testid={`lists-pick-${name}`}>
              {t(`lists.names.${LIST_KEY[name]}.name`)}
            </Button>
          ))}
        </nav>
        <p className="text-muted text-sm" data-testid="lists-about">
          {t(`lists.names.${key}.text`)}
        </p>
        {list === "no-redirect" ? (
          <Alert status="accent" data-testid="lists-private">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{t("lists.private.title")}</Alert.Title>
              <Alert.Description>{t("lists.private.text")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        <div className="max-w-xs">
          <FieldSelect
            label={t("lists.origin.label")}
            value={origin || "all"}
            onChange={(v) => setOrigin(v === "all" ? "" : v)}
            options={ORIGINS.map((o) => ({id: o || "all", label: o ? t(`lists.origin.${o}`) : t("lists.origin.all"), textValue: o ? t(`lists.origin.${o}`) : t("lists.origin.all")}))}
          />
        </div>
        <QueryStates query={query} loadingLabel={t("lists.loading")} rows={3} height="h-14" />
        {query.data && rows.length === 0 ? <EmptyBox testId="lists-empty" title={searched || origin ? t("lists.empty.filteredTitle") : t("lists.empty.title")} text={searched || origin ? t("lists.empty.filteredText") : t("lists.empty.text")} icon="search" /> : null}
        {rows.length > 0 ? (
          <Surface>
            <ul className="divide-separator flex flex-col divide-y" data-testid="lists-rows" aria-label={t(`lists.names.${key}.name`)}>
              {rows.map((row) => (
                <li key={row.pattern} className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`list-row-${row.pattern}`} data-origin={row.origin}>
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <Tech className="text-sm [overflow-wrap:anywhere]">{row.pattern}</Tech>
                    {row.scope ? <StateChip color="default" label={t(`lists.scope.${row.scope}`)} /> : null}
                    <StateChip color={row.origin === "admin" ? "accent" : "default"} label={t(`lists.origin.${row.origin}`)} />
                    {row.flags.map((f) => (
                      <StateChip key={f} color="warning" label={t.has(`lists.flags.${f}` as never) ? t(`lists.flags.${f}` as never) : f} />
                    ))}
                  </div>
                  <Button size="sm" variant="tertiary" onPress={() => open({kind: "remove", row})} aria-label={t("lists.remove.label", {name: row.pattern})} data-testid={`list-remove-${row.pattern}`}>
                    <Icon name="trash" className="size-4" />
                    {t("lists.remove.open")}
                  </Button>
                </li>
              ))}
            </ul>
          </Surface>
        ) : null}
        {query.hasNextPage ? (
          <Button variant="secondary" className="self-center" isPending={query.isFetchingNextPage} onPress={() => void query.fetchNextPage()}>
            {t("lists.more")}
          </Button>
        ) : null}
      </Block>

      <Overrides />

      <ActionDialog
        open={pending !== null}
        onClose={() => setPending(null)}
        status={shown?.kind === "remove" ? "danger" : "accent"}
        icon={<Icon name={shown?.kind === "remove" ? "trash" : "plus"} className="size-5" />}
        title={shown?.kind === "remove" ? t("lists.remove.title") : t("lists.add.title")}
        confirmLabel={shown?.kind === "remove" ? t("lists.remove.confirm") : t("lists.add.confirm")}
        testId="lists-confirm"
        blocked={blocked}
        run={async () => {
          if (!pending) return;
          if (pending.kind === "add") await edit.mutateAsync({name: list, body: {add: [{pattern: cleaned, ...(list === "infra-denylist" ? {} : {scope}), note: cleanNote}]}});
          else await edit.mutateAsync({name: list, body: {remove: [{pattern: pending.row.pattern, note: cleanNote}]}});
        }}
        onDone={() => toast.success(t(pending?.kind === "remove" ? "lists.remove.done" : "lists.add.done"))}
      >
        {shown?.kind === "add" ? (
          <>
            <p className="text-sm">{t(`lists.names.${key}.addText`)}</p>
            <TextField name="pattern" variant="secondary" fullWidth autoComplete="off" value={pattern} onChange={setPattern}>
              <Label>{t("lists.add.pattern")}</Label>
              <Input dir="ltr" placeholder={t("exampleDomain")} />
            </TextField>
            {list !== "infra-denylist" ? (
              <FieldSelect
                label={t("lists.add.scope")}
                value={scope}
                onChange={(v) => setScope(v as "domain" | "host")}
                options={(["domain", "host"] as const).map((s) => ({id: s, label: t(`lists.scope.${s}`), textValue: t(`lists.scope.${s}`)}))}
              />
            ) : null}
          </>
        ) : null}
        {shown?.kind === "remove" ? (
          <p className="text-sm" data-testid="lists-remove-effect">
            <Tech className="[overflow-wrap:anywhere]">{shown.row.pattern}</Tech> {t(`lists.names.${key}.removeText`)}
          </p>
        ) : null}
        {shown ? (
          <TextField name="note" variant="secondary" fullWidth autoComplete="off" value={note} onChange={setNote}>
            <Label>{t("lists.note.label")}</Label>
            <Input maxLength={NOTE_MAX} />
          </TextField>
        ) : null}
      </ActionDialog>
    </div>
  );
}

const TARGET_KEY = {service: "service", service_domain: "serviceDomain", alias: "alias", protected: "protected", no_redirect: "noRedirect", infra_denylist: "infra"} as const;

// The `set` of a service, and the removal of one of its domains or aliases, say one more thing than the other overrides (8.6, CT1-r3-1, CT1B-r2-1): when
// the base no longer lists the service, the change is in its stored rows and undoing it does not bring back what the base last gave. The page cannot
// tell whether the base lists the service, so the text says both cases before the admin presses Undo.
function undoTextKey(o: OverrideRow) {
  if (o.target === "service" && o.op === "set") return "overrides.confirm.textSetService";
  if ((o.target === "service_domain" || o.target === "alias") && o.op === "remove") return "overrides.confirm.textRemoveService";
  return o.op === "remove" ? "overrides.confirm.textRemove" : "overrides.confirm.textAdd";
}

function undoDoneKey(o: OverrideRow) {
  const k = undoTextKey(o);
  if (k === "overrides.confirm.textSetService") return "overrides.confirm.doneSetService";
  return k === "overrides.confirm.textRemoveService" ? "overrides.confirm.doneRemoveService" : "overrides.confirm.done";
}

function Overrides() {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const query = useCatalogOverrides();
  const del = useDeleteOverride();
  const [pending, setPending] = useState<OverrideRow | null>(null);
  const [last, setLast] = useState<OverrideRow | null>(null);
  if (pending && pending !== last) setLast(pending);
  const shown = pending ?? last;
  const rows = query.data?.items ?? [];
  return (
    <Block id="overrides" title={t("overrides.title")} text={t("overrides.text")}>
      <QueryStates query={query} loadingLabel={t("overrides.loading")} rows={2} height="h-14" />
      {query.data && rows.length === 0 ? <EmptyBox testId="overrides-empty" title={t("overrides.empty")} icon="check" /> : null}
      {rows.length > 0 ? (
        <Surface>
          <ul className="divide-separator flex flex-col divide-y" data-testid="overrides-list">
            {rows.map((o) => {
              // The `add` of a service is permanent (8.6): profiles may hold its slug, so the way back is to deprecate it.
              const permanent = o.target === "service" && o.op === "add";
              return (
                <li key={o.id} className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`override-${o.id}`} data-target={o.target}>
                  <div className="flex min-w-0 flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StateChip color="default" label={t(`overrides.target.${TARGET_KEY[o.target]}`)} />
                      <StateChip color={o.op === "remove" ? "warning" : "accent"} label={t(`overrides.op.${o.op}`)} />
                      <Tech className="text-sm [overflow-wrap:anywhere]">{o.key}</Tech>
                    </div>
                    <p className="text-muted text-xs" dir="auto">
                      {o.note ? `${o.note} · ` : ""}
                      {format.relative(o.created_at)}
                    </p>
                    {permanent ? <p className="text-muted text-xs">{t("overrides.permanent")}</p> : null}
                  </div>
                  <Button size="sm" variant="tertiary" isDisabled={permanent} onPress={() => setPending(o)} aria-label={t("overrides.undoLabel", {name: o.key})} data-testid={`override-undo-${o.id}`}>
                    {t("overrides.undo")}
                  </Button>
                </li>
              );
            })}
          </ul>
        </Surface>
      ) : null}
      <ActionDialog
        open={pending !== null}
        onClose={() => setPending(null)}
        status="warning"
        icon={<Icon name="move" className="size-5" />}
        title={t("overrides.confirm.title")}
        confirmLabel={t("overrides.confirm.confirm")}
        testId="override-confirm"
        run={async () => {
          if (pending) await del.mutateAsync(pending.id);
        }}
        onDone={() => toast.success(t(last ? undoDoneKey(last) : "overrides.confirm.done"))}
      >
        <p className="text-sm" data-testid="override-effect">
          {shown ? t(undoTextKey(shown), {name: shown.key}) : null}
        </p>
      </ActionDialog>
    </Block>
  );
}
