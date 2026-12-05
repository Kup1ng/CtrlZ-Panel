"use client";

import type {XrayLocation} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Checkbox, Chip, Label} from "@heroui/react";
import {useTranslations} from "next-intl";

import {FieldSelect} from "../shared/FieldSelect.tsx";
import {IpField} from "../nodes/IpField.tsx";
import {ReorderControls, useReorder} from "./ReorderControls.tsx";
import {canAddGroup, canAddUpstream, healthState, KINDS, moveItem, newGroup, newUpstream, removeGroup, renameGroup, type Draft, type GroupDraft, type UpstreamDraft} from "./resolveParts.ts";

// p4b-proxy 8.2: the groups of the resolver document and their upstreams in the order the node tries them. Every input is named by the route's
// path of its value (`groups/0/upstreams/1/address`), so a refusal of the route lands on the field it names.

/** The option that stands for "no location": a Select has no empty key. */
const NO_LOCATION = "direct";
// Example addresses are Latin technical tokens in both languages, so they are no messages (as DdnsSection.EXAMPLE_HOST).
const EXAMPLE_UDP_ADDRESS = "198.51.100.9:53";
const EXAMPLE_DOH_ADDRESS = "dns.example.net/dns-query";

export type FormFields = {fieldMessage: (name: string) => string | undefined; clearField: (name: string) => void};

export function placeText(l: XrayLocation): string {
  return [l.country_code, l.city ?? (l.country_code ? "" : l.label)].filter(Boolean).join(" ");
}

export function ResolveGroups({
  draft,
  edit,
  locations,
  form,
  isDisabled,
  active,
}: {
  draft: Draft;
  edit: (next: Draft) => void;
  /** The locations the node has available, which a DoH upstream may go through (8.3). */
  locations: XrayLocation[];
  form: FormFields;
  isDisabled: boolean;
  /** False in recursive mode, where the groups are kept but not used. */
  active: boolean;
}) {
  const t = useTranslations("nodes");
  const set = (index: number, group: GroupDraft) => edit({...draft, groups: draft.groups.map((g, i) => (i === index ? group : g))});
  const groupError = form.fieldMessage("groups");
  return (
    <section className="flex flex-col gap-4" aria-labelledby="resolve-groups-title" data-testid="resolve-groups" data-active={active}>
      <div className="flex flex-col gap-1">
        <h3 id="resolve-groups-title" className="text-sm font-medium">
          {t("node.resolve.groups.title")}
        </h3>
        <p className="text-muted text-xs">{active ? t("node.resolve.groups.text") : t("node.resolve.groups.unused")}</p>
        {groupError ? (
          <p className="text-xs text-(--danger-text)" role="alert" data-testid="resolve-groups-error">
            {groupError}
          </p>
        ) : null}
      </div>
      {draft.groups.map((group, gi) => (
        <GroupBox
          key={group.key}
          group={group}
          index={gi}
          draft={draft}
          edit={edit}
          set={(next) => set(gi, next)}
          locations={locations}
          form={form}
          isDisabled={isDisabled}
        />
      ))}
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="secondary" size="sm" isDisabled={isDisabled || !canAddGroup(draft)} onPress={() => edit({...draft, groups: [...draft.groups, newGroup(`group${draft.groups.length + 1}`)]})} data-testid="resolve-add-group">
          <Icon name="plus" className="size-4" />
          {t("node.resolve.groups.add")}
        </Button>
        {!canAddGroup(draft) ? <span className="text-muted text-xs">{t("node.resolve.groups.full")}</span> : null}
      </div>
    </section>
  );
}

function GroupBox({
  group,
  index,
  draft,
  edit,
  set,
  locations,
  form,
  isDisabled,
}: {
  group: GroupDraft;
  index: number;
  draft: Draft;
  edit: (next: Draft) => void;
  set: (group: GroupDraft) => void;
  locations: XrayLocation[];
  form: FormFields;
  isDisabled: boolean;
}) {
  const t = useTranslations("nodes");
  const base = `groups/${index}`;
  const move = (from: number, to: number) => set({...group, upstreams: moveItem(group.upstreams, from, to)});
  const reorder = useReorder(move);
  const emptyError = form.fieldMessage(`${base}/upstreams`);
  const setUpstream = (ui: number, next: UpstreamDraft) => set({...group, upstreams: group.upstreams.map((u, i) => (i === ui ? next : u))});
  return (
    <div className="border-separator flex flex-col gap-3 rounded-(--radius-box) border p-4" role="group" aria-label={t("node.resolve.groups.groupLabel", {name: group.name || String(index + 1)})} data-testid={`resolve-group-${index}`}>
      <div className="flex items-end gap-3">
        <IpField
          className="flex-1"
          name={`${base}/name`}
          label={t("node.resolve.groups.name")}
          value={group.name}
          isDisabled={isDisabled}
          error={form.fieldMessage(`${base}/name`)}
          onChange={(name) => {
            edit(renameGroup(draft, index, name));
            form.clearField(`${base}/name`);
          }}
        />
        <Button isIconOnly variant="ghost" size="sm" isDisabled={isDisabled} aria-label={t("node.resolve.groups.remove", {name: group.name || String(index + 1)})} onPress={() => edit(removeGroup(draft, index))} data-testid={`resolve-group-remove-${index}`}>
          <Icon name="trash" className="size-4" />
        </Button>
      </div>
      {emptyError ? (
        <p className="text-xs text-(--danger-text)" role="alert">
          {emptyError}
        </p>
      ) : null}
      <ol className="flex flex-col gap-3">
        {group.upstreams.map((u, ui) => (
          <li key={u.key} {...reorder.rowProps(ui)} className="data-[drop-target=true]:outline-accent data-[dragging=true]:opacity-60 data-[drop-target=true]:outline-2">
            <UpstreamRow
              upstream={u}
              base={`${base}/upstreams/${ui}`}
              name={t("node.resolve.upstreams.rowName", {n: ui + 1, group: group.name || String(index + 1)})}
              index={ui}
              count={group.upstreams.length}
              reorder={reorder}
              onMove={move}
              locations={locations}
              form={form}
              isDisabled={isDisabled}
              onChange={(next) => setUpstream(ui, next)}
              onRemove={() => set({...group, upstreams: group.upstreams.filter((_, i) => i !== ui)})}
            />
          </li>
        ))}
      </ol>
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="tertiary" size="sm" isDisabled={isDisabled || !canAddUpstream(draft)} onPress={() => set({...group, upstreams: [...group.upstreams, newUpstream()]})} data-testid={`resolve-add-upstream-${index}`}>
          <Icon name="plus" className="size-4" />
          {t("node.resolve.upstreams.add")}
        </Button>
        {!canAddUpstream(draft) ? <span className="text-muted text-xs">{t("node.resolve.upstreams.full")}</span> : null}
      </div>
    </div>
  );
}

function UpstreamRow({
  upstream: u,
  base,
  name,
  index,
  count,
  reorder,
  onMove,
  locations,
  form,
  isDisabled,
  onChange,
  onRemove,
}: {
  upstream: UpstreamDraft;
  base: string;
  name: string;
  index: number;
  count: number;
  reorder: ReturnType<typeof useReorder>;
  onMove: (from: number, to: number) => void;
  locations: XrayLocation[];
  form: FormFields;
  isDisabled: boolean;
  onChange: (next: UpstreamDraft) => void;
  onRemove: () => void;
}) {
  const t = useTranslations("nodes");
  const text = (field: "address" | "bootstrap_ip" | "tls_name" | "timeout_ms" | "health_interval_s") => ({
    name: `${base}/${field}`,
    error: form.fieldMessage(`${base}/${field}`),
    isDisabled,
    onChange: (value: string) => {
      onChange({...u, [field]: value} as UpstreamDraft);
      form.clearField(`${base}/${field}`);
    },
  });
  const udp = u.kind === "udp";
  const viaError = form.fieldMessage(`${base}/via_location_id`);
  // A location the row names that the node no longer has available stays in the list as an option, so the select does not show it as empty.
  const known = new Set(locations.map((l) => l.id));
  return (
    <div className="bg-surface-secondary flex flex-col gap-3 rounded-(--radius-box) p-3" data-testid={`resolve-upstream-${base}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-sm font-medium">{name}</span>
          <HealthChip health={u.health} isNew={u.id === undefined} />
        </div>
        <div className="flex items-center gap-1">
          <ReorderControls index={index} count={count} label={name} reorder={reorder} onMove={onMove} isDisabled={isDisabled} />
          <Button isIconOnly variant="ghost" size="sm" isDisabled={isDisabled} aria-label={t("node.resolve.upstreams.remove", {name})} onPress={onRemove}>
            <Icon name="trash" className="size-4" />
          </Button>
        </div>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <FieldSelect
          name={`${base}/kind`}
          label={t("node.resolve.upstreams.kind")}
          value={u.kind}
          isDisabled={isDisabled}
          options={KINDS.map((k) => ({id: k, textValue: t(`node.resolve.kinds.${k}`), label: t(`node.resolve.kinds.${k}`)}))}
          onChange={(kind) => onChange({...u, kind: kind as UpstreamDraft["kind"]})}
        />
        <IpField {...text("address")} label={t(udp ? "node.resolve.upstreams.addressUdp" : "node.resolve.upstreams.address")} placeholder={udp ? EXAMPLE_UDP_ADDRESS : EXAMPLE_DOH_ADDRESS} value={u.address} />
        {udp ? null : <IpField {...text("bootstrap_ip")} label={t("node.resolve.upstreams.bootstrap")} description={t("node.resolve.upstreams.bootstrapHint")} placeholder="203.0.113.7" value={u.bootstrap_ip} />}
        {udp ? null : <IpField {...text("tls_name")} label={t("node.resolve.upstreams.tlsName")} description={t("node.resolve.upstreams.tlsNameHint")} value={u.tls_name} />}
        <IpField {...text("timeout_ms")} label={t("node.resolve.upstreams.timeout")} placeholder="2000" value={u.timeout_ms} />
        <IpField {...text("health_interval_s")} label={t("node.resolve.upstreams.healthEvery")} placeholder="30" value={u.health_interval_s} />
        {u.kind === "doh" ? (
          <FieldSelect
            name={`${base}/via_location_id`}
            label={t("node.resolve.upstreams.via")}
            description={t(locations.length === 0 && u.via_location_id === "" ? "node.resolve.upstreams.viaNone" : "node.resolve.upstreams.viaHint")}
            {...(viaError ? {error: viaError} : {})}
            value={u.via_location_id === "" ? NO_LOCATION : u.via_location_id}
            isDisabled={isDisabled}
            options={[
              {id: NO_LOCATION, textValue: t("node.resolve.upstreams.viaDirect"), label: t("node.resolve.upstreams.viaDirect")},
              ...locations.map((l) => ({id: l.id, textValue: placeText(l), label: placeText(l)})),
              ...(u.via_location_id !== "" && !known.has(u.via_location_id) ? [{id: u.via_location_id, textValue: t("node.resolve.upstreams.viaGone"), label: t("node.resolve.upstreams.viaGone")}] : []),
            ]}
            onChange={(via) => {
              onChange({...u, via_location_id: via === NO_LOCATION ? "" : via});
              form.clearField(`${base}/via_location_id`);
            }}
          />
        ) : null}
      </div>
      <Checkbox isSelected={u.trusted} isDisabled={isDisabled} onChange={(trusted) => onChange({...u, trusted})} name={`${base}/trusted`}>
        <Checkbox.Control>
          <Checkbox.Indicator />
        </Checkbox.Control>
        <Checkbox.Content>
          <Label>{t("node.resolve.upstreams.trusted")}</Label>
          <p className="text-muted text-xs">{t("node.resolve.upstreams.trustedHint")}</p>
        </Checkbox.Content>
      </Checkbox>
    </div>
  );
}

/** What the node last reported of one upstream: up with its latency, down, or nothing yet (a row the admin has just added, or a node that has not reported). */
export function HealthChip({health, isNew}: {health: UpstreamDraft["health"]; isNew: boolean}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const state = isNew ? "new" : healthState(health);
  const color = state === "up" ? "success" : state === "down" ? "danger" : "default";
  const icon = state === "up" ? "check" : state === "down" ? "warning" : "info";
  return (
    <Chip size="sm" variant="soft" color={color} data-health={state}>
      <Icon name={icon} className="size-3.5" />
      <Chip.Label>{state === "up" && health ? t("node.resolve.health.upLatency", {ms: format.number(health.latency_ms)}) : t(`node.resolve.health.${state}`)}</Chip.Label>
    </Chip>
  );
}
