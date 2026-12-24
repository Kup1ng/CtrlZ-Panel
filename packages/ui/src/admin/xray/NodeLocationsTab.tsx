"use client";

import {contactState, useNodes, type NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {useCopyXrayConfigs, useDeleteXrayConfig, useLocations, useNodeXrayConfigs, useUpdateXrayConfig, XRAY_CONFIGS_MAX, type XrayConfigView, type XrayLocationRow} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Flag} from "@ctrlz/icons/Flag.tsx";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Card, Skeleton, Switch, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {pushDialogParams} from "../../dialog/useUrlDialog.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {StateChip} from "./xrayFields.tsx";
import {XRAY_CONFIG_DIALOG, XrayConfigDialog} from "./XrayConfigDialog.tsx";
import {XRAY_IMPORT_DIALOG, XrayImportDialog} from "./XrayImportDialog.tsx";
import {draftOfLocation, groupByCountry, locationKeyOf, PRIORITY_MAX, placeName, removalImpact, stateKeyOf, takenNotices, type CountryGroup} from "./xrayParts.ts";

// p4b-proxy 14.1, "Node, Locations" (`/nodes/[id]?tab=locations`): the exits of one node by country with their flag, city, tag, priority,
// state (applied, refused with its error, last good, pending), health and latency; paste or add, edit, copy to another node, the switch and
// the priority (both without the fragment, so neither asks the node for a credential), and delete. States: loading, empty with the next step,
// error with a retry, and stale (the node has not reported: the last values with their time). No row holds a fragment. A delete or a switch
// that would empty a location the pair still uses asks first, with the number of profiles that target it (13.1; the count comes with
// `GET /locations`, which holds no tenant data), and so does one that takes away a location the node's own resolver goes out through. The
// answer's `location_removed` and `resolver_uses_location` are shown after the change.

export function NodeLocationsTab({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const query = useNodeXrayConfigs(node.id);
  const configs = query.data;
  // The rows of the locations page carry the number of profiles that target each location and whether a pair partner has it. A page that has
  // not got them yet warns of nothing, and the route's own answer is shown after the change.
  const locations = useLocations().data;
  const groups = useMemo(() => (configs ? groupByCountry(configs, format.compare, format.regionName) : []), [configs, format]);

  const heard = node.last_heartbeat_at;
  // A node that has not called in for a while is stale: its rows are the last values it reported, with their time.
  const stale = contactState(node) !== "recent";

  return (
    <div className="flex flex-col gap-4" data-testid="node-locations">
      <Card className="gap-3 p-6">
        <Card.Header className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 flex-col gap-1">
            <Card.Title className="text-base">{t("xray.locations.title")}</Card.Title>
            <Card.Description>{t("xray.locations.description")}</Card.Description>
            {configs ? <span className="text-muted text-xs">{t("xray.locations.count", {count: format.number(configs.length), max: format.number(XRAY_CONFIGS_MAX)})}</span> : null}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" size="sm" onPress={() => pushDialogParams({dialog: XRAY_CONFIG_DIALOG})} isDisabled={node.status === "revoked"}>
              {t("xray.locations.addOne")}
            </Button>
            <PrimaryButton size="sm" onPress={() => pushDialogParams({dialog: XRAY_IMPORT_DIALOG})} isDisabled={node.status === "revoked"} data-testid="xray-import-open">
              <Icon name="plus" className="size-4" />
              {t("xray.locations.add")}
            </PrimaryButton>
          </div>
        </Card.Header>
        {stale && heard ? (
          <p className="text-muted text-sm" role="status" data-testid="xray-stale">
            {t("xray.locations.stale", {time: format.dateTime(heard)})}
          </p>
        ) : null}
      </Card>

      {query.isPending ? (
        <div role="status" aria-busy="true" aria-label={t("xray.locations.loading")} className="flex flex-col gap-3">
          <Skeleton className="h-24 w-full rounded-(--radius-box)" />
          <Skeleton className="h-24 w-full rounded-(--radius-box)" />
        </div>
      ) : null}
      {!configs && !query.isPending ? <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} /> : null}
      {configs && query.error ? <RefreshFailed error={query.error} onRetry={() => query.refetch()} /> : null}
      {configs && configs.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="xray-empty">
          <SectionEmpty
            icon="globe"
            title={t("xray.locations.empty.title")}
            description={t("xray.locations.empty.text")}
            action={
              <PrimaryButton size="sm" onPress={() => pushDialogParams({dialog: XRAY_IMPORT_DIALOG})} isDisabled={node.status === "revoked"}>
                {t("xray.locations.add")}
              </PrimaryButton>
            }
            size="md"
            className="py-10"
          />
        </div>
      ) : null}
      {groups.map((g) => (
        <CountryCard key={g.key} group={g} node={node} locations={locations} />
      ))}

      <XrayImportDialog node={node.id} configs={configs ?? []} />
      <XrayConfigDialog node={node.id} configs={configs ?? []} />
    </div>
  );
}

function CountryCard({group, node, locations}: {group: CountryGroup; node: NodeView; locations: readonly XrayLocationRow[] | undefined}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const name = group.country ? format.regionName(group.country) : t("xray.locations.withoutCountry");
  return (
    <Card className="gap-3 p-4" role="group" aria-label={name} data-testid={`xray-country-${group.country ?? "label"}`}>
      <Card.Header className="flex items-center gap-2">
        {group.country ? <Flag code={group.country} /> : <Icon name="globe" className="size-4" />}
        <Card.Title className="text-base">{name}</Card.Title>
      </Card.Header>
      <Card.Content className="overflow-x-auto">
        <table className="w-full min-w-[44rem] text-sm">
          <caption className="sr-only">{name}</caption>
          <thead>
            <tr className="text-muted text-xs">
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.tag")}</th>
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.place")}</th>
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.exit")}</th>
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.priority")}</th>
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.state")}</th>
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.health")}</th>
              <th scope="col" className="py-1 pe-3 text-start font-normal">{t("xray.locations.columns.on")}</th>
              <th scope="col" className="py-1 text-start font-normal">{t("xray.locations.columns.actions")}</th>
            </tr>
          </thead>
          <tbody>
            {group.configs.map((c) => (
              <ConfigRow key={c.id} c={c} node={node} locations={locations} />
            ))}
          </tbody>
        </table>
      </Card.Content>
    </Card>
  );
}

/** The request that changes the switch or the priority and nothing else: no fragment, so the stored one and its accepted paths stay. */
const quickBody = (c: XrayConfigView, patch: {enabled?: boolean; priority?: number}) => ({
  id: c.id,
  location: locationKeyOf(draftOfLocation(c.location)),
  tag: c.tag,
  priority: patch.priority ?? c.priority,
  enabled: patch.enabled ?? c.enabled,
  note: c.note,
});

function ConfigRow({c, node, locations}: {c: XrayConfigView; node: NodeView; locations: readonly XrayLocationRow[] | undefined}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const update = useUpdateXrayConfig();
  const {send, pending} = useCheckedWrite();
  const [confirm, setConfirm] = useState<"copy" | "delete" | "off" | null>(null);
  const impact = removalImpact(locations, node.id, c);
  const state = stateKeyOf(c);
  const s = c.state;
  const summary = c.summary;
  const revoked = node.status === "revoked";

  async function change(patch: {enabled?: boolean; priority?: number}) {
    try {
      const out = await send(() => update.mutateAsync(quickBody(c, patch)));
      const notices = takenNotices(out);
      for (const key of notices) toast.warning(t(`xray.locations.toast.${key}`));
      if (notices.length === 0) toast.success(t("xray.locations.toast.changed"));
    } catch {
      // A refused call is said by the shared handler (a fresh code, a session that ended) or by the toast of the client; the row keeps its old value.
    }
  }

  return (
    <tr className="border-border border-t align-top" data-testid={`xray-config-${c.tag}`} data-state={state}>
      <th scope="row" className="py-2 pe-3 text-start font-medium">
        <Tech>{c.tag}</Tech>
        {c.note ? <span className="text-muted block text-xs font-normal">{c.note}</span> : null}
      </th>
      <td className="py-2 pe-3">{placeName(c.location)}</td>
      <td className="py-2 pe-3">
        <span className="flex flex-col gap-0.5 text-xs">
          <Tech>{[summary.protocol, summary.network, summary.security].filter(Boolean).join(" · ")}</Tech>
          {summary.server ? (
            <Tech className="[overflow-wrap:anywhere]">
              {summary.server}
              {summary.port !== undefined ? `:${summary.port}` : ""}
            </Tech>
          ) : null}
        </span>
      </td>
      <td className="py-2 pe-3">
        <span className="flex items-center gap-1">
          <Button isIconOnly size="sm" variant="tertiary" aria-label={t("xray.locations.actions.earlier")} isDisabled={pending || revoked || c.priority <= 0} onPress={() => void change({priority: c.priority - 1})}>
            <Icon name="chevron" className="size-3.5 -rotate-90" />
          </Button>
          <span className="min-w-6 text-center tabular-nums" data-testid={`xray-priority-${c.tag}`}>
            {format.number(c.priority)}
          </span>
          <Button isIconOnly size="sm" variant="tertiary" aria-label={t("xray.locations.actions.later")} isDisabled={pending || revoked || c.priority >= PRIORITY_MAX} onPress={() => void change({priority: c.priority + 1})}>
            <Icon name="chevron" className="size-3.5 rotate-90" />
          </Button>
        </span>
      </td>
      <td className="py-2 pe-3">
        <div className="flex flex-col items-start gap-1">
          <StateChip state={state} />
          {state === "refused" || state === "last_good" ? (
            s.error ? (
              <span className="text-muted max-w-64 text-xs [overflow-wrap:anywhere]" lang="en" dir="ltr" data-testid={`xray-error-${c.tag}`}>
                {s.error}
              </span>
            ) : null
          ) : null}
        </div>
      </td>
      <td className="py-2 pe-3">
        {c.enabled && s.healthy !== undefined ? (
          <span className="flex flex-col text-xs">
            <span>{t(s.healthy ? "xray.locations.health.healthy" : "xray.locations.health.unhealthy")}</span>
            {s.healthy && s.latency_ms !== undefined ? <span className="text-muted tabular-nums">{t("xray.locations.latencyMs", {ms: format.number(s.latency_ms)})}</span> : null}
          </span>
        ) : (
          <span className="text-muted text-xs">{c.enabled ? t("xray.locations.health.unknown") : "—"}</span>
        )}
      </td>
      <td className="py-2 pe-3">
        <Switch aria-label={t("xray.locations.actions.switchLabel", {tag: c.tag})} isSelected={c.enabled} isDisabled={pending || revoked} onChange={(enabled) => (!enabled && (impact.empties || impact.resolver) ? setConfirm("off") : void change({enabled}))}>
          <Switch.Content>
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
          </Switch.Content>
        </Switch>
      </td>
      <td className="py-2">
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label={t("xray.locations.actions.label", {tag: c.tag})}>
          <Button isIconOnly size="sm" variant="tertiary" aria-label={t("xray.locations.actions.edit")} isDisabled={revoked} onPress={() => pushDialogParams({dialog: XRAY_CONFIG_DIALOG, configId: c.id})}>
            <Icon name="edit" className="size-4" />
          </Button>
          <Button isIconOnly size="sm" variant="tertiary" aria-label={t("xray.locations.actions.copy")} isDisabled={revoked} onPress={() => setConfirm("copy")}>
            <Icon name="copy" className="size-4" />
          </Button>
          <Button isIconOnly size="sm" variant="tertiary" aria-label={t("xray.locations.actions.delete")} onPress={() => setConfirm("delete")}>
            <Icon name="trash" className="size-4" />
          </Button>
        </div>
        {confirm === "copy" ? <CopyDialog c={c} from={node} onClose={() => setConfirm(null)} /> : null}
        {confirm === "delete" ? <DeleteDialog c={c} profiles={impact.empties ? impact.profiles : undefined} resolver={impact.resolver} onClose={() => setConfirm(null)} /> : null}
        {confirm === "off" ? <SwitchOffDialog c={c} profiles={impact.empties ? impact.profiles : undefined} resolver={impact.resolver} onClose={() => setConfirm(null)} /> : null}
      </td>
    </tr>
  );
}

/** The warning of 13.1: the exit is the last one of its location on this node and the pair still uses it, so the pair stops sharing it at once. */
function RemovalWarning({profiles}: {profiles: number}) {
  const t = useTranslations("nodes");
  return (
    <p className="border-warning rounded-(--radius-box) border p-3 text-sm" role="note" data-testid="xray-removal-warning">
      {t("xray.removal.warning", {count: profiles})}
    </p>
  );
}

/** The warning of a change that takes away a location the node's own resolver goes out through (p4b-proxy 8.3, 13.1). */
function ResolverWarning() {
  const t = useTranslations("nodes");
  return (
    <p className="border-warning rounded-(--radius-box) border p-3 text-sm" role="note" data-testid="xray-resolver-warning">
      {t("xray.removal.resolver")}
    </p>
  );
}

/** Turning off the last exit of a location that the pair or the node's resolver uses: asked first. `profiles` is given when the pair loses it. */
function SwitchOffDialog({c, profiles, resolver, onClose}: {c: XrayConfigView; profiles: number | undefined; resolver: boolean; onClose: () => void}) {
  const t = useTranslations("nodes");
  const update = useUpdateXrayConfig();
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="warning"
      icon={<Icon name="warning" className="size-5" />}
      title={t("xray.removal.switchTitle", {tag: c.tag})}
      confirmLabel={t("xray.removal.switchConfirm")}
      testId="xray-switch-off-confirm"
      run={async () => {
        const out = await update.mutateAsync(quickBody(c, {enabled: false}));
        const notices = takenNotices(out);
        for (const key of notices) toast.warning(t(`xray.locations.toast.${key}`));
        if (notices.length === 0) toast.success(t("xray.locations.toast.changed"));
      }}
    >
      {profiles !== undefined ? <RemovalWarning profiles={profiles} /> : null}
      {resolver ? <ResolverWarning /> : null}
    </ActionDialog>
  );
}

function DeleteDialog({c, profiles, resolver, onClose}: {c: XrayConfigView; profiles: number | undefined; resolver: boolean; onClose: () => void}) {
  const t = useTranslations("nodes");
  const del = useDeleteXrayConfig();
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="danger"
      icon={<Icon name="trash" className="size-5" />}
      title={t("xray.delete.title", {tag: c.tag})}
      confirmLabel={t("xray.delete.confirm")}
      testId="xray-delete-confirm"
      run={async () => {
        const out = await del.mutateAsync(c.id);
        const notices = takenNotices(out);
        for (const key of notices) toast.warning(t(`xray.locations.toast.${key}`));
        if (notices.length === 0) toast.success(t("xray.locations.toast.deleted"));
      }}
    >
      <p className="text-sm">{t("xray.delete.text")}</p>
      {profiles !== undefined ? <RemovalWarning profiles={profiles} /> : null}
      {resolver ? <ResolverWarning /> : null}
    </ActionDialog>
  );
}

function CopyDialog({c, from, onClose}: {c: XrayConfigView; from: NodeView; onClose: () => void}) {
  const t = useTranslations("nodes");
  const nodes = useNodes();
  const copy = useCopyXrayConfigs();
  const others = (nodes.data?.pages.flatMap((p) => p.items) ?? []).filter((n) => n.id !== from.id && n.status !== "revoked");
  const [to, setTo] = useState<string | null>(null);
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="accent"
      icon={<Icon name="copy" className="size-5" />}
      title={t("xray.copy.title")}
      confirmLabel={t("xray.copy.confirm", {count: "1"})}
      testId="xray-copy-confirm"
      blocked={to === null}
      run={() => copy.mutateAsync({node: from.id, to: to!, ids: [c.id]})}
      onDone={() => toast.success(t("xray.locations.toast.copied", {count: "1"}))}
    >
      <p className="text-sm">{t("xray.copy.text")}</p>
      {others.length === 0 ? (
        <p className="text-muted text-sm">{t("xray.copy.none")}</p>
      ) : (
        <FieldSelect label={t("xray.copy.to")} value={to} onChange={setTo} options={others.map((n) => ({id: n.id, label: n.name, textValue: n.name}))} />
      )}
    </ActionDialog>
  );
}
