"use client";

import type {NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {useGlobalPairImpact, type PairView} from "@ctrlz/api-client/admin/hooks/pairs.ts";
import {useCopyXrayConfigs, useNodeXrayConfigs, type XrayLocation} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Flag} from "@ctrlz/icons/Flag.tsx";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Checkbox, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {placeName} from "../xray/xrayParts.ts";
import {copySources, exitsToCopy, joiningNodes, type PairTarget} from "./pairLossParts.ts";

// p4b-proxy 13.1, finding T404-loc-1. A node that joins the global pair with no exits takes every location it lacks away from every
// account. Before such a change the page says which locations go and how many profiles of how many accounts use one (two numbers, never
// whose), offers to copy the exits to the joining node first, and sends the change only after the admin has ticked that the locations go.
// The server judges the same thing again in its transaction, so a page that is out of date is refused and not believed.

export function usePairLoss(target: PairTarget | null) {
  const query = useGlobalPairImpact(target);
  const [agreedTo, setAgreedTo] = useState("");
  const ids = target ? (query.data?.locations.map((l) => l.id) ?? []) : [];
  // The tick belongs to one choice of nodes and one set of locations: another choice, or a set that moved, asks again.
  const key = target && ids.length > 0 ? `${target.primary}|${target.fallback}|${ids.join(",")}` : "";
  const agreed = key !== "" && agreedTo === key;
  // A dialog that closes drops its choice of nodes, and the tick goes with it: the switch dialog stays mounted, so without this the
  // box would still be ticked when the same switch is opened again, and the change could be sent with no fresh agreement.
  if (!target && agreedTo !== "") setAgreedTo("");
  return {
    query,
    target,
    ids,
    agreed,
    setAgreed: (on: boolean) => setAgreedTo(on ? key : ""),
    /** The page does not send: it is still asking, or a loss has not been agreed to. */
    blocked: target !== null && (query.isPending || (ids.length > 0 && !agreed)),
    /** What the write sends: the locations agreed to, or nothing. */
    body: agreed ? {confirm_lost_locations: ids} : {},
    refetch: () => query.refetch(),
  };
}

export type PairLoss = ReturnType<typeof usePairLoss>;

export function PairLossWarning({loss, nodes, pairs}: {loss: PairLoss; nodes: readonly NodeView[]; pairs: readonly PairView[]}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const errorText = useErrorText();
  const {target, query} = loss;
  if (!target) return null;
  if (query.isPending) {
    return (
      <p role="status" className="text-muted text-sm" data-testid="pair-loss-checking">
        {t("pair.loss.checking")}
      </p>
    );
  }
  const data = query.data;
  if (!data) {
    return (
      <div role="alert" className="border-warning flex flex-col items-start gap-2 rounded-(--radius-box) border p-3 text-sm" data-testid="pair-loss-failed">
        <span>{t("pair.loss.failed")}</span>
        <span className="text-muted">{errorText(query.error)}</span>
        <Button size="sm" variant="tertiary" onPress={keepRetry(() => loss.refetch())}>
          {t("pair.loss.retry")}
        </Button>
      </div>
    );
  }
  if (data.locations.length === 0) return null;

  const global = pairs.find((p) => p.is_global);
  const name = (l: XrayLocation) => [l.country_code ? format.regionName(l.country_code) : "", placeName(l)].filter(Boolean).join(" · ");
  const sources = global ? copySources(global, target, nodes) : undefined;
  return (
    <section role="alert" aria-label={t("pair.loss.title")} className="border-warning flex flex-col gap-3 rounded-(--radius-box) border p-3 text-sm" data-testid="pair-loss">
      <h3 className="flex items-center gap-2 font-medium">
        <Icon name="warning" className="size-4 shrink-0" />
        {t("pair.loss.title")}
      </h3>
      <p>{t("pair.loss.intro", {count: data.locations.length})}</p>
      <ul className="flex flex-wrap gap-x-4 gap-y-1">
        {data.locations.map((l) => (
          <li key={l.id} className="flex items-center gap-1.5" data-lost={l.id}>
            {l.country_code ? <Flag code={l.country_code} /> : <Icon name="globe" className="size-4" />}
            <span>{name(l)}</span>
          </li>
        ))}
      </ul>
      <p data-testid="pair-loss-use">{data.profiles > 0 ? t("pair.loss.use", {profiles: data.profiles, accounts: data.accounts}) : t("pair.loss.unused")}</p>
      <p className="font-medium">{t("pair.loss.copyFirst")}</p>
      {sources && global
        ? joiningNodes(global, target).map((to) => {
            const dest = nodes.find((n) => n.id === to);
            return dest ? <CopyExits key={to} from={sources} to={dest} lost={loss.ids} /> : null;
          })
        : null}
      <Checkbox name="confirm_lost_locations" isSelected={loss.agreed} onChange={loss.setAgreed}>
        <Checkbox.Content>
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <span className="text-sm">{t("pair.loss.agree")}</span>
        </Checkbox.Content>
      </Checkbox>
    </section>
  );
}

/** The copy of the Locations tab (the same call), for the exits of the lost locations that the joining node does not have yet. */
function CopyExits({from, to, lost}: {from: NodeView; to: NodeView; lost: readonly string[]}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const errorText = useErrorText();
  const theirs = useNodeXrayConfigs(from.id).data;
  const mine = useNodeXrayConfigs(to.id).data;
  const copy = useCopyXrayConfigs();
  const {send, pending} = useCheckedWrite();
  const [error, setError] = useState<unknown>(null);
  const ids = theirs && mine ? exitsToCopy(theirs, mine, lost) : [];
  if (ids.length === 0 && !error) return null;

  async function run() {
    setError(null);
    try {
      await send(() => copy.mutateAsync({node: from.id, to: to.id, ids}));
      toast.success(t("xray.locations.toast.copied", {count: format.number(ids.length)}));
    } catch (failure) {
      if (!isHandledError(failure)) setError(failure);
    }
  }

  return (
    <div className="flex flex-col items-start gap-1">
      {ids.length > 0 ? (
        <Button size="sm" variant="secondary" isPending={pending} onPress={() => void run()} data-testid={`pair-loss-copy-${to.id}`}>
          <Icon name="copy" className="size-4" />
          {t("pair.loss.copy", {count: ids.length, from: from.name, to: to.name})}
        </Button>
      ) : null}
      {error ? (
        <p role="alert" className="text-(--danger-text)" data-testid="pair-loss-copy-error">
          {errorText(error)}
        </p>
      ) : null}
    </div>
  );
}
