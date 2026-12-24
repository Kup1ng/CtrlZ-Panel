"use client";

import type {WebHostView} from "@ctrlz/api-client/admin/hooks/domain.ts";
import {useIssueCertificate, useServeCertificate, type AcmeOrderRow, type AcmeSettings, type CertificateRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip, toast} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {NodeCard} from "../nodes/NodeCard.tsx";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {errorKey} from "../updates/opsParts.ts";
import {
  canRetireRow,
  canRevokeRow,
  cardState,
  chooseRow,
  daysTo,
  issueBlock,
  namesOf,
  ordersOf,
  rowBelongs,
  type CardState,
  type CardTarget,
  type IssueBlock,
} from "./certParts.ts";
import {RenewalFacts, ServedNow, WebSetup} from "./WebHost.tsx";
import {chosenId, renewalOf, servedHostsOf, servedIds, type WebKind} from "./webParts.ts";

// p6-ops 10.2, one card of the Certificates page: the wildcard of a live zone, of the zone that is ending, or the panel or admin host. The card
// says what the hub would serve (the row `Choose` picks, 5.5), why it is in the state it is in, and what can be done: Issue, Test with staging (a
// zone's only), Upload (the P4 dialog), and per row Revoke and Retire. When Issue is not open the card says why, in the words of the route's own
// code, before the press. No key and no chain are here: the page never has them.
//
// The cards of the panel and admin hosts also say which certificate each host serves and why, offer the owner's choice, and hold the records at
// the domain registrar with the automatic switch (5.11 item 10, WebHost.tsx).

const STATE_LOOK: Record<CardState, {color: "success" | "accent" | "warning" | "danger" | "default"; icon: "check" | "info" | "warning" | "error"}> = {
  valid: {color: "success", icon: "check"},
  renewing: {color: "accent", icon: "info"},
  waiting_node: {color: "warning", icon: "warning"},
  failing: {color: "danger", icon: "error"},
  revoking: {color: "warning", icon: "warning"},
  revoked: {color: "danger", icon: "error"},
  expired: {color: "danger", icon: "error"},
  private_ca: {color: "default", icon: "info"},
};

export function CertCard({
  target,
  rows,
  orders,
  settings,
  web,
  now,
  onUpload,
  onRevoke,
  onRetire,
  onSettings,
}: {
  target: CardTarget;
  rows: readonly CertificateRow[];
  orders: readonly AcmeOrderRow[];
  settings: AcmeSettings | undefined;
  /** What each web host serves, from the domain settings. */
  web: readonly WebHostView[] | undefined;
  now: number;
  onUpload: (target: CardTarget) => void;
  onRevoke: (row: CertificateRow) => void;
  onRetire: (row: CertificateRow) => void;
  onSettings: () => void;
}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const errorText = useErrorText();
  const issue = useIssueCertificate();
  const serve = useServeCertificate();
  const {send, pending} = useCheckedWrite();
  const mine = rows.filter((r) => rowBelongs(r, target));
  const myOrders = ordersOf(orders, target);
  const webKind: WebKind | null = target.kind === "panel" || target.kind === "admin" ? target.kind : null;
  const views = webKind ? servedHostsOf(web, webKind) : [];
  const chosen = chosenId(views);
  const state = cardState(mine, myOrders, now, chosen);
  const look = STATE_LOOK[state];
  // A host serves what the last apply run installed, which the server tells; a zone's certificate is what the hub picks by the rule.
  const served = new Set<string | undefined>(webKind ? servedIds(views) : [chooseRow(mine, now)?.id]);
  const zoneRow = webKind ? null : chooseRow(mine, now);
  // A host with no certificate of this page may still serve one that another tool put on the server, so the card does not claim the private CA.
  const stateKey = webKind && state === "private_ca" ? "none" : state;
  const active = mine.filter((r) => r.state === "active").sort((a, b) => Date.parse(b.not_after) - Date.parse(a.not_after));
  const latest = myOrders[0];
  const missing = latest?.state === "waiting_node" ? (latest.missing_nodes ?? []).map((id) => latest.nodes.find((n) => n.node_id === id)?.name ?? id.slice(0, 8)) : [];
  const block = (purpose: "issue" | "test"): IssueBlock => (settings ? issueBlock({target, purpose, settings, orders, now}) : "acme_off");
  const issueBlocked = block("issue");
  const testBlocked = block("test");
  const failKey = state === "failing" ? errorKey(latest?.error_code) : null;
  const isHost = webKind !== null;
  const hostNames = views.length > 0 ? views.map((v) => v.host) : [target.name];
  const renewal = webKind && settings ? renewalOf({kind: webKind, settings, rows, hosts: hostNames, chosen, now}) : null;
  // The switch of a host is on its own card, so the reasons it cures carry no way to the dialog.
  const shownBlock = issueBlocked ?? (isHost ? null : testBlocked);
  const cured = shownBlock === "auto_off" || shownBlock === "caa_not_seen";

  async function choose(row: CertificateRow) {
    try {
      await send(() => serve.mutateAsync(row.id));
      toast.success(t("certs.web.serveDone"));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  async function ask(purpose: "issue" | "test") {
    try {
      await send(() => issue.mutateAsync({kind: target.kind, purpose, ...(target.kind === "wildcard" ? {zone: target.name} : {})}));
      toast.success(t(purpose === "test" ? "certs.testAsked" : "certs.issueAsked", {name: target.name}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  return (
    <NodeCard
      title={
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {t(`certs.cards.${target.key}.title`)}
          <Tech className="text-muted text-sm font-normal">{target.name}</Tech>
        </span>
      }
      description={t(`certs.cards.${target.key}.text`)}
      testId={`cert-card-${target.key}`}
    >
      <div className="flex flex-wrap items-center gap-2" data-state={state}>
        <Chip size="sm" variant="soft" color={look.color} data-testid={`cert-state-${target.key}`}>
          <Icon name={look.icon} className="size-3.5" />
          <Chip.Label>{t(`certs.state.${stateKey}`)}</Chip.Label>
        </Chip>
        {zoneRow ? (
          <span className="text-muted text-xs">
            {t("certs.serving", {when: format.date(zoneRow.not_after), days: Math.max(0, daysTo(zoneRow.not_after, now))})}
          </span>
        ) : null}
      </div>
      <p className="text-muted text-sm" data-testid={`cert-note-${target.key}`}>
        {t(`certs.stateNote.${stateKey}`)}
      </p>
      {missing.length > 0 ? (
        <p className="text-sm" data-testid={`cert-missing-${target.key}`}>
          {t("certs.missingNodes", {nodes: format.list(missing)})}
        </p>
      ) : null}
      {failKey && latest ? (
        <p className="text-sm text-(--danger-text)" data-testid={`cert-failure-${target.key}`}>
          {t("certs.lastFailure", {error: t(failKey as never)})}
          {latest.error_detail ? (
            <>
              {" "}
              <Tech className="text-xs [overflow-wrap:anywhere]">{latest.error_detail}</Tech>
            </>
          ) : null}
        </p>
      ) : null}
      {webKind ? (
        <>
          <ServedNow kind={webKind} views={views} rows={mine} chosen={chosen} />
          <RenewalFacts kind={webKind} latest={latest} renewal={renewal} />
          {settings ? <WebSetup kind={webKind} settings={settings} onSettings={onSettings} /> : null}
        </>
      ) : null}

      {active.length > 0 ? (
        <ul className="divide-separator flex flex-col divide-y rounded-(--radius-box) border border-separator" aria-label={t("certs.rowsLabel", {name: target.name})}>
          {active.map((row) => (
            <li key={row.id} className="flex flex-col gap-2 p-3" data-testid={`cert-row-${row.id}`} data-source={row.source}>
              <div className="flex flex-wrap items-center gap-2">
                <Chip size="sm" variant="soft" color={row.source === "issued" ? "accent" : "default"}>
                  <Chip.Label>{t(`certs.source.${row.source}`)}</Chip.Label>
                </Chip>
                {row.ca ? <Tech className="text-xs">{row.ca}</Tech> : null}
                {served.has(row.id) ? (
                  <Chip size="sm" variant="soft" color="success">
                    <Chip.Label>{t("certs.servedMark")}</Chip.Label>
                  </Chip>
                ) : null}
                {chosen === row.id ? (
                  <Chip size="sm" variant="soft" color="accent" data-testid={`cert-chosen-${row.id}`}>
                    <Chip.Label>{t("certs.web.chosenMark")}</Chip.Label>
                  </Chip>
                ) : null}
                {row.revocation && !row.revocation.done_at ? (
                  <Chip size="sm" variant="soft" color="warning">
                    <Chip.Label>{t("certs.revocationOpen")}</Chip.Label>
                  </Chip>
                ) : null}
              </div>
              <ul className="flex flex-wrap gap-x-3 gap-y-1">
                {(isHost ? row.names : namesOf(target)).map((n) => (
                  <li key={n}>
                    <Tech className="text-xs">{n}</Tech>
                  </li>
                ))}
              </ul>
              <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2">
                <div className="flex gap-1">
                  <dt className="text-muted">{t("certs.validUntil")}</dt>
                  <dd>
                    <time dateTime={row.not_after}>{format.date(row.not_after)}</time>
                  </dd>
                </div>
                <div className="flex gap-1">
                  <dt className="text-muted">{t("certs.renewAt")}</dt>
                  <dd>{row.renew_at ? <time dateTime={row.renew_at}>{format.date(row.renew_at)}</time> : <span className="text-muted">{t("certs.noRenewal")}</span>}</dd>
                </div>
              </dl>
              <div className="flex flex-wrap gap-2">
                {isHost && row.source === "uploaded" && chosen !== row.id && !row.revocation && Date.parse(row.not_after) > now ? (
                  <Button size="sm" variant="secondary" isDisabled={pending} onPress={() => void choose(row)} data-testid={`cert-serve-${row.id}`}>
                    <Icon name="check" className="size-4" />
                    {t("certs.web.serve")}
                  </Button>
                ) : null}
                {canRevokeRow(row) ? (
                  <Button size="sm" variant="tertiary" onPress={() => onRevoke(row)} data-testid={`cert-revoke-${row.id}`}>
                    <Icon name="warning" className="size-4" />
                    {t("certs.revoke.open")}
                  </Button>
                ) : null}
                {canRetireRow(row) ? (
                  <Button size="sm" variant="tertiary" onPress={() => onRetire(row)} data-testid={`cert-retire-${row.id}`}>
                    <Icon name="trash" className="size-4" />
                    {t("certs.retire.open")}
                  </Button>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        <PrimaryButton size="sm" isDisabled={issueBlocked !== null || pending} isPending={pending && issue.isPending} onPress={() => void ask("issue")} data-testid={`cert-issue-${target.key}`}>
          <Icon name="key" className="size-4" />
          {t("certs.issue")}
        </PrimaryButton>
        {!isHost ? (
          <Button size="sm" variant="secondary" isDisabled={testBlocked !== null || pending} onPress={() => void ask("test")} data-testid={`cert-test-${target.key}`}>
            <Icon name="check" className="size-4" />
            {t("certs.test")}
          </Button>
        ) : null}
        <Button size="sm" variant="tertiary" onPress={() => onUpload(target)} data-testid={`cert-upload-${target.key}`}>
          <Icon name="upload" className="size-4" />
          {t("certs.upload")}
        </Button>
      </div>
      {shownBlock ? (
        <p className="text-muted text-xs" data-testid={`cert-block-${target.key}`} data-block={shownBlock}>
          {t(`certs.block.${shownBlock}`)}
          {cured ? null : (
            <>
              {" "}
              <Button size="sm" variant="ghost" className="h-auto p-0 text-xs underline" onPress={onSettings}>
                {t("certs.block.openSettings")}
              </Button>
            </>
          )}
        </p>
      ) : null}
    </NodeCard>
  );
}
