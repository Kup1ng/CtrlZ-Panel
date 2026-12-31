"use client";

import type {TenantView} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip} from "@heroui/react";
import {useTranslations} from "next-intl";

import {WRAPPING_BUTTON} from "../../controls/wrappingButton.ts";
import {Tech} from "../../data/Tech.tsx";
import {TechCopyRow} from "../../data/TechCopyRow.tsx";
import {Facts, NodeCard} from "../nodes/NodeCard.tsx";
import {erasureSteps, isKnownEvent, tenantActions} from "./tenantParts.ts";
import type {Ask} from "./TenantDialogs.tsx";

// p7-admin-ops 5.1: the tabs of one user that are facts and a few acts. Overview, Security, Endpoints and addresses, History; Plan and limits is `PlanTab`.
// Everything is a fact or a count: no log row, no content of a profile, no secret (D19). A name is the only free text, and it is the profile's own name in a
// lock row, shown the way the tenant wrote it with `dir="auto"`.

const STATUS_COLOR = {active: "success", suspended: "warning", deleting: "danger"} as const;

export function StatusChip({status, testId = "tenant-status"}: {status: TenantView["status"]; testId?: string}) {
  const t = useTranslations("p7");
  return (
    <Chip size="sm" variant="soft" color={STATUS_COLOR[status]} data-testid={testId} data-status={status}>
      <Chip.Label>{t(`tenant.status.${status}`)}</Chip.Label>
    </Chip>
  );
}

function Yes({on}: {on: boolean}) {
  const t = useTranslations("p7");
  return (
    <span className="inline-flex items-center gap-1">
      <Icon name={on ? "check" : "close"} className="size-4" />
      {t(on ? "tenant.yes" : "tenant.no")}
    </span>
  );
}

export function OverviewTab({view}: {view: TenantView}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const steps = view.erasure ? erasureSteps(view.erasure) : [];
  return (
    <div className="grid items-start gap-6 lg:grid-cols-2">
      <NodeCard title={t("tenant.overview.account")} testId="tenant-account">
        <Facts
          rows={[
            {id: "phone", label: t("tenant.facts.phone"), value: <Tech>{view.phone_e164}</Tech>},
            {id: "status", label: t("tenant.facts.status"), value: <StatusChip status={view.status} />},
            {id: "hold", label: t("tenant.facts.hold"), value: <Yes on={view.admin_hold} />},
            {id: "locale", label: t("tenant.facts.locale"), value: <Tech>{view.locale}</Tech>},
            {id: "created", label: t("tenant.facts.created"), value: format.dateTime(view.created_at)},
            {id: "lastLogin", label: t("tenant.facts.lastLogin"), value: view.last_login_at ? format.dateTime(view.last_login_at) : t("tenant.never")},
            {id: "plan", label: t("tenant.facts.plan"), value: <bdi dir="auto">{view.plan_name}</bdi>},
            {id: "id", label: t("tenant.facts.id"), value: <Tech className="text-xs">{view.tenant_id}</Tech>},
          ]}
        />
      </NodeCard>
      <NodeCard title={t("tenant.overview.related")} testId="tenant-related">
        <ul className="flex flex-col gap-2 text-sm">
          <li>
            <Link href={`/feedback?tenant=${view.tenant_id}`} className="underline underline-offset-2" data-testid="tenant-feedback-link">
              {t("tenant.overview.feedback", {count: view.open_feedback})}
            </Link>
          </li>
          <li>
            <Link href={`/claims?tenant=${view.tenant_id}`} className="underline underline-offset-2" data-testid="tenant-claims-link">
              {t("tenant.overview.claims", {count: view.claims.length})}
            </Link>
          </li>
        </ul>
      </NodeCard>
      {view.erasure ? (
        <NodeCard title={t("tenant.erasure.title")} description={t("tenant.erasure.text")} testId="tenant-erasure" className="lg:col-span-2">
          <Facts
            rows={[
              {id: "by", label: t("tenant.erasure.by"), value: t(`tenant.erasure.by_${view.erasure.requested_by}`)},
              {id: "requested", label: t("tenant.erasure.requested"), value: format.dateTime(view.erasure.requested_at)},
              {id: "keep", label: t("tenant.erasure.keep"), value: <Yes on={view.erasure.keep_analytics} />},
              {id: "undo", label: t("tenant.erasure.undo"), value: view.erasure.undo_until ? t("tenant.erasure.undoUntil", {at: format.dateTime(view.erasure.undo_until)}) : t("tenant.erasure.noUndo")},
            ]}
          />
          <ol className="flex flex-col gap-1.5 text-sm" data-testid="erasure-steps">
            {steps.map((s) => (
              <li key={s.id} className="flex items-center gap-2" data-done={s.at !== undefined}>
                <Icon name={s.at ? "check" : "info"} className="size-4 shrink-0" />
                <span>{t(`tenant.erasure.steps.${s.id}`)}</span>
                <span className="text-muted text-xs">{s.at ? format.dateTime(s.at) : t("tenant.erasure.pending")}</span>
              </li>
            ))}
          </ol>
        </NodeCard>
      ) : null}
    </div>
  );
}

export function SecurityTab({view, onAsk}: {view: TenantView; onAsk: (ask: Ask) => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const can = tenantActions(view);
  const s = view.security;
  return (
    <div className="grid items-start gap-6 lg:grid-cols-2">
      <NodeCard title={t("tenant.security.title")} description={t("tenant.security.text")} testId="tenant-security">
        <Facts
          rows={[
            {id: "password", label: t("tenant.security.password"), value: <Yes on={s.password_set} />},
            {
              id: "otp",
              label: t("tenant.security.oneTime"),
              value: s.one_time_password_expires_at ? t("tenant.security.oneTimeUntil", {at: format.dateTime(s.one_time_password_expires_at)}) : t("tenant.no"),
            },
            {id: "totp", label: t("tenant.security.totp"), value: <Yes on={s.totp_enabled} />},
            {id: "passkeys", label: t("tenant.security.passkeys"), value: format.number(s.live_passkeys)},
            {id: "enforce", label: t("tenant.security.enforce"), value: <Yes on={s.enforce_passkey} />},
            {id: "sessions", label: t("tenant.security.sessions"), value: format.number(s.live_sessions)},
            {id: "tokens", label: t("tenant.security.tokens"), value: format.number(s.live_api_tokens)},
          ]}
        />
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" isDisabled={!can.resetSignIn} onPress={() => onAsk({kind: "reset"})} data-testid="tenant-reset">
            <Icon name="key" className="size-4" />
            {t("tenant.actions.reset")}
          </Button>
          {can.reissue ? (
            <Button variant="secondary" className={WRAPPING_BUTTON} onPress={() => onAsk({kind: "reissue"})} data-testid="tenant-reissue">
              {t("tenant.actions.reissue")}
            </Button>
          ) : null}
          <Button variant="secondary" isDisabled={!can.logout} onPress={() => onAsk({kind: "logout"})} data-testid="tenant-logout">
            <Icon name="logout" className="size-4" />
            {t("tenant.actions.logout")}
          </Button>
          <Button variant="secondary" isDisabled={!can.changePhone} onPress={() => onAsk({kind: "changePhone"})} data-testid="tenant-change-phone">
            <Icon name="edit" className="size-4" />
            {t("tenant.actions.changePhone")}
          </Button>
        </div>
        {s.one_time_password_expires_at ? <p className="text-muted text-xs">{t("tenant.security.changeBlocked")}</p> : null}
      </NodeCard>
      <NodeCard title={t("tenant.locked.title")} description={t("tenant.locked.text")} testId="tenant-locked">
        {view.locked_profiles.length === 0 ? (
          <p className="text-muted text-sm">{t("tenant.locked.none")}</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {view.locked_profiles.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 text-sm" data-testid={`locked-${p.id}`}>
                <span className="flex min-w-0 flex-col">
                  <bdi dir="auto" className="font-medium [overflow-wrap:anywhere]">
                    {p.name}
                  </bdi>
                  <span className="text-muted text-xs">
                    {t(`tenant.locked.kind.${p.kind}`)} · {format.dateTime(p.locked_at)}
                  </span>
                </span>
                <Button size="sm" variant="secondary" isDisabled={!can.reset} onPress={() => onAsk({kind: "unlock", profileId: p.id, name: p.name})}>
                  <Icon name="unlock" className="size-4" />
                  {t("tenant.locked.unlock")}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </NodeCard>
      <NodeCard title={t("tenant.throttle.title")} description={t("tenant.throttle.text")} testId="tenant-throttle" className="lg:col-span-2">
        <TechCopyRow label={t("tenant.throttle.copy")} value={`sudo ctrlz unlock-user ${view.tenant_id}`} />
      </NodeCard>
    </div>
  );
}

export function EndpointsTab({view, onAsk}: {view: TenantView; onAsk: (ask: Ask) => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const can = tenantActions(view);
  return (
    <div className="grid items-start gap-6">
      <NodeCard title={t("tenant.endpoints.title")} description={t("tenant.endpoints.text")} testId="tenant-endpoints">
        {view.endpoints.length === 0 ? (
          <p className="text-muted text-sm">{t("tenant.endpoints.none")}</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {view.endpoints.map((e) => (
              <li key={e.id} className="flex flex-wrap items-center justify-between gap-2 text-sm" data-testid={`endpoint-${e.id}`} data-hold={e.admin_hold}>
                <span className="flex min-w-0 flex-col gap-0.5">
                  <span className="flex flex-wrap items-center gap-2">
                    <Tech className="text-xs">{e.type}</Tech>
                    <Chip size="sm" variant="soft" color={e.admin_state === "enabled" ? "success" : "warning"}>
                      <Chip.Label>{t(`tenant.endpoints.state.${e.admin_state}`)}</Chip.Label>
                    </Chip>
                    {e.admin_hold ? (
                      <Chip size="sm" variant="soft" color="danger">
                        <Chip.Label>{t("tenant.endpoints.held")}</Chip.Label>
                      </Chip>
                    ) : null}
                  </span>
                  <span className="text-muted text-xs">
                    {e.first_query_at ? t("tenant.endpoints.first", {at: format.dateTime(e.first_query_at)}) : t("tenant.endpoints.noQuery")}
                    {e.last_query_at ? ` · ${t("tenant.endpoints.last", {at: format.dateTime(e.last_query_at)})}` : ""}
                  </span>
                </span>
                <span className="flex flex-wrap gap-2">
                  <Button size="sm" variant="secondary" isDisabled={!can.reset} onPress={() => onAsk({kind: "range", endpointId: e.id})} data-testid={`range-${e.id}`}>
                    {t("tenant.range.button")}
                  </Button>
                  <Button size="sm" variant="secondary" isDisabled={!can.reset} onPress={() => onAsk({kind: "hold", endpointId: e.id, held: !e.admin_hold})}>
                    {t(e.admin_hold ? "tenant.endpoints.release" : "tenant.endpoints.hold")}
                  </Button>
                </span>
              </li>
            ))}
          </ul>
        )}
      </NodeCard>
      <NodeCard title={t("tenant.claims.title")} description={t("tenant.claims.text")} testId="tenant-claims">
        {view.claims.length === 0 ? (
          <p className="text-muted text-sm">{t("tenant.claims.none")}</p>
        ) : (
          <ul className="flex flex-col gap-2 text-sm">
            {view.claims.map((c) => (
              <li key={c.id} className="flex flex-wrap items-center gap-2" data-testid={`claim-${c.id}`}>
                <Tech>{c.cidr}</Tech>
                <Chip size="sm" variant="soft" color={c.state === "suspended" ? "danger" : "default"}>
                  <Chip.Label>{t(`claims.state.${c.state}`)}</Chip.Label>
                </Chip>
              </li>
            ))}
          </ul>
        )}
      </NodeCard>
    </div>
  );
}

export function HistoryTab({view}: {view: TenantView}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  return (
    <NodeCard title={t("tenant.history.title")} description={t("tenant.history.text")} testId="tenant-history">
      {view.events.length === 0 ? (
        <p className="text-muted text-sm">{t("tenant.history.none")}</p>
      ) : (
        <ol className="flex flex-col gap-3">
          {view.events.map((e) => (
            <li key={e.id} className="flex flex-col gap-0.5 text-sm" data-testid="tenant-event">
              <span className="font-medium">{isKnownEvent(e.action) ? t(`events.${e.action.replace(".", "_")}` as never) : <Tech>{e.action}</Tech>}</span>
              <span className="text-muted text-xs">
                {format.dateTime(e.at)} · {t(`reason.${e.reason}`)}
              </span>
              {e.note ? (
                <bdi dir="auto" className="text-sm [overflow-wrap:anywhere]">
                  {e.note}
                </bdi>
              ) : null}
            </li>
          ))}
        </ol>
      )}
    </NodeCard>
  );
}
