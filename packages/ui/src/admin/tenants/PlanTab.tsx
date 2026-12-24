"use client";

import {PLAN_LIMIT_MAX, usePlans} from "@ctrlz/api-client/admin/hooks/plans.ts";
import {PLAN_LIMIT_KEYS, useSetTenantEntitlements, useSetTenantPlan, type PlanLimitKey, type TenantView} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Checkbox} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {Facts, NodeCard} from "../nodes/NodeCard.tsx";
import {logDiskGB} from "../plans/planParts.ts";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {IntegerField} from "../shared/IntegerField.tsx";
import {ReasonAction} from "../shared/ReasonAction.tsx";
import {belowUsage, limitLevel, meterFraction, tenantActions} from "./tenantParts.ts";

// p7-admin-ops 5.1 and 7.2 to 7.4: the plan of one user, the limits beside what is used (counts, no names), and the caps that the admin sets for this account only.
// `PUT .../entitlements` takes the whole row, and `null` means the plan's value, so the editor holds one box for each limit: "set for this account" with a number, or
// off, which follows the plan. A limit below the use is marked and says what it does (nothing is deleted, an add is refused); a zero closes the feature and the
// dialog warns (D56).

export function PlanTab({view}: {view: TenantView}) {
  const t = useTranslations("p7");
  const can = tenantActions(view);
  const [changing, setChanging] = useState(false);
  const [editing, setEditing] = useState(false);
  return (
    <div className="grid items-start gap-6">
      <NodeCard title={t("tenant.plan.title")} description={t("tenant.plan.text")} testId="tenant-plan">
        <Facts
          rows={[
            {id: "plan", label: t("tenant.plan.current"), value: <bdi dir="auto">{view.plan_name}</bdi>},
            {id: "overrides", label: t("tenant.plan.overrides"), value: view.has_overrides ? t("tenant.plan.overridesOn") : t("tenant.plan.overridesOff")},
          ]}
        />
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" isDisabled={!can.plan} onPress={() => setChanging(true)} data-testid="plan-change">
            {t("tenant.plan.change")}
          </Button>
          <Button variant="secondary" isDisabled={!can.caps} onPress={() => setEditing((v) => !v)} aria-expanded={editing} data-testid="caps-edit">
            <Icon name="edit" className="size-4" />
            {t("tenant.plan.edit")}
          </Button>
        </div>
        {changing ? <ChangePlan view={view} onClose={() => setChanging(false)} /> : null}
      </NodeCard>
      <NodeCard title={t("tenant.limits.title")} description={t("tenant.limits.text")} testId="tenant-limits">
        <ul className="flex flex-col gap-3">
          {view.limits.map((l) => (
            <LimitRow key={l.key} limit={l} />
          ))}
        </ul>
        {editing ? <CapsEditor key={JSON.stringify(view.entitlements)} view={view} onClose={() => setEditing(false)} /> : null}
      </NodeCard>
    </div>
  );
}

function LimitRow({limit}: {limit: TenantView["limits"][number]}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const level = limitLevel(limit.limit, limit.used);
  const fraction = meterFraction(limit.limit, limit.used);
  return (
    <li className="flex flex-col gap-1" data-testid={`limit-${limit.key}`} data-level={level} data-custom={limit.custom}>
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
        <span className="font-medium">{t(`limits.${limit.key}`)}</span>
        <span className="text-muted">
          {limit.used === undefined ? format.number(limit.limit) : t("limits.of", {used: format.number(limit.used), limit: format.number(limit.limit)})}
          {limit.custom ? ` · ${t("limits.custom")}` : ""}
        </span>
      </div>
      {limit.used !== undefined ? (
        <div role="meter" aria-label={t(`limits.${limit.key}`)} aria-valuemin={0} aria-valuemax={limit.limit} aria-valuenow={Math.min(limit.used, limit.limit)} className="bg-default h-2 w-full overflow-hidden rounded-full">
          <div className={level === "over" ? "bg-danger h-full" : level === "warn" ? "bg-warning h-full" : "bg-accent h-full"} style={{width: `${Math.round(fraction * 100)}%`}} />
        </div>
      ) : null}
      {level === "over" ? <p className="text-xs text-(--danger-text)">{t("limits.over")}</p> : null}
    </li>
  );
}

function ChangePlan({view, onClose}: {view: TenantView; onClose: () => void}) {
  const t = useTranslations("p7");
  const plans = usePlans();
  const set = useSetTenantPlan(view.tenant_id);
  const [planId, setPlanId] = useState<string | null>(null);
  const items = plans.data?.items ?? [];
  return (
    <ReasonAction
      onClose={onClose}
      status="accent"
      icon={<Icon name="services" className="size-5" />}
      title={t("tenant.plan.dialog.title")}
      confirmLabel={t("tenant.plan.dialog.confirm")}
      testId="plan-confirm"
      blocked={planId === null || planId === view.plan_id}
      run={(value) => set.mutateAsync({...value, plan_id: planId!})}
    >
      <p className="text-sm">{t("tenant.plan.dialog.text")}</p>
      <FieldSelect
        name="plan_id"
        label={t("tenant.plan.dialog.plan")}
        placeholder={t("tenant.plan.dialog.placeholder")}
        value={planId}
        onChange={setPlanId}
        options={items.map((p) => ({id: p.id, label: <bdi dir="auto">{p.name}</bdi>, textValue: p.name, isDisabled: p.id === view.plan_id}))}
      />
    </ReasonAction>
  );
}

type Draft = Record<PlanLimitKey, number | null | undefined>;

function CapsEditor({view, onClose}: {view: TenantView; onClose: () => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const [draft, setDraft] = useState<Draft>({...view.entitlements});
  const [asking, setAsking] = useState(false);
  const set = useSetTenantEntitlements(view.tenant_id);
  const unchanged = PLAN_LIMIT_KEYS.every((k) => draft[k] === view.entitlements[k]);
  const invalid = PLAN_LIMIT_KEYS.some((k) => draft[k] === undefined);
  const zero = PLAN_LIMIT_KEYS.filter((k) => draft[k] === 0);
  const below = PLAN_LIMIT_KEYS.filter((k) => belowUsage(draft[k], view.limits.find((l) => l.key === k)));

  return (
    <div className="border-default flex flex-col gap-4 border-t pt-4" data-testid="caps-editor">
      <p className="text-muted text-sm">{t("tenant.caps.text")}</p>
      <div className="grid gap-4 sm:grid-cols-2">
        {PLAN_LIMIT_KEYS.map((key) => {
          const usage = view.limits.find((l) => l.key === key);
          const own = draft[key] !== null;
          return (
            <div key={key} className="flex flex-col gap-2" data-testid={`cap-${key}`}>
              <Checkbox
                name={`own_${key}`}
                isSelected={own}
                onChange={(on) => setDraft((d) => ({...d, [key]: on ? (usage?.limit ?? 0) : null}))}
              >
                <Checkbox.Content>
                  <Checkbox.Control>
                    <Checkbox.Indicator />
                  </Checkbox.Control>
                  <span className="text-sm">{t(`limits.${key}`)}</span>
                </Checkbox.Content>
              </Checkbox>
              {own ? (
                <IntegerField
                  name={key}
                  label={t("tenant.caps.value")}
                  description={
                    key === "max_log_rows_per_day"
                      ? t("plans.editor.logRows", {max: format.number(PLAN_LIMIT_MAX[key]), week: format.number(logDiskGB(draft[key] ?? 0, 7)), month: format.number(logDiskGB(draft[key] ?? 0, 30))})
                      : undefined
                  }
                  value={draft[key] ?? undefined}
                  onChange={(value) => setDraft((d) => ({...d, [key]: value}))}
                  min={0}
                  max={PLAN_LIMIT_MAX[key]}
                  invalidMessage={t("tenant.caps.invalid")}
                />
              ) : (
                <p className="text-muted text-xs">{t("tenant.caps.followsPlan")}</p>
              )}
            </div>
          );
        })}
      </div>
      {zero.length > 0 ? (
        <Alert status="warning" data-testid="caps-zero">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t("tenant.caps.zero")}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {below.length > 0 ? (
        <Alert status="warning" data-testid="caps-below">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t("tenant.caps.below")}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button variant="tertiary" onPress={onClose}>
          {t("tenant.caps.cancel")}
        </Button>
        <PrimaryButton isDisabled={unchanged || invalid} onPress={() => setAsking(true)} data-testid="caps-save">
          {t("tenant.caps.save")}
        </PrimaryButton>
      </div>
      {asking ? (
        <ReasonAction
          onClose={() => setAsking(false)}
          status="accent"
          icon={<Icon name="edit" className="size-5" />}
          title={t("tenant.caps.dialog.title")}
          confirmLabel={t("tenant.caps.dialog.confirm")}
          testId="caps-confirm"
          onDone={onClose}
          run={(value) => set.mutateAsync({...value, ...(Object.fromEntries(PLAN_LIMIT_KEYS.map((k) => [k, draft[k] ?? null])) as Record<PlanLimitKey, number | null>)})}
        >
          <p className="text-sm">{t("tenant.caps.dialog.text")}</p>
        </ReasonAction>
      ) : null}
    </div>
  );
}
