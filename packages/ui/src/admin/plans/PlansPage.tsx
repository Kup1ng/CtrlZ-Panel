"use client";

import {
  PLAN_LIMIT_MAX,
  PLANS_MAX,
  useCreatePlan,
  useDeletePlan,
  useMakeDefaultPlan,
  usePlans,
  useUpdatePlan,
  type Plan,
} from "@ctrlz/api-client/admin/hooks/plans.ts";
import {PLAN_LIMIT_KEYS, type PlanLimitKey} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Card, Chip, Description, Input, Label, TextArea, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {stripInvisible} from "../../forms/invisible.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {FormDialog} from "../shared/FormDialog.tsx";
import {IntegerField} from "../shared/IntegerField.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {closedLimits, deleteBlock, draftOf, draftProblem, emptyDraft, logDiskGB, loweredLimits, PLAN_DESCRIPTION_MAX, PLAN_NAME_MAX, planBody, type PlanDraft} from "./planParts.ts";

// p7-admin-ops 7.1 and 7.3: the plans, at most 50, one of them the default. The editor holds the twelve limits, each within its maximum, and says before a save what a
// lowered limit does (nothing is deleted; the next add is refused) and what a zero does (it closes the feature, D56). A new default plan changes no existing tenant.

type Ask = {kind: "edit"; plan: Plan | null; copy?: boolean} | {kind: "default"; plan: Plan} | {kind: "delete"; plan: Plan};

export function PlansPage() {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const plans = usePlans();
  const [ask, setAsk] = useState<Ask | null>(null);
  const items = plans.data?.items ?? [];
  const full = items.length >= PLANS_MAX;

  return (
    <>
      <PageHeader icon="services" title={t("plans.title")} subtitle={t("plans.subtitle")} onCreate={full ? undefined : () => setAsk({kind: "edit", plan: null})} createLabel={t("plans.create")} />
      {plans.isPending ? (
        <BlockSkeleton height="h-48" />
      ) : plans.error && !plans.data ? (
        <SectionError error={plans.error} onRetry={keepRetry(() => plans.refetch())} />
      ) : items.length === 0 ? (
        <SectionEmpty icon="services" title={t("plans.empty.title")} description={t("plans.empty.text")} size="md" />
      ) : (
        <>
          {full ? <p className="text-muted mb-3 text-sm">{t("plans.full", {max: format.number(PLANS_MAX)})}</p> : null}
          <ul className="grid gap-4 lg:grid-cols-2" data-testid="plans-list">
            {items.map((plan) => (
              <li key={plan.id}>
                <PlanCard plan={plan} onAsk={setAsk} />
              </li>
            ))}
          </ul>
        </>
      )}
      {ask?.kind === "edit" ? <PlanEditor plan={ask.plan} copy={ask.copy ?? false} onClose={() => setAsk(null)} /> : null}
      {ask?.kind === "default" ? <DefaultDialog plan={ask.plan} onClose={() => setAsk(null)} /> : null}
      {ask?.kind === "delete" ? <DeleteDialog plan={ask.plan} onClose={() => setAsk(null)} /> : null}
    </>
  );
}

function PlanCard({plan, onAsk}: {plan: Plan; onAsk: (ask: Ask) => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const block = deleteBlock(plan);
  return (
    <Card className="gap-3 p-5" data-testid={`plan-${plan.id}`} data-default={plan.is_default}>
      <Card.Header className="flex flex-col gap-1">
        <Card.Title className="flex flex-wrap items-center gap-2 text-base">
          <bdi dir="auto">{plan.name}</bdi>
          {plan.is_default ? (
            <Chip size="sm" variant="soft" color="accent" data-testid="plan-default">
              <Chip.Label>{t("plans.default")}</Chip.Label>
            </Chip>
          ) : null}
        </Card.Title>
        {plan.description ? (
          <Card.Description>
            <bdi dir="auto">{plan.description}</bdi>
          </Card.Description>
        ) : null}
      </Card.Header>
      <Card.Content className="flex flex-col gap-3">
        <p className="text-muted text-sm" data-testid={`plan-tenants-${plan.id}`}>
          {t("plans.tenants", {count: format.number(plan.tenants)})}
        </p>
        <dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
          {PLAN_LIMIT_KEYS.map((key) => (
            <div key={key} className="flex items-baseline justify-between gap-2">
              <dt className="text-muted">{t(`limits.${key}`)}</dt>
              <dd className="font-medium">{format.number(plan[key])}</dd>
            </div>
          ))}
        </dl>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" onPress={() => onAsk({kind: "edit", plan})} data-testid={`plan-edit-${plan.id}`}>
            <Icon name="edit" className="size-4" />
            {t("plans.edit")}
          </Button>
          <Button size="sm" variant="tertiary" onPress={() => onAsk({kind: "edit", plan, copy: true})} data-testid={`plan-copy-${plan.id}`}>
            <Icon name="copy" className="size-4" />
            {t("plans.copy")}
          </Button>
          {plan.is_default ? null : (
            <Button size="sm" variant="tertiary" onPress={() => onAsk({kind: "default", plan})} data-testid={`plan-make-default-${plan.id}`}>
              {t("plans.makeDefault")}
            </Button>
          )}
          <Button size="sm" variant="danger-soft" isDisabled={block !== null} onPress={() => onAsk({kind: "delete", plan})} data-testid={`plan-delete-${plan.id}`}>
            <Icon name="trash" className="size-4" />
            {t("plans.delete")}
          </Button>
        </div>
        {block ? <p className="text-muted text-xs">{t(`plans.deleteBlock.${block}`)}</p> : null}
      </Card.Content>
    </Card>
  );
}

function PlanEditor({plan, copy, onClose}: {plan: Plan | null; copy: boolean; onClose: () => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const create = useCreatePlan();
  const update = useUpdatePlan();
  const editing = plan !== null && !copy;
  const initial = plan ? draftOf(copy ? {...plan, name: t("plans.copyName", {name: plan.name})} : plan) : emptyDraft();
  const [draft, setDraft] = useState<PlanDraft>(initial);
  const problem = draftProblem(draft);
  const lowered = editing ? loweredLimits(plan, draft) : [];
  const closed = closedLimits(draft);
  const dirty = draft.name !== initial.name || draft.description !== initial.description || PLAN_LIMIT_KEYS.some((k) => draft.limits[k] !== initial.limits[k]);
  const setLimit = (key: PlanLimitKey, value: number | undefined) => setDraft((d) => ({...d, limits: {...d.limits, [key]: value}}));

  return (
    <FormDialog
      onClose={onClose}
      title={t(editing ? "plans.editor.editTitle" : "plans.editor.createTitle")}
      confirmLabel={t("plans.editor.save")}
      testId="plan-save"
      isDirty={dirty}
      isDisabled={problem !== null || (editing && !dirty)}
      run={() => (editing ? update.mutateAsync({id: plan.id, ...planBody(draft)}) : create.mutateAsync(planBody(draft)))}
    >
      <TextField variant="secondary" fullWidth name="name" value={draft.name} onChange={(v) => setDraft((d) => ({...d, name: stripInvisible(v).slice(0, PLAN_NAME_MAX)}))} isRequired>
        <Label>{t("plans.editor.name")}</Label>
        <Input autoComplete="off" maxLength={PLAN_NAME_MAX} data-testid="plan-name" />
      </TextField>
      <TextField variant="secondary" fullWidth name="description" value={draft.description} onChange={(v) => setDraft((d) => ({...d, description: stripInvisible(v).slice(0, PLAN_DESCRIPTION_MAX)}))}>
        <Label>{t("plans.editor.description")}</Label>
        <TextArea rows={2} maxLength={PLAN_DESCRIPTION_MAX} data-testid="plan-description" />
        <Description>{t("plans.editor.descriptionHint")}</Description>
      </TextField>
      <div className="grid gap-3 sm:grid-cols-2">
        {PLAN_LIMIT_KEYS.map((key) => (
          <IntegerField
            key={key}
            name={key}
            label={t(`limits.${key}`)}
            description={
              key === "max_log_rows_per_day"
                ? t("plans.editor.logRows", {max: format.number(PLAN_LIMIT_MAX[key]), week: format.number(logDiskGB(draft.limits[key] ?? 0, 7)), month: format.number(logDiskGB(draft.limits[key] ?? 0, 30))})
                : t("plans.editor.max", {max: PLAN_LIMIT_MAX[key]})
            }
            value={draft.limits[key]}
            onChange={(v) => setLimit(key, v)}
            min={0}
            max={PLAN_LIMIT_MAX[key]}
            invalidMessage={t("plans.editor.invalid")}
          />
        ))}
      </div>
      {closed.length > 0 ? (
        <Alert status="warning" data-testid="plan-zero">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t("plans.editor.zero", {names: closed.map((k) => t(`limits.${k}`)).join(t("plans.editor.join"))})}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {lowered.length > 0 ? (
        <Alert status="warning" data-testid="plan-lowered">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t("plans.editor.lowered", {count: plan?.tenants ?? 0, names: lowered.map((k) => t(`limits.${k}`)).join(t("plans.editor.join"))})}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
    </FormDialog>
  );
}

function DefaultDialog({plan, onClose}: {plan: Plan; onClose: () => void}) {
  const t = useTranslations("p7");
  const make = useMakeDefaultPlan();
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="accent"
      icon={<Icon name="check" className="size-5" />}
      title={t("plans.defaultDialog.title")}
      confirmLabel={t("plans.defaultDialog.confirm")}
      testId="plan-default-confirm"
      run={() => make.mutateAsync(plan.id)}
    >
      <p className="text-sm">{t.rich("plans.defaultDialog.text", {name: plan.name, b: (chunks) => <bdi dir="auto">{chunks}</bdi>})}</p>
    </ActionDialog>
  );
}

function DeleteDialog({plan, onClose}: {plan: Plan; onClose: () => void}) {
  const t = useTranslations("p7");
  const del = useDeletePlan();
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="danger"
      icon={<Icon name="trash" className="size-5" />}
      title={t("plans.deleteDialog.title")}
      confirmLabel={t("plans.deleteDialog.confirm")}
      testId="plan-delete-confirm"
      run={() => del.mutateAsync(plan.id)}
    >
      <p className="text-sm">{t.rich("plans.deleteDialog.text", {name: plan.name, b: (chunks) => <bdi dir="auto">{chunks}</bdi>})}</p>
    </ActionDialog>
  );
}
