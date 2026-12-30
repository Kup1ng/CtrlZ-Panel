"use client";

import {hasCode} from "@ctrlz/api-client/errors.ts";
import {putRetention, retentionKeys, useRetention, type Retention} from "@ctrlz/api-client/hooks/retention.ts";
import {Alert, Checkbox, toast} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {useRecoverable} from "../auth/ReauthDialog.tsx";
import {SelectField, type Choice} from "../endpoints/fields.tsx";
import {SectionError} from "../feedback/SectionError.tsx";
import {AuthForm} from "../forms/AuthForm.tsx";
import {EditorActions} from "../forms/EditorActions.tsx";
import {FormError, OfflineNotice} from "../forms/FormError.tsx";
import {InlineEditRow} from "../forms/InlineEditRow.tsx";
import {LoadingBlock} from "../forms/LoadingBlock.tsx";
import {useApiForm} from "../forms/useApiForm.ts";
import {accountApi} from "./accountApi.ts";
import {AGG_MONTHS, parseAggMonths, parseRawDays, RAW_DAYS, retentionChanged, retentionDecreases} from "./dataModel.ts";

// P5 7.1 and 8.8 (T-312): how long the raw log and the counters are kept, two selects. The values are read when the editor opens and
// the save asks for the reauth window like any account change (`useRecoverable` opens the dialog and repeats the call once). A value
// that goes down hides data that exists now, so it asks for a tick first (`retention_confirm`); a value that goes up applies to new
// data only, and the editor says so. The server keeps what a decrease hid hidden even after a later increase, and the text says that.

export function RetentionRow() {
  const t = useTranslations("account");
  return (
    <InlineEditRow
      id="retention"
      label={t("retention.label")}
      value={t("retention.value")}
      editLabel={t("retention.edit")}
      editAriaLabel={t("retention.editAria")}
      editor={({close}) => <RetentionEditor close={close} />}
    />
  );
}

function RetentionEditor({close}: {close: () => void}) {
  const stored = useRetention({enabled: true});
  if (stored.data) return <RetentionForm stored={stored.data} close={close} />;
  if (stored.isError) return <SectionError error={stored.error} onRetry={() => void stored.refetch()} />;
  return <LoadingBlock rows={2} />;
}

function RetentionForm({stored, close}: {stored: Retention; close: () => void}) {
  const t = useTranslations("account");
  const a = useTranslations("analytics");
  const queryClient = useQueryClient();
  const recover = useRecoverable();
  const form = useApiForm({focus: "raw_days"});
  // A select the person has not touched follows the stored pair, so a re-read after confirm_required does not keep the first read of a
  // field they never chose (C3-r2-2); a touched one keeps the person's pick.
  const [rawPick, setRaw] = useState<string | null>(null);
  const raw = rawPick ?? String(stored.raw_days);
  const [monthsPick, setMonths] = useState<string | null>(null);
  const months = monthsPick ?? String(stored.aggregate_months);
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const done = useRef(false);

  const next: Retention = {raw_days: parseRawDays(raw) ?? stored.raw_days, aggregate_months: parseAggMonths(months) ?? stored.aggregate_months};
  const changed = retentionChanged(stored, next);
  const down = retentionDecreases(stored, next);
  const up = changed && !down;

  const rawOptions: Choice[] = RAW_DAYS.map((n) => ({id: String(n), label: t("retention.days", {count: n}), textValue: t("retention.days", {count: n})}));
  const monthOptions: Choice[] = AGG_MONTHS.map((n) => ({id: String(n), label: t("retention.months", {count: n}), textValue: t("retention.months", {count: n})}));

  async function submit() {
    if (busy.current || form.blocked || !changed) return;
    if (down && !confirmed) return form.setFieldError("confirm", t("retention.confirmRequired"));
    busy.current = true;
    setPending(true);
    form.clear();
    try {
      const saved = await recover(() => accountApi.setRetention({...next, confirm: down && confirmed}));
      done.current = true;
      putRetention(queryClient, saved);
      toast.success(t("retention.done"));
      close();
    } catch (error) {
      if (hasCode(error, "confirm_required")) {
        // The server saw a decrease that this editor did not: the stored pair moved (another tab, or another person with the cookie)
        // after the editor read it, so the warning and the tick are not on the screen and the person could not satisfy the answer. The
        // stored pair is read again; the form compares with it, so the tick appears when the change is a decrease now.
        void queryClient.invalidateQueries({queryKey: retentionKeys.all});
        setConfirmed(false);
      }
      form.fail(error);
    } finally {
      if (!done.current) {
        busy.current = false;
        setPending(false);
      }
    }
  }

  return (
    <AuthForm form={form} onSubmit={() => void submit()}>
      <SelectField
        name="raw_days"
        label={t("retention.rawLabel")}
        description={t("retention.rawHint")}
        options={rawOptions}
        value={raw}
        isDisabled={pending}
        onChange={(v) => {
          setRaw(v);
          setConfirmed(false);
          form.clear();
        }}
      />
      <SelectField
        name="aggregate_months"
        label={t("retention.monthsLabel")}
        description={t("retention.monthsHint")}
        options={monthOptions}
        value={months}
        isDisabled={pending}
        onChange={(v) => {
          setMonths(v);
          setConfirmed(false);
          form.clear();
        }}
      />
      {down ? (
        <Alert status="warning">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t("retention.decrease")}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {down ? (
        <div className="flex flex-col gap-1" data-invalid={form.fieldMessage("confirm") ? "true" : undefined}>
          <Checkbox name="confirm" isSelected={confirmed} isDisabled={pending} onChange={(v) => form.bind("confirm", setConfirmed).onChange(v)}>
            <Checkbox.Content>
              <Checkbox.Control>
                <Checkbox.Indicator />
              </Checkbox.Control>
              <span className="text-sm">{a("retention_confirm")}</span>
            </Checkbox.Content>
          </Checkbox>
          {form.fieldMessage("confirm") ? (
            <p role="alert" className="text-danger-soft-foreground text-xs">
              {form.fieldMessage("confirm")}
            </p>
          ) : null}
        </div>
      ) : null}
      {up ? <p className="text-muted text-sm">{t("retention.increase")}</p> : null}
      <FormError error={form.formError} onRetry={() => void submit()} />
      <OfflineNotice />
      <EditorActions submitLabel={t("retention.save")} isPending={pending} isDisabled={!changed} retryIn={form.retryIn} onCancel={close} />
    </AuthForm>
  );
}
