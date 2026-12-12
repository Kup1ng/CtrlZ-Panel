"use client";

import {MAINTENANCE_MAX_DAYS, useMaintenance, usePutMaintenance} from "@ctrlz/api-client/admin/hooks/announcements.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip, Description, Label, Switch, TextArea, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {DateTimeField} from "../shared/DateTimeField.tsx";
import {NodeCard} from "../nodes/NodeCard.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {draftOfMaintenance, maintenanceBody, maintenanceProblems, maintenanceState, MAINTENANCE_TEXT_MAX, type MaintenanceDraft} from "./announcementParts.ts";

// p7-admin-ops 8.3: the analytics maintenance banner. A switch, the two texts and an end at most 7 days ahead, with the banner as a tenant sees it, under the fixed
// sentence that DNS filtering is not affected. It announces and stops nothing. States: off; on until a time; ended (read as off, the last texts kept to use again);
// save failed (said in the card, the fields keep what was typed).

export function MaintenancePanel() {
  const t = useTranslations("p7");
  const maintenance = useMaintenance();
  // Held here, above the key: a save writes the server answer (a new updated_at) into the cache, which mounts a fresh Editor, and the line would die with the old one.
  const [saved, setSaved] = useState(false);
  if (maintenance.isPending) return <BlockSkeleton height="h-64" />;
  if (!maintenance.data) return <SectionError error={maintenance.error} onRetry={keepRetry(() => maintenance.refetch())} />;
  // Keyed on the saved row, so a save (or another admin's) puts the fields at the server's value.
  return <Editor key={maintenance.data.updated_at ?? "initial"} settings={maintenance.data} title={t("maintenance.title")} saved={saved} setSaved={setSaved} />;
}

function Editor({settings, title, saved, setSaved}: {settings: NonNullable<ReturnType<typeof useMaintenance>["data"]>; title: string; saved: boolean; setSaved: (saved: boolean) => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const errorText = useErrorText();
  const put = usePutMaintenance();
  const {send, pending} = useCheckedWrite();
  const [draft, setDraft] = useState<MaintenanceDraft>(draftOfMaintenance(settings));
  const [error, setError] = useState<unknown>(null);
  const [now] = useState(() => new Date());
  const state = maintenanceState(settings);
  const problems = maintenanceProblems(draft, now);
  const initial = draftOfMaintenance(settings);
  const dirty = draft.analytics !== initial.analytics || draft.textFa !== initial.textFa || draft.textEn !== initial.textEn || draft.until?.getTime() !== initial.until?.getTime();
  const set = <K extends keyof MaintenanceDraft>(key: K, value: MaintenanceDraft[K]) => {
    setSaved(false);
    setDraft((d) => ({...d, [key]: value}));
  };

  async function save() {
    setError(null);
    setSaved(false);
    try {
      await send(() => put.mutateAsync(maintenanceBody(draft)));
      setSaved(true);
    } catch (failure) {
      if (!isHandledError(failure)) setError(failure);
    }
  }

  return (
    <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="maintenance" data-state={state}>
      <NodeCard title={title} description={t("maintenance.text")} testId="maintenance-card">
        <p className="flex flex-wrap items-center gap-2 text-sm" data-testid="maintenance-state">
          <Chip size="sm" variant="soft" color={state === "on" ? "warning" : "default"}>
            <Chip.Label>{t(`maintenance.state.${state}`)}</Chip.Label>
          </Chip>
          {state === "on" && settings.until ? <span className="text-muted">{t("maintenance.until", {at: format.dateTime(settings.until)})}</span> : null}
          {state === "ended" ? <span className="text-muted">{t("maintenance.endedText")}</span> : null}
        </p>
        <Switch isSelected={draft.analytics} isDisabled={pending} onChange={(on) => set("analytics", on)} data-testid="maintenance-switch">
          <Switch.Content className="text-sm">
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
            {t("maintenance.switch")}
          </Switch.Content>
        </Switch>
        <TextField variant="secondary" fullWidth name="text_fa" value={draft.textFa} isDisabled={pending} onChange={(v) => set("textFa", v.slice(0, MAINTENANCE_TEXT_MAX))}>
          <Label>{t("maintenance.textFa")}</Label>
          <TextArea rows={2} maxLength={MAINTENANCE_TEXT_MAX} data-testid="maintenance-text-fa" />
        </TextField>
        <TextField variant="secondary" fullWidth name="text_en" value={draft.textEn} isDisabled={pending} onChange={(v) => set("textEn", v.slice(0, MAINTENANCE_TEXT_MAX))}>
          <Label>{t("maintenance.textEn")}</Label>
          <TextArea dir="ltr" rows={2} maxLength={MAINTENANCE_TEXT_MAX} className="text-start" data-testid="maintenance-text-en" />
          <Description>{t("maintenance.textHint")}</Description>
        </TextField>
        <DateTimeField
          label={t("maintenance.untilLabel")}
          value={draft.until}
          onChange={(v) => set("until", v)}
          maxDays={MAINTENANCE_MAX_DAYS}
          emptyText={t("maintenance.untilNone")}
          isDisabled={pending}
          testId="maintenance-until"
        />
        {problems.includes("text") ? <p role="alert" className="text-sm text-(--danger-text)">{t("maintenance.needText")}</p> : null}
        {problems.includes("until_past") ? <p role="alert" className="text-sm text-(--danger-text)">{t("maintenance.untilPast")}</p> : null}
        {problems.includes("until_far") ? <p role="alert" className="text-sm text-(--danger-text)">{t("maintenance.untilFar", {days: MAINTENANCE_MAX_DAYS})}</p> : null}
        {error ? <p role="alert" className="text-sm text-(--danger-text)" data-testid="maintenance-error">{errorText(error)}</p> : null}
        {saved ? <p role="status" className="text-sm" data-testid="maintenance-saved">{t("maintenance.saved")}</p> : null}
        <div className="flex justify-end gap-2">
          {state === "ended" && !dirty ? (
            <Button variant="secondary" isDisabled={pending} onPress={() => set("until", null)} data-testid="maintenance-reuse">
              {t("maintenance.reuse")}
            </Button>
          ) : null}
          <PrimaryButton isPending={pending} isDisabled={!dirty || problems.length > 0} onPress={() => void save()} data-testid="maintenance-save">
            {t("maintenance.save")}
          </PrimaryButton>
        </div>
      </NodeCard>
      <NodeCard title={t("maintenance.preview")} description={t("maintenance.previewText")} testId="maintenance-preview">
        <Banner locale="fa" text={draft.textFa} />
        <Banner locale="en" text={draft.textEn || draft.textFa} />
      </NodeCard>
    </div>
  );
}

function Banner({locale, text}: {locale: "fa" | "en"; text: string}) {
  const t = useTranslations("p7");
  return (
    <div className="bg-warning/10 border-warning/40 flex flex-col gap-1 rounded-(--radius-box) border p-3 text-sm" lang={locale} dir={locale === "fa" ? "rtl" : "ltr"} data-testid={`maintenance-banner-${locale}`}>
      <span className="flex items-start gap-2">
        <Icon name="warning" className="mt-0.5 size-4 shrink-0" />
        <bdi dir="auto" className="[overflow-wrap:anywhere]">{text || t("maintenance.noText")}</bdi>
      </span>
      <span className="text-muted text-xs">{t("maintenance.fixed")}</span>
    </div>
  );
}
