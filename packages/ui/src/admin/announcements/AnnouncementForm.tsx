"use client";

import {
  ANNOUNCEMENT_START_MAX_DAYS,
  useAnnouncementReach,
  useCreateAnnouncement,
  useUpdateAnnouncement,
  type AdminAnnouncement,
} from "@ctrlz/api-client/admin/hooks/announcements.ts";
import {usePlans} from "@ctrlz/api-client/admin/hooks/plans.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Description, Input, Label, Switch, TextArea, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {stripInvisible} from "../../forms/invisible.ts";
import {DateTimeField} from "../shared/DateTimeField.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {FormDialog} from "../shared/FormDialog.tsx";
import {
  announcementBody,
  announcementProblems,
  BODY_MAX,
  draftOfAnnouncement,
  emptyAnnouncement,
  previewOf,
  reachReady,
  startedLocks,
  TITLE_MAX,
  type AnnouncementDraft,
  type Audience,
  type Severity,
} from "./announcementParts.ts";

// p7-admin-ops 8.1: the form of an announcement, with the preview in both languages and the reach. After the start only the texts and the end change, so the other
// fields are off for a live one (the API refuses them too: `announcement_started`). Times are the instant the picker holds, shown in Asia/Tehran in the page's calendar.

const AUDIENCES = ["all", "plan", "tenant"] as const;
const SEVERITIES = ["info", "warning"] as const;

export function AnnouncementForm({announcement, onClose}: {announcement: AdminAnnouncement | null; onClose: () => void}) {
  const t = useTranslations("p7");
  const create = useCreateAnnouncement();
  const update = useUpdateAnnouncement();
  const plans = usePlans();
  const initial = announcement ? draftOfAnnouncement(announcement) : emptyAnnouncement();
  const [draft, setDraft] = useState<AnnouncementDraft>(initial);
  const started = startedLocks(announcement?.state ?? null);
  const [now] = useState(() => new Date());
  const problems = announcementProblems(draft, now, started);
  const set = <K extends keyof AnnouncementDraft>(key: K, value: AnnouncementDraft[K]) => setDraft((d) => ({...d, [key]: value}));
  const dirty = JSON.stringify({...draft, startsAt: draft.startsAt?.getTime(), endsAt: draft.endsAt?.getTime()}) !== JSON.stringify({...initial, startsAt: initial.startsAt?.getTime(), endsAt: initial.endsAt?.getTime()});

  return (
    <FormDialog
      onClose={onClose}
      title={t(announcement ? "announcements.form.editTitle" : "announcements.form.createTitle")}
      confirmLabel={t("announcements.form.save")}
      testId="announcement-save"
      isDirty={dirty}
      isDisabled={problems.length > 0 || (announcement !== null && !dirty)}
      run={() => (announcement ? update.mutateAsync({id: announcement.id, ...announcementBody(draft, new Date())}) : create.mutateAsync(announcementBody(draft, new Date())))}
    >
      {started ? <p className="text-muted text-sm" data-testid="announcement-started-note">{t("announcements.form.started")}</p> : null}
      <div className="grid gap-3 sm:grid-cols-2">
        <FieldSelect
          name="audience"
          label={t("announcements.form.audience")}
          value={draft.audience}
          isDisabled={started}
          onChange={(next) => set("audience", next as Audience)}
          options={AUDIENCES.map((id) => ({id, label: t(`announcements.audience.${id}`), textValue: t(`announcements.audience.${id}`)}))}
        />
        <FieldSelect
          name="severity"
          label={t("announcements.form.severity")}
          value={draft.severity}
          isDisabled={started}
          onChange={(next) => set("severity", next as Severity)}
          options={SEVERITIES.map((id) => ({id, label: t(`announcements.severity.${id}`), textValue: t(`announcements.severity.${id}`)}))}
        />
      </div>
      {draft.audience === "plan" ? (
        <FieldSelect
          name="plan_id"
          label={t("announcements.form.plan")}
          placeholder={t("announcements.form.planPlaceholder")}
          value={draft.planId || null}
          isDisabled={started}
          onChange={(next) => set("planId", next)}
          options={(plans.data?.items ?? []).map((p) => ({id: p.id, label: <bdi dir="auto">{p.name}</bdi>, textValue: p.name}))}
        />
      ) : null}
      {draft.audience === "tenant" ? (
        <TextField variant="secondary" fullWidth name="tenant_id" value={draft.tenantId} isDisabled={started} onChange={(v) => set("tenantId", stripInvisible(v).trim().slice(0, 36))}>
          <Label>{t("announcements.form.tenant")}</Label>
          <Input dir="ltr" autoComplete="off" className="text-start" data-testid="announcement-tenant" />
          <Description>{t("announcements.form.tenantHint")}</Description>
        </TextField>
      ) : null}
      <Switch isSelected={draft.banner} isDisabled={started} onChange={(on) => set("banner", on)} data-testid="announcement-banner">
        <Switch.Content className="text-sm">
          <Switch.Control>
            <Switch.Thumb />
          </Switch.Control>
          {t("announcements.form.banner")}
        </Switch.Content>
      </Switch>
      <div className="grid gap-3 sm:grid-cols-2">
        <TextField variant="secondary" fullWidth name="title" value={draft.title} isRequired onChange={(v) => set("title", v.slice(0, TITLE_MAX))}>
          <Label>{t("announcements.form.title")}</Label>
          <Input autoComplete="off" maxLength={TITLE_MAX} data-testid="announcement-title" />
        </TextField>
        <TextField variant="secondary" fullWidth name="title_en" value={draft.titleEn} onChange={(v) => set("titleEn", v.slice(0, TITLE_MAX))}>
          <Label>{t("announcements.form.titleEn")}</Label>
          <Input dir="ltr" autoComplete="off" maxLength={TITLE_MAX} className="text-start" data-testid="announcement-title-en" />
        </TextField>
        <TextField variant="secondary" fullWidth name="body" value={draft.body} isRequired onChange={(v) => set("body", v.slice(0, BODY_MAX))}>
          <Label>{t("announcements.form.body")}</Label>
          <TextArea rows={4} maxLength={BODY_MAX} data-testid="announcement-body" />
          <Description>{t("announcements.form.bodyHint")}</Description>
        </TextField>
        <TextField variant="secondary" fullWidth name="body_en" value={draft.bodyEn} onChange={(v) => set("bodyEn", v.slice(0, BODY_MAX))}>
          <Label>{t("announcements.form.bodyEn")}</Label>
          <TextArea dir="ltr" rows={4} maxLength={BODY_MAX} className="text-start" data-testid="announcement-body-en" />
          <Description>{t("announcements.form.bodyEnHint")}</Description>
        </TextField>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <DateTimeField
          label={t("announcements.form.starts")}
          value={draft.startsAt}
          onChange={(v) => set("startsAt", v)}
          maxDays={ANNOUNCEMENT_START_MAX_DAYS}
          emptyText={t("announcements.form.startsNow")}
          isDisabled={started}
          testId="announcement-starts"
        />
        <DateTimeField
          label={t("announcements.form.ends")}
          value={draft.endsAt}
          onChange={(v) => set("endsAt", v)}
          maxDays={ANNOUNCEMENT_START_MAX_DAYS * 2}
          emptyText={t("announcements.form.endsNever")}
          testId="announcement-ends"
        />
      </div>
      {problems.includes("start_far") ? <p role="alert" className="text-sm text-(--danger-text)">{t("announcements.form.startFar")}</p> : null}
      {problems.includes("end_before_start") ? <p role="alert" className="text-sm text-(--danger-text)">{t("announcements.form.endBefore")}</p> : null}
      <Reach draft={draft} />
      <div className="grid gap-3 sm:grid-cols-2" data-testid="announcement-preview">
        <Preview draft={draft} locale="fa" />
        <Preview draft={draft} locale="en" />
      </div>
    </FormDialog>
  );
}

function Reach({draft}: {draft: AnnouncementDraft}) {
  const t = useTranslations("p7");
  const ready = reachReady(draft);
  const reach = useAnnouncementReach(draft.audience, draft.planId, draft.tenantId, ready);
  return (
    <p className="text-muted text-sm" aria-live="polite" data-testid="announcement-reach">
      {!ready ? t("announcements.form.reachWaiting") : reach.data ? t("announcements.form.reach", {count: reach.data.tenants}) : reach.error ? t("announcements.form.reachFailed") : t("announcements.form.reachLoading")}
    </p>
  );
}

function Preview({draft, locale}: {draft: AnnouncementDraft; locale: "fa" | "en"}) {
  const t = useTranslations("p7");
  const text = previewOf(draft, locale);
  return (
    <section className="bg-default/40 flex flex-col gap-1 rounded-(--radius-box) p-3" lang={locale} dir={locale === "fa" ? "rtl" : "ltr"} data-testid={`announcement-preview-${locale}`}>
      <span className="text-muted flex items-center gap-1 text-xs">
        <Icon name={draft.severity === "warning" ? "warning" : "info"} className="size-3.5" />
        {t(`announcements.preview.${locale}`)}
      </span>
      <strong className="text-sm [overflow-wrap:anywhere]">{text.title || t("announcements.preview.noTitle")}</strong>
      <p className="text-sm [overflow-wrap:anywhere] whitespace-pre-line">{text.body}</p>
    </section>
  );
}
