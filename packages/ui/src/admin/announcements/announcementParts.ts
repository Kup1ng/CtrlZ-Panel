import {ANNOUNCEMENT_START_MAX_DAYS, MAINTENANCE_MAX_DAYS, type AdminAnnouncement, type AnnouncementWrite, type MaintenanceRequest, type MaintenanceSettings} from "@ctrlz/api-client/admin/hooks/announcements.ts";

import {cleanProse} from "../../forms/invisible.ts";

// p7-admin-ops 8.1 and 8.3 as functions: the draft of an announcement and of the maintenance banner, what stops a save, and the body of the write. The API is the judge;
// the page holds its fields to the same bounds so a refusal is rarely the first the admin hears of one.

export const TITLE_MAX = 120;
export const BODY_MAX = 2000;
export const MAINTENANCE_TEXT_MAX = 300;
const DAY_MS = 86_400_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type Audience = "all" | "plan" | "tenant";
export type Severity = "info" | "warning";

export type AnnouncementDraft = {
  audience: Audience;
  planId: string;
  tenantId: string;
  severity: Severity;
  banner: boolean;
  title: string;
  titleEn: string;
  body: string;
  bodyEn: string;
  /** `null` is "now". */
  startsAt: Date | null;
  endsAt: Date | null;
};

export const emptyAnnouncement = (): AnnouncementDraft => ({
  audience: "all",
  planId: "",
  tenantId: "",
  severity: "info",
  banner: false,
  title: "",
  titleEn: "",
  body: "",
  bodyEn: "",
  startsAt: null,
  endsAt: null,
});

export function draftOfAnnouncement(a: AdminAnnouncement): AnnouncementDraft {
  return {
    audience: a.audience,
    planId: a.plan_id ?? "",
    tenantId: a.tenant_id ?? "",
    severity: a.severity,
    banner: a.banner,
    title: a.title ?? "",
    titleEn: a.title_en ?? "",
    body: a.body,
    bodyEn: a.body_en ?? "",
    startsAt: new Date(a.starts_at),
    endsAt: a.ends_at ? new Date(a.ends_at) : null,
  };
}

/** What a page of the list offers: a scheduled or live announcement is edited and cancelled; an ended or cancelled one is history. */
export const canEditAnnouncement = (state: AdminAnnouncement["state"]) => state === "scheduled" || state === "live";

/** After the start only the texts and the end change (`announcement_started`, 8.1). */
export const startedLocks = (state: AdminAnnouncement["state"] | null): boolean => state === "live";

export type AnnouncementProblem = "title" | "body" | "plan" | "tenant" | "start_far" | "end_before_start";

/** The first thing that stops a save, in the order the form reads; `null` when it can be sent. `now` is a parameter so a test holds the clock. */
export function announcementProblems(draft: AnnouncementDraft, now: Date, started = false): AnnouncementProblem[] {
  const out: AnnouncementProblem[] = [];
  if (cleanProse(draft.title) === "" || [...cleanProse(draft.title)].length > TITLE_MAX) out.push("title");
  if (cleanProse(draft.body) === "" || [...cleanProse(draft.body)].length > BODY_MAX) out.push("body");
  if (draft.audience === "plan" && draft.planId === "") out.push("plan");
  if (draft.audience === "tenant" && !UUID.test(draft.tenantId)) out.push("tenant");
  if (!started && draft.startsAt && draft.startsAt.getTime() > now.getTime() + ANNOUNCEMENT_START_MAX_DAYS * DAY_MS) out.push("start_far");
  const start = draft.startsAt ?? now;
  if (draft.endsAt && draft.endsAt.getTime() <= (started ? now.getTime() : start.getTime())) out.push("end_before_start");
  return out;
}

export function announcementBody(draft: AnnouncementDraft, now: Date): AnnouncementWrite {
  // An English text is sent only when something is in it (the schema refuses an empty one).
  const titleEn = cleanProse(draft.titleEn);
  const bodyEn = cleanProse(draft.bodyEn);
  return {
    audience: draft.audience,
    ...(draft.audience === "plan" ? {plan_id: draft.planId} : {}),
    ...(draft.audience === "tenant" ? {tenant_id: draft.tenantId} : {}),
    severity: draft.severity,
    banner: draft.banner,
    title: cleanProse(draft.title),
    ...(titleEn ? {title_en: titleEn} : {}),
    body: cleanProse(draft.body),
    ...(bodyEn ? {body_en: bodyEn} : {}),
    starts_at: (draft.startsAt ?? now).toISOString(),
    ...(draft.endsAt ? {ends_at: draft.endsAt.toISOString()} : {}),
  };
}

/** The preview in one language: English falls back to the Persian text when its own is empty, as the bell does (8.1). */
export function previewOf(draft: Pick<AnnouncementDraft, "title" | "titleEn" | "body" | "bodyEn">, locale: "fa" | "en"): {title: string; body: string} {
  if (locale === "fa") return {title: draft.title, body: draft.body};
  return {title: draft.titleEn.trim() !== "" ? draft.titleEn : draft.title, body: draft.bodyEn.trim() !== "" ? draft.bodyEn : draft.body};
}

/** Where the reach is asked: a count needs a complete audience. */
export function reachReady(draft: Pick<AnnouncementDraft, "audience" | "planId" | "tenantId">): boolean {
  if (draft.audience === "plan") return draft.planId !== "";
  if (draft.audience === "tenant") return UUID.test(draft.tenantId);
  return true;
}

// ---- the maintenance banner (8.3) ----------------------------------------------------------------------------------------------------------

export type MaintenanceDraft = {analytics: boolean; textFa: string; textEn: string; until: Date | null};

export const draftOfMaintenance = (m: MaintenanceSettings): MaintenanceDraft => ({analytics: m.analytics, textFa: m.text_fa ?? "", textEn: m.text_en ?? "", until: m.until ? new Date(m.until) : null});

export type MaintenanceProblem = "text" | "until_past" | "until_far";

export function maintenanceProblems(draft: MaintenanceDraft, now: Date): MaintenanceProblem[] {
  const out: MaintenanceProblem[] = [];
  if (draft.analytics && cleanProse(draft.textFa) === "" && cleanProse(draft.textEn) === "") out.push("text");
  if (draft.analytics && draft.until && draft.until.getTime() <= now.getTime()) out.push("until_past");
  if (draft.until && draft.until.getTime() > now.getTime() + MAINTENANCE_MAX_DAYS * DAY_MS) out.push("until_far");
  return out;
}

export function maintenanceBody(draft: MaintenanceDraft): MaintenanceRequest {
  const fa = cleanProse(draft.textFa);
  const en = cleanProse(draft.textEn);
  return {analytics: draft.analytics, ...(fa ? {text_fa: fa} : {}), ...(en ? {text_en: en} : {}), ...(draft.until ? {until: draft.until.toISOString()} : {})};
}

export type MaintenanceState = "off" | "on" | "ended";

/** `ended`: the switch was left on and `until` has passed, so the server reads it as off (`active` false) and the page offers the texts again. */
export function maintenanceState(m: Pick<MaintenanceSettings, "analytics" | "active">): MaintenanceState {
  if (m.active) return "on";
  return m.analytics ? "ended" : "off";
}
