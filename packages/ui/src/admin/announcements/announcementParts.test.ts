import {describe, expect, it} from "vitest";

import {announcementBody, announcementProblems, emptyAnnouncement, maintenanceBody, maintenanceProblems, maintenanceState, previewOf, reachReady, startedLocks} from "./announcementParts.ts";

const NOW = new Date("2026-12-12T10:00:00Z");
const day = (n: number) => new Date(NOW.getTime() + n * 86_400_000);
const valid = () => ({...emptyAnnouncement(), title: "Maintenance", body: "We are updating."});

describe("an announcement draft", () => {
  it("needs a title and a body", () => {
    expect(announcementProblems(emptyAnnouncement(), NOW)).toEqual(["title", "body"]);
    expect(announcementProblems(valid(), NOW)).toEqual([]);
    expect(announcementProblems({...valid(), title: "   "}, NOW)).toEqual(["title"]);
  });

  it("holds the title and the body to their length", () => {
    expect(announcementProblems({...valid(), title: "x".repeat(121)}, NOW)).toEqual(["title"]);
    expect(announcementProblems({...valid(), body: "x".repeat(2001)}, NOW)).toEqual(["body"]);
  });

  it("needs a plan for a plan audience and a tenant id for a tenant audience", () => {
    expect(announcementProblems({...valid(), audience: "plan"}, NOW)).toEqual(["plan"]);
    expect(announcementProblems({...valid(), audience: "tenant", tenantId: "not-an-id"}, NOW)).toEqual(["tenant"]);
    expect(announcementProblems({...valid(), audience: "tenant", tenantId: "00000000-0000-4000-8000-000000000001"}, NOW)).toEqual([]);
  });

  it("starts now to a year ahead, and ends after it starts", () => {
    expect(announcementProblems({...valid(), startsAt: day(365)}, NOW)).toEqual([]);
    expect(announcementProblems({...valid(), startsAt: day(366)}, NOW)).toEqual(["start_far"]);
    expect(announcementProblems({...valid(), startsAt: day(2), endsAt: day(1)}, NOW)).toEqual(["end_before_start"]);
    expect(announcementProblems({...valid(), startsAt: day(1), endsAt: day(2)}, NOW)).toEqual([]);
  });

  it("once started, the end is judged against now and the start is not judged", () => {
    expect(announcementProblems({...valid(), startsAt: day(-3), endsAt: day(1)}, NOW, true)).toEqual([]);
    expect(announcementProblems({...valid(), startsAt: day(-3), endsAt: day(-1)}, NOW, true)).toEqual(["end_before_start"]);
    expect(startedLocks("live")).toBe(true);
    expect(startedLocks("scheduled")).toBe(false);
  });

  it("builds a body with the scope that matches the audience and the English texts only when written", () => {
    const body = announcementBody({...valid(), audience: "plan", planId: "p1", tenantId: "ignored", titleEn: " Notice ", bodyEn: "  "}, NOW);
    expect(body).toMatchObject({audience: "plan", plan_id: "p1", title: "Maintenance", title_en: "Notice", starts_at: NOW.toISOString()});
    expect(body).not.toHaveProperty("tenant_id");
    expect(body).not.toHaveProperty("body_en");
    expect(body).not.toHaveProperty("ends_at");
  });

  it("previews English with the Persian text where English is empty", () => {
    expect(previewOf({title: "ف", titleEn: "", body: "ب", bodyEn: "B"}, "en")).toEqual({title: "ف", body: "B"});
    expect(previewOf({title: "ف", titleEn: "T", body: "ب", bodyEn: ""}, "fa")).toEqual({title: "ف", body: "ب"});
  });

  it("asks the reach only for a complete audience", () => {
    expect(reachReady({audience: "all", planId: "", tenantId: ""})).toBe(true);
    expect(reachReady({audience: "plan", planId: "", tenantId: ""})).toBe(false);
    expect(reachReady({audience: "tenant", planId: "", tenantId: "x"})).toBe(false);
  });
});

describe("the maintenance banner", () => {
  it("needs a text when on, and an end in the future and within 7 days", () => {
    expect(maintenanceProblems({analytics: true, textFa: "", textEn: "", until: null}, NOW)).toEqual(["text"]);
    expect(maintenanceProblems({analytics: true, textFa: "x", textEn: "", until: day(7)}, NOW)).toEqual([]);
    expect(maintenanceProblems({analytics: true, textFa: "x", textEn: "", until: day(8)}, NOW)).toEqual(["until_far"]);
    expect(maintenanceProblems({analytics: true, textFa: "x", textEn: "", until: day(-1)}, NOW)).toEqual(["until_past"]);
  });

  it("asks nothing of an off banner, so the last texts can be kept", () => {
    expect(maintenanceProblems({analytics: false, textFa: "", textEn: "", until: null}, NOW)).toEqual([]);
    expect(maintenanceProblems({analytics: false, textFa: "x", textEn: "", until: day(-1)}, NOW)).toEqual([]);
  });

  it("builds a body with only what is written", () => {
    expect(maintenanceBody({analytics: true, textFa: " x ", textEn: "", until: day(1)})).toEqual({analytics: true, text_fa: "x", until: day(1).toISOString()});
  });

  it("is off, on, or ended (left on past its end)", () => {
    expect(maintenanceState({analytics: false, active: false})).toBe("off");
    expect(maintenanceState({analytics: true, active: true})).toBe("on");
    expect(maintenanceState({analytics: true, active: false})).toBe("ended");
  });
});
