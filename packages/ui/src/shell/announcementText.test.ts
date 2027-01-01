import {describe, expect, it} from "vitest";

import {announcementFixture} from "@ctrlz/api-client/testing/fixtures.ts";

import {announcementBannerStatus, announcementBody, announcementTitle, bannerAnnouncements} from "./announcementText.ts";
import {bellModel} from "./useBellData.ts";

const NOW = new Date("2026-12-10T12:00:00Z");

describe("the texts of an announcement (p7-admin-ops 8.1)", () => {
  const both = {title: "تعمیر شبانه", titleEn: "Night work", body: "امشب", bodyEn: "Tonight"};

  it("shows the English title and body in English, and the Persian ones in Persian", () => {
    expect(announcementTitle(both, "en")).toBe("Night work");
    expect(announcementBody(both, "en")).toBe("Tonight");
    expect(announcementTitle(both, "fa")).toBe("تعمیر شبانه");
    expect(announcementBody(both, "fa")).toBe("امشب");
  });

  it("falls back to the Persian text in English when there is no English one, field by field", () => {
    expect(announcementTitle({title: "تعمیر", titleEn: undefined}, "en")).toBe("تعمیر");
    expect(announcementBody({body: "امشب", bodyEn: undefined}, "en")).toBe("امشب");
    // An empty English title is no English title.
    expect(announcementTitle({title: "تعمیر", titleEn: ""}, "en")).toBe("تعمیر");
  });

  it("gives no title to an announcement made before titles existed, so the caller names the kind", () => {
    expect(announcementTitle({title: undefined, titleEn: undefined}, "fa")).toBeUndefined();
    expect(announcementTitle({title: undefined, titleEn: undefined}, "en")).toBeUndefined();
  });
});

describe("the announcement in the bell", () => {
  it("carries every member of the announcement", () => {
    const a = announcementFixture({
      id: "00000000-0000-4000-8000-0000000000e1",
      title: "تعمیر",
      title_en: "Work",
      body: "امشب",
      body_en: "Tonight",
      severity: "warning",
      banner: false,
      starts_at: "2026-12-10T08:00:00Z",
      ends_at: "2026-12-11T08:00:00Z",
      read: true,
    });
    const [entry] = bellModel({items: [], securityItems: []}, [a]).entries;
    expect(entry).toMatchObject({
      key: `a:${a.id}`,
      source: "announcement",
      id: a.id,
      title: "تعمیر",
      titleEn: "Work",
      body: "امشب",
      bodyEn: "Tonight",
      severity: "warning",
      banner: false,
      createdAt: "2026-12-10T08:00:00Z",
      endsAt: "2026-12-11T08:00:00Z",
      read: true,
      security: false,
      markable: true,
    });
  });

  it("reads an announcement with no severity as info and one with no banner flag as a banner", () => {
    const [entry] = bellModel({items: [], securityItems: []}, [announcementFixture()]).entries;
    expect(entry!.severity).toBe("info");
    expect(entry!.banner).toBe(true);
    expect(entry!.title).toBeUndefined();
    expect(entry!.endsAt).toBeUndefined();
  });
});

describe("the announcements that are banners", () => {
  const live = (over: Parameters<typeof announcementFixture>[0]) => announcementFixture({starts_at: "2026-12-10T08:00:00Z", ...over});

  it("takes the unread ones inside their window that the admin made a banner of, newest first", () => {
    const older = live({id: "o", starts_at: "2026-12-09T08:00:00Z"});
    const newer = live({id: "n", starts_at: "2026-12-10T09:00:00Z"});
    const noBanner = live({id: "nb", banner: false});
    const read = live({id: "r", read: true});
    const future = live({id: "f", starts_at: "2026-12-11T08:00:00Z"});
    const ended = live({id: "e", ends_at: "2026-12-10T11:00:00Z"});
    const old = live({id: "old"});
    delete old.banner;
    expect(bannerAnnouncements([older, noBanner, read, future, ended, newer, old], NOW).map((a) => a.id)).toEqual(["n", "old", "o"]);
  });

  it("does not reorder or change the list it was given", () => {
    const items = [live({id: "a", starts_at: "2026-12-09T08:00:00Z"}), live({id: "b", starts_at: "2026-12-10T09:00:00Z"})];
    bannerAnnouncements(items, NOW);
    expect(items.map((a) => a.id)).toEqual(["a", "b"]);
  });

  it("is a warning banner for a warning announcement and the calm notice for the rest", () => {
    expect(announcementBannerStatus({severity: "warning"})).toBe("warning");
    expect(announcementBannerStatus({severity: "info"})).toBe("accent");
    expect(announcementBannerStatus({})).toBe("accent");
  });
});
