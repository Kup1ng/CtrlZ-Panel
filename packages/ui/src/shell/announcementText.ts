import {isAnnouncementLive, type Announcement} from "@ctrlz/api-client/hooks/announcements.ts";

import type {BellEntry} from "./useBellData.ts";

// p7-admin-ops 8.1: an announcement is written in Persian, with an optional English title and body. English shows the English text where
// there is one and the Persian text otherwise; Persian always shows the Persian text. The texts are plain, in whichever words the admin
// wrote, so the caller renders them as text with `dir="auto"`.

type Texts = Pick<BellEntry, "title" | "titleEn" | "body" | "bodyEn">;

/** The title the person reads, or `undefined` for an announcement made before titles existed (the caller then names the kind). */
export function announcementTitle(entry: Pick<Texts, "title" | "titleEn">, locale: string): string | undefined {
  if (locale === "en" && entry.titleEn) return entry.titleEn;
  return entry.title || undefined;
}

export function announcementBody(entry: Pick<Texts, "body" | "bodyEn">, locale: string): string | undefined {
  if (locale === "en" && entry.bodyEn) return entry.bodyEn;
  return entry.body;
}

type Windowed = Pick<Announcement, "banner" | "read" | "starts_at" | "ends_at">;

/**
 * The announcements that are a banner now, newest first (FE 8.8 item 3): unread, inside their window, and made a banner by the admin. A row with no
 * `banner` value predates the flag and was always a banner. The others stay in the bell only.
 */
export function bannerAnnouncements<T extends Windowed>(items: readonly T[], now: Date): T[] {
  return items
    .filter((a) => a.banner !== false && !a.read && isAnnouncementLive(a, now))
    .sort((a, b) => Date.parse(b.starts_at) - Date.parse(a.starts_at));
}

/** A warning announcement is a warning banner; the others are the calm notice. The words carry the difference too, so colour is never alone. */
export function announcementBannerStatus(a: Pick<Announcement, "severity">): "warning" | "accent" {
  return a.severity === "warning" ? "warning" : "accent";
}
