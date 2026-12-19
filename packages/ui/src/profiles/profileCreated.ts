"use client";

import {toast} from "@heroui/react";
import type {ProfileCreated} from "@ctrlz/api-client/hooks/profiles.ts";
import {useRouter} from "@ctrlz/i18n/navigation.ts";
import {useTranslations} from "next-intl";
import {useCallback} from "react";

import {leaveDialogEntry} from "../dialog/useUrlDialog.ts";
import {markNewProfile} from "./newProfile.ts";
import {profileHref} from "./profileRoutes.ts";

// What follows a profile that has been made (Add, Import, Duplicate): it is marked as new for the list (T-136), a toast says so, and
// when some destinations in it are not available yet and act as Bypass (`flagged`, spec p2 4.2, 9.2) a second toast says that.
// The new profile then opens on its Filters tab, the first thing to set up (`useOpenCreated`); a profile made by a background job opens
// from a toast action instead, because the person may be anywhere by then (FollowedJob).

export function useAnnounceFlagged() {
  const t = useTranslations("profiles");
  return useCallback((flagged: number) => {
    if (flagged > 0) toast.warning(t("dialogs.flagged", {count: flagged}));
  }, [t]);
}

export function useAnnounceCreated() {
  const flagged = useAnnounceFlagged();
  return useCallback(
    (created: ProfileCreated, message: string) => {
      markNewProfile(created.profile.id);
      toast.success(message);
      flagged(created.flagged);
    },
    [flagged],
  );
}

/**
 * Opens a profile that was just made, on its Filters tab. The entry that held the dialog is dropped first (`leaveDialogEntry`), so Back from
 * the new profile goes to the list at once and does not open the dialog again, and the dialog's own close() never runs a second Back (PF-r1-5).
 */
export function useOpenCreated() {
  const router = useRouter();
  return useCallback(
    (id: string) => {
      leaveDialogEntry("profileDialog", () => router.push(profileHref(id, "filters")));
    },
    [router],
  );
}
