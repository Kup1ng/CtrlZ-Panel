"use client";

import {acmeQueryOptions, usePutAcme} from "@ctrlz/api-client/admin/hooks/ops.ts";
import type {AcmeSettings, AcmeSettingsPut} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {toast} from "@heroui/react";

import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";

// p6-ops 10.2: the ACME settings are written from two places, the settings dialog and the switch of a host's card, by one rule.

/** The part of the settings that every control writes, as one string: two admins' views of it differ when this does. */
const settingsKey = (s: AcmeSettings): string => [s.enabled, s.ca, s.auto_panel, s.auto_admin].join("|");

/** One write of the settings: the whole object with one change, checked against the server first. */
export function useAcmeWrite(settings: AcmeSettings) {
  const put = usePutAcme();
  const errorText = useErrorText();
  const {write, pending} = useCheckedWrite();
  const body = (over: Partial<AcmeSettingsPut>): AcmeSettingsPut => ({enabled: settings.enabled, ca: settings.ca, auto_panel: settings.auto_panel, auto_admin: settings.auto_admin, ...over});
  async function change(over: Partial<AcmeSettingsPut>, done?: string): Promise<boolean> {
    try {
      const written = await write({options: acmeQueryOptions(), pick: settingsKey, seen: settingsKey(settings), same: (a, b) => a === b}, () => put.mutateAsync(body(over)));
      if (written && done) toast.success(done);
      return written;
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
      return false;
    }
  }
  return {change, pending};
}
