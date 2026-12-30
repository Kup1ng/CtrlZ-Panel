import {useMutation, useQueryClient} from "@tanstack/react-query";

import {api} from "../client.ts";
import {meKeys} from "./me.ts";

// p7-admin-ops 5.12: the person's side of an administrator's change of their number. The change itself travels in `GET /me`, so that
// every page of every session shows it; the one act is to stop it.

/**
 * `DELETE /account/phone/admin-change`. No reauthentication: stopping the change is the safe direction. `/me` is asked again however it
 * ends, so a change that another session or an admin already stopped (404) leaves the banner too.
 */
export function useCancelAdminPhoneChange() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      await api.DELETE("/account/phone/admin-change");
    },
    onSettled: () => queryClient.invalidateQueries({queryKey: meKeys.all}),
  });
}
