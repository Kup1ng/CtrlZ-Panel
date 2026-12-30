"use client";

import {useFreeDns} from "@ctrlz/api-client/hooks/freeDns.ts";
import {useTranslations} from "next-intl";

// Plan T-557 (D55), as D82 changes it: free DNS has its own pair of addresses (`FREE_IP`, shared contract 5.2b), so a device that types the addresses of an
// Endpoint from a network no link has claimed gets no answer; it never falls to free DNS. The two notices of the Endpoint page that said so (the
// IPv6 pair and the add-address reminder) went with the manual add: a network joins by the Endpoint's link, and the IPs page says where to open it.

/**
 * What Plain DNS devices get once Legacy DNS is off for an Endpoint (T-223): the Endpoint's addresses answer nobody, and free DNS is the separate pair.
 * Nothing while the switch is not known.
 */
export function FreeDnsLegacyOff({className}: {className?: string}) {
  const t = useTranslations("endpoints");
  const free = useFreeDns();
  if (free.enabled === null) return null;
  return (
    <p className={className ?? "text-muted text-xs"} data-testid="legacy-off-free-dns">
      {free.enabled ? t("freeDns.legacyOff.on") : t("freeDns.legacyOff.off")}
    </p>
  );
}
