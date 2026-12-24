"use client";

import type {ResolverView} from "@ctrlz/api-client/hooks/setup.ts";
import {Alert} from "@heroui/react";
import {useTranslations} from "next-intl";

// The automatic setups of Windows (the commands of Windows 11, the two addresses of Windows 10) set the DNS of one address family, the one
// of the two addresses. The DNS servers the network hands out for the other family stay in use beside them, unencrypted and outside the
// Endpoint, and nothing on the screen would show it. So the warning stands above the text to copy. It never tells the person to turn a
// family off without saying what that costs.

export function WindowsDnsWarning({view}: {view: ResolverView}) {
  const t = useTranslations("setup");
  const dns1 = view.legacy?.dns1;
  const dns2 = view.legacy?.dns2;
  if (!dns1 || !dns2) return null;
  // With one address of each family both lists are replaced, so none is left over.
  if (dns1.includes(":") !== dns2.includes(":")) return null;
  const left = dns1.includes(":") ? "ipv4" : "ipv6";
  return (
    <Alert status="warning" role="note" data-testid="windows-other-dns" data-left={left}>
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{t(`configure.windowsOtherDns.${left}.title`)}</Alert.Title>
        <Alert.Description>{t(`configure.windowsOtherDns.${left}.text`)}</Alert.Description>
      </Alert.Content>
    </Alert>
  );
}
