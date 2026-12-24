"use client";

// /endpoints/[id]/ips (spec p3 10, 4.6, 5; T-262, T-263, T-267; D82): the Plain DNS addresses of the Endpoint (its claim link, and the addresses the link
// has made, each with its registration time, last activity, auto-delete toggle and Delete) and its Authorized IPs (time, address, city, ISP,
// search, copy, add, batch delete, with the current address and the last one under Require marked and kept). The only dialog in the URL is
// `ipDialog=add`; the claim and proof dialogs went with the manual add.

import {useTranslations} from "next-intl";

import {parseIpDialog} from "../dialog/dialogValues.ts";
import {useUrlDialog} from "../dialog/useUrlDialog.ts";
import {useEndpointFrame} from "./EndpointFrameContext.tsx";
import {AddAuthorizedDialog} from "./ips/AuthorizedDialogs.tsx";
import {AuthorizedSection} from "./ips/AuthorizedSection.tsx";
import {ClaimsSection} from "./ips/ClaimsSection.tsx";
import {DdnsSection} from "./ips/DdnsSection.tsx";

export function EndpointIpsScreen({endpointId}: {endpointId: string}) {
  void endpointId;
  const t = useTranslations("endpoints");
  const {endpoint} = useEndpointFrame();
  const dialog = useUrlDialog("ipDialog");
  const parsed = parseIpDialog(dialog.value);

  return (
    <div data-screen="endpoint-ips" className="flex flex-col gap-8">
      <p className="text-muted text-sm">{t("ips.intro")}</p>
      <ClaimsSection endpoint={endpoint} />
      <AuthorizedSection endpoint={endpoint} onAdd={() => dialog.open("add")} />
      {endpoint.authorize_ddns ? <DdnsSection endpoint={endpoint} /> : null}

      {parsed?.kind === "add" ? <AddAuthorizedDialog endpointId={endpoint.id} onClose={dialog.close} /> : null}
    </div>
  );
}
