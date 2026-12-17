import {catalogKeys} from "@ctrlz/api-client/hooks/profileKeys.ts";
import {QueryClient, QueryClientProvider} from "@tanstack/react-query";
import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import enProfiles from "../../../i18n/messages/en/profiles.json";
import faProfiles from "../../../i18n/messages/fa/profiles.json";
import {CatalogDeliveryNotice} from "./CatalogDeliveryNotice.tsx";

// D99 (p2-profiles 9.3): the Filters, 3rd Party and Services pages warn for `false` only, and the template line of the Add dialog shows until a list
// has said a catalogue is current. A page that warned on "not heard yet" would show a healthy tenant a warning after its cache entry was collected.

const render = (lang: "en" | "fa", kind: "filters" | "services" | "template", published: boolean | undefined) => {
  const qc = new QueryClient();
  if (published !== undefined) qc.setQueryData(catalogKeys.published, published);
  return renderToString(
    <QueryClientProvider client={qc}>
      <NextIntlClientProvider locale={lang} messages={{profiles: lang === "en" ? enProfiles : faProfiles}}>
        <CatalogDeliveryNotice kind={kind} />
      </NextIntlClientProvider>
    </QueryClientProvider>,
  );
};

describe.each(["en", "fa"] as const)("CatalogDeliveryNotice (%s)", (lang) => {
  it.each(["filters", "services"] as const)("%s: shown for false, absent for true and for a flag not heard yet", (kind) => {
    expect(render(lang, kind, false)).toContain('data-testid="catalog-delivery-notice"');
    expect(render(lang, kind, true)).not.toContain("catalog-delivery-notice");
    expect(render(lang, kind, undefined)).not.toContain("catalog-delivery-notice");
  });

  it("template: shown until a list says a catalogue is current", () => {
    expect(render(lang, "template", false)).toContain("catalog-delivery-notice");
    expect(render(lang, "template", undefined)).toContain("catalog-delivery-notice");
    expect(render(lang, "template", true)).not.toContain("catalog-delivery-notice");
  });
});
