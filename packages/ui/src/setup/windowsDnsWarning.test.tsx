import type {ResolverView} from "@ctrlz/api-client/hooks/setup.ts";
import {resolverViewFixture} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {NextIntlClientProvider} from "next-intl";
import {renderToStaticMarkup} from "react-dom/server";
import {describe, expect, it} from "vitest";

import enSetup from "../../../i18n/messages/en/setup.json";
import faSetup from "../../../i18n/messages/fa/setup.json";
import {WindowsDnsWarning} from "./WindowsDnsWarning.tsx";

// The warning names the address family the setup does not change. That ConfigureFlow draws it for Windows is configure.spec.ts.

const render = (lang: "en" | "fa", view: ResolverView) =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={lang} messages={{setup: lang === "en" ? enSetup : faSetup}}>
      <WindowsDnsWarning view={view} />
    </NextIntlClientProvider>,
  );

const pair = (dns1: string, dns2: string): ResolverView => ({...resolverViewFixture(), legacy: {dns1, dns2}});

describe.each(["en", "fa"] as const)("the Windows DNS warning (%s)", (lang) => {
  const messages = (lang === "en" ? enSetup : faSetup).configure.windowsOtherDns;

  // Catches: the warning gone, or worded for IPv4 whatever the pair is.
  it.each([
    ["an IPv4 pair", pair("203.0.113.53", "203.0.113.54"), "ipv6", "IPv6"],
    ["an IPv6 pair", pair("2001:db8::53", "2001:db8::54"), "ipv4", "IPv4"],
  ] as const)("with %s says the other family stays in use", (_, view, left, family) => {
    const html = render(lang, view);
    expect(html).toContain(`data-left="${left}"`);
    expect(html).toContain(messages[left].title);
    expect(messages[left].title).toContain(family);
    expect(html).toContain(messages[left].text);
  });

  it("says nothing when the two addresses cover both families, or when the view has none", () => {
    expect(render(lang, pair("203.0.113.53", "2001:db8::54"))).toBe("");
    expect(render(lang, {...resolverViewFixture(), legacy: undefined})).toBe("");
  });
});
