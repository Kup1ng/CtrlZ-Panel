import {resolverViewFixture} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {NextIntlClientProvider} from "next-intl";
import {renderToStaticMarkup} from "react-dom/server";
import {describe, expect, it} from "vitest";

import enCommon from "../../../i18n/messages/en/common.json";
import enSetup from "../../../i18n/messages/en/setup.json";
import faCommon from "../../../i18n/messages/fa/common.json";
import faSetup from "../../../i18n/messages/fa/setup.json";
import enLinux from "./content/en/linux.json";
import faLinux from "./content/fa/linux.json";
import {LinuxScriptSetup} from "./LinuxScriptSetup.tsx";

// The first drawing of the Linux script's Automatic Setup (p6-ops 9.9, T-367), before anything is pressed. What the presses do is
// configure.spec.ts.

const render = (lang: "en" | "fa", privateRoot: boolean) =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={lang} messages={lang === "en" ? {common: enCommon, setup: enSetup} : {common: faCommon, setup: faSetup}}>
      <LinuxScriptSetup text={(lang === "en" ? enLinux : faLinux).script} view={resolverViewFixture({private_root: privateRoot})} endpointId="endpoint" />
    </NextIntlClientProvider>,
  );

describe.each(["en", "fa"] as const)("LinuxScriptSetup (%s)", (lang) => {
  const words = (lang === "en" ? enLinux : faLinux).script;

  // Catches: the code, or the block that fetches it, drawn without being asked for. There is no query client here, so a generator block
  // would also throw.
  it("draws the DoT commands and a button for the code, and no code", () => {
    const html = render(lang, false);
    expect(html).toContain(">sudo sh ctrlz-linux.sh install</bdi>");
    expect(html).toContain(">sudo sh ctrlz-linux.sh status</bdi>");
    expect(html).toContain(">sudo sh ctrlz-linux.sh uninstall</bdi>");
    expect(html).toContain(words.code.show);
    expect(html).toContain(words.code.secretDot);
    expect(html).not.toContain(words.code.secretDoh);
    expect(html).not.toContain("data-one-time-secret");
    expect(html).not.toContain(words.changes.trustCa.text);
  });

  // Catches: a panel on its private certificate left with no way to get the script (`curl` and `wget` refuse it), the link gone to another
  // origin or opening the file in the tab instead of saving it under the name the hash line reads.
  it.each([false, true])("offers the script to the browser too, and says when to use it (private root %s)", (privateRoot) => {
    const html = render(lang, privateRoot);
    const anchors = html.match(/<a [^>]*>/g) ?? [];
    expect(anchors).toHaveLength(1);
    expect(anchors[0]).toContain('href="/ctrlz-linux.sh"');
    expect(anchors[0]).toContain('download="ctrlz-linux.sh"');
    expect(html).toContain(words.download.link);
    expect(html).toContain(words.download.certificate);
  });

  it("adds --trust-ca and its change for a private root", () => {
    const html = render(lang, true);
    expect(html).toContain(">sudo sh ctrlz-linux.sh install --trust-ca</bdi>");
    expect(html).toContain(words.changes.trustCa.text);
  });
});
