"use client";

// /docs/certificate (P4b 14.2, T-459): how to install the root certificate of the block page, for each system, and how to remove it. Each
// says which apps ignore a certificate the user installs, so a person does not take a blocked page that stays as it is for a fault of ours.
// The texts are in `rules.certGuide`, in both languages; a step is a message of its own (`s1`, `s2`, ...), so a language may say a thing in
// more or fewer steps than the other. Nothing here leaves the origin: the files are downloaded from the panel's own routes.

import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {buttonVariants, Tabs} from "@heroui/react";
import {useMessages, useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../data/Tech.tsx";
import {PageHeader} from "../shell/PageHeader.tsx";

export const CERT_SYSTEMS = ["windows", "android", "ios", "macos", "linux", "firefox"] as const;
export type CertSystem = (typeof CERT_SYSTEMS)[number];

// The commands a system needs beside its steps. They are the same in every language, and they stand in left-to-right blocks of their own: inside
// a Persian sentence the direction of the text would reorder their flags. The steps name them by their order.
//
// Chrome and Chromium on Linux read an NSS database of the user. Since version 146 a new one is made under .local/share, and an older one at
// .pki/nssdb stays in use, so the command takes that one when it is there. `-a` reads the text form, the file named here.
// No step and no command puts the root into Linux's system store: command line tools read that one, and curl there takes forged leaves that no
// name constraint covers (p4b-proxy 10.3). Only the removal text names it, for a root that is already there.
//
// An entry of the same name goes first: a new root (another block_root_key, or another account) has another subject, NSS keeps one subject
// under a name, and the root being replaced must not stay trusted. With no old entry the delete fails quietly.
const NSS_DB = 'D="$HOME/.pki/nssdb"; [ -d "$D" ] || D="$HOME/.local/share/pki/nssdb"; certutil -d "sql:$D"';
export const CERT_COMMANDS: Partial<Record<CertSystem, {steps: readonly string[]; remove: readonly string[]}>> = {
  linux: {
    steps: ["sudo apt install libnss3-tools", "sudo dnf install nss-tools", `${NSS_DB} -D -n ctrlz-block 2>/dev/null; certutil -d "sql:$D" -A -a -t C,, -n ctrlz-block -i ctrlz-block-root.pem`],
    remove: [`${NSS_DB} -D -n ctrlz-block`],
  },
};

function Commands({id, commands}: {id: string; commands: readonly string[]}) {
  return (
    <ul className="flex flex-col gap-1.5" data-testid={id}>
      {commands.map((command) => (
        <li key={command}>
          <Tech className="bg-default block max-w-full select-all rounded-(--radius-box) px-2 py-1.5 text-xs [overflow-wrap:anywhere]">{command}</Tech>
        </li>
      ))}
    </ul>
  );
}

export function CertGuideScreen() {
  const t = useTranslations("rules");
  // The steps are a branch of the messages, not one message, so they are read as the tree they are.
  const guide = (useMessages() as unknown as {rules: {certGuide: {os: Record<string, {steps: Record<string, string>}>}}}).rules.certGuide.os;
  const [system, setSystem] = useState<CertSystem>("windows");
  return (
    <div data-screen="cert-guide">
      <PageHeader icon="shield" title={t("certGuide.title")} subtitle={t("certGuide.subtitle")} />
      <div className="flex w-full max-w-3xl flex-col gap-4 pb-8">
        <p className="text-muted text-sm">{t("certGuide.intro")}</p>
        <Tabs selectedKey={system} onSelectionChange={(key) => setSystem(key as CertSystem)} className="w-full">
          <Tabs.ListContainer className="overflow-x-auto">
            <Tabs.List aria-label={t("certGuide.tabsLabel")}>
              {CERT_SYSTEMS.map((id) => (
                <Tabs.Tab key={id} id={id} data-testid={`cert-guide-tab-${id}`}>
                  {t(`certGuide.os.${id}.name`)}
                  <Tabs.Indicator />
                </Tabs.Tab>
              ))}
            </Tabs.List>
          </Tabs.ListContainer>
          {CERT_SYSTEMS.map((id) => {
            const steps = Object.entries(guide[id]?.steps ?? {});
            return (
              <Tabs.Panel key={id} id={id} className="flex flex-col gap-5 pt-6" data-testid={`cert-guide-panel-${id}`}>
                <section aria-labelledby={`cert-${id}-steps`} className="flex flex-col gap-2">
                  <h2 id={`cert-${id}-steps`} className="text-foreground text-sm font-medium">
                    {t("certGuide.stepsTitle")}
                  </h2>
                  <ol className="flex list-decimal flex-col gap-1.5 ps-5 text-sm">
                    {steps.map(([key, text]) => (
                      <li key={key}>{text}</li>
                    ))}
                  </ol>
                  {CERT_COMMANDS[id] ? <Commands id={`cert-guide-commands-${id}`} commands={CERT_COMMANDS[id].steps} /> : null}
                </section>
                <section aria-labelledby={`cert-${id}-remove`} className="flex flex-col gap-1">
                  <h2 id={`cert-${id}-remove`} className="text-foreground text-sm font-medium">
                    {t("certGuide.removeTitle")}
                  </h2>
                  <p className="text-muted text-sm">{t(`certGuide.os.${id}.remove`)}</p>
                  {CERT_COMMANDS[id] ? <Commands id={`cert-guide-remove-commands-${id}`} commands={CERT_COMMANDS[id].remove} /> : null}
                </section>
                <section aria-labelledby={`cert-${id}-ignore`} className="flex flex-col gap-1">
                  <h2 id={`cert-${id}-ignore`} className="text-foreground text-sm font-medium">
                    {t("certGuide.ignoreTitle")}
                  </h2>
                  <p className="text-muted text-sm" data-testid={`cert-guide-ignore-${id}`}>
                    {t(`certGuide.os.${id}.ignore`)}
                  </p>
                </section>
              </Tabs.Panel>
            );
          })}
        </Tabs>
        <Link href="/profiles" className={buttonVariants({variant: "secondary", size: "sm"}) + " self-start"}>
          <Icon name="profiles" className="size-4" />
          {t("certGuide.backToOptions")}
        </Link>
      </div>
    </div>
  );
}
