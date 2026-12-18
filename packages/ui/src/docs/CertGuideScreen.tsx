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

import {PageHeader} from "../shell/PageHeader.tsx";

export const CERT_SYSTEMS = ["windows", "android", "ios", "macos", "linux", "firefox"] as const;
export type CertSystem = (typeof CERT_SYSTEMS)[number];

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
                </section>
                <section aria-labelledby={`cert-${id}-remove`} className="flex flex-col gap-1">
                  <h2 id={`cert-${id}-remove`} className="text-foreground text-sm font-medium">
                    {t("certGuide.removeTitle")}
                  </h2>
                  <p className="text-muted text-sm">{t(`certGuide.os.${id}.remove`)}</p>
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
