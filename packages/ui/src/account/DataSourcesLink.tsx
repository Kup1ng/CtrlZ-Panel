"use client";

import {Link} from "@ctrlz/i18n/navigation.ts";
import {buttonVariants} from "@heroui/react";
import {useTranslations} from "next-intl";

import {AccountSection, SettingRow} from "./AccountSection.tsx";

// p6-catalog 16.3: the account page's way to the data sources page. It sits before the section of Clear Analytics and Delete Account, which stay the
// last rows of the page, so nothing here is one tap from a mistake.

export function DataSourcesLink() {
  const t = useTranslations("account");
  return (
    <AccountSection id="about" title={t("sections.about")}>
      <SettingRow
        id="data-sources"
        label={t("dataSources.link.title")}
        description={t("dataSources.link.text")}
        control={
          <Link href="/preferences/account/data-sources" className={buttonVariants({variant: "secondary", size: "sm"})} data-testid="data-sources-link">
            {t("dataSources.link.open")}
          </Link>
        }
      />
    </AccountSection>
  );
}
