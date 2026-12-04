import {DomainTestScreen} from "@ctrlz/ui/analytics/domaintest/DomainTestScreen.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("shell");
  return {title: t("nav.domainTest")};
}

export default function Page() {
  return <DomainTestScreen />;
}
