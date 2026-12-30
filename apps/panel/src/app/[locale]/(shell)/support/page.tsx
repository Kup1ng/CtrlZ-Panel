import {SupportPage} from "@ctrlz/ui/support/SupportPage.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("account");
  return {title: t("support.title")};
}

export default function Page() {
  return <SupportPage />;
}
