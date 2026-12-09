import {CertGuideScreen} from "@ctrlz/ui/docs/CertGuideScreen.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("rules");
  return {title: t("certGuide.title")};
}

export default function Page() {
  return <CertGuideScreen />;
}
