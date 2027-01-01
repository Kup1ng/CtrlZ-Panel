import {getTranslations} from "next-intl/server";

import {XrayReleasesPage} from "@ctrlz/ui/admin/xray/XrayReleasesPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("nodes");
  return {title: t("pages.xray.title")};
}

export default function Page() {
  return <XrayReleasesPage />;
}
