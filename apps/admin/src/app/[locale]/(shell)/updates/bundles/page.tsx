import {getTranslations} from "next-intl/server";

import {BundlesPage} from "@ctrlz/ui/admin/updates/BundlesPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("ops");
  return {title: t("pages.bundles.title")};
}

export default function Page() {
  return <BundlesPage />;
}
