import {getTranslations} from "next-intl/server";

import {TrustPage} from "@ctrlz/ui/admin/updates/TrustPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("ops");
  return {title: t("pages.trust.title")};
}

export default function Page() {
  return <TrustPage />;
}
