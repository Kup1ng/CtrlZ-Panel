import {getTranslations} from "next-intl/server";

import {LocationsPage} from "@ctrlz/ui/admin/xray/LocationsPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("nodes");
  return {title: t("pages.locations.title")};
}

export default function Page() {
  return <LocationsPage />;
}
