import {getTranslations} from "next-intl/server";

import {CatalogPage} from "@ctrlz/ui/admin/catalog/CatalogPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("catalog");
  return {title: t("pages.catalog.title")};
}

export default function Page() {
  return <CatalogPage />;
}
