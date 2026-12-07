import {getTranslations} from "next-intl/server";

import {UpdatesPage} from "@ctrlz/ui/admin/updates/UpdatesPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("ops");
  return {title: t("pages.updates.title")};
}

export default function Page() {
  return <UpdatesPage />;
}
