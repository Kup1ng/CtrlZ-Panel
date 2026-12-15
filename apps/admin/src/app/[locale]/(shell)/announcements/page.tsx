import {getTranslations} from "next-intl/server";

import {AnnouncementsPage} from "@ctrlz/ui/admin/announcements/AnnouncementsPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("p7");
  return {title: t("announcements.title")};
}

// A client component: the data comes from the browser through the generated client, and the shell's gate has already asked `/me`.
export default function Page() {
  return <AnnouncementsPage />;
}
