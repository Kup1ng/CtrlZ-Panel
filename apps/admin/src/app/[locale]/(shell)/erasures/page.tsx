import {getTranslations} from "next-intl/server";

import {ErasuresPage} from "@ctrlz/ui/admin/erasures/ErasuresPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("p7");
  return {title: t("erasures.title")};
}

// A client component: the data comes from the browser through the generated client, and the shell's gate has already asked `/me`.
export default function Page() {
  return <ErasuresPage />;
}
