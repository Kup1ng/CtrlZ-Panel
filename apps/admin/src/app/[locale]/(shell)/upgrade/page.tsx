import {getTranslations} from "next-intl/server";

import {UpgradePage} from "@ctrlz/ui/admin/upgrade/UpgradePage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("p7");
  return {title: t("upgrade.title")};
}

// A client component: the data comes from the browser through the generated client, and the shell's gate has already asked `/me`.
export default function Page() {
  return <UpgradePage />;
}
