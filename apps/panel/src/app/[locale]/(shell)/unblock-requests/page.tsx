import {UnblockRequestsScreen} from "@ctrlz/ui/unblock/UnblockRequestsScreen.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("rules");
  return {title: t("unblock.title")};
}

export default function Page() {
  return <UnblockRequestsScreen />;
}
