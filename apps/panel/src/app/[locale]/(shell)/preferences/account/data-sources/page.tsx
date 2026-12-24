import {DataSourcesScreen} from "@ctrlz/ui/account/DataSourcesScreen.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("account");
  return {title: t("dataSources.title")};
}

// p6-catalog 16.3. A client component like the account page it is linked from: the list comes from the browser through the api-client.
export default function Page() {
  return <DataSourcesScreen />;
}
