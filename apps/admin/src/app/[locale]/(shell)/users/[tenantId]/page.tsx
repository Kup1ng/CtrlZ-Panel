import {getTranslations} from "next-intl/server";

import {TenantPage} from "@ctrlz/ui/admin/tenants/TenantPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("p7");
  return {title: t("tenant.title")};
}

export default async function Page({params}: {params: Promise<{tenantId: string}>}) {
  const {tenantId} = await params;
  return <TenantPage id={tenantId} />;
}
