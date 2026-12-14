import {getTranslations} from "next-intl/server";

import {CertificatesPage} from "@ctrlz/ui/admin/certificates/CertificatesPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("ops");
  return {title: t("pages.certificates.title")};
}

export default function Page() {
  return <CertificatesPage />;
}
