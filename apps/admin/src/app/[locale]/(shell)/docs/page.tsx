import {DocsIndex} from "@ctrlz/docs/DocsIndex.tsx";
import {PageHeader} from "@ctrlz/ui/shell/PageHeader.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("docs");
  return {title: t("techTitle")};
}

// The index of the technical documents (p7 11.1). The sidebar entry that leads here belongs to the admin navigation of P7's pages.
export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const [{locale}, t] = await Promise.all([params, getTranslations("docs")]);
  return (
    <div data-screen="docs">
      <PageHeader icon="help" title={t("techTitle")} subtitle={t("sets.tech")} helpKey="docs" />
      <DocsIndex set="tech" locale={locale} />
    </div>
  );
}
