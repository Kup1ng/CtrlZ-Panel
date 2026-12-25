import {DocsIndex} from "@ctrlz/docs/DocsIndex.tsx";
import {DocsScreen} from "@ctrlz/ui/docs/DocsScreen.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("api");
  return {title: t("docsPage.title")};
}

// The pages of the panel's own guides (DocsScreen), then the written guide of the manifest (p7 11.1), which draws nothing until a page exists.
export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  return (
    <>
      <DocsScreen />
      <DocsIndex set="guide" locale={locale} />
    </>
  );
}
