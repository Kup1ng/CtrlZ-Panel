import {DocsPage, docsTitle} from "@ctrlz/docs/DocsPage.tsx";

// A technical document (p7 11.1), for the person who runs the servers. The same shell as the guide, with the `tech` set.
export async function generateMetadata({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  return {title: docsTitle("tech", locale, id)};
}

export default async function Page({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  return <DocsPage set="tech" locale={locale} id={id} />;
}
