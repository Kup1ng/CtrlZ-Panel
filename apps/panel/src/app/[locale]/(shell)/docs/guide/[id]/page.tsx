import {DocsPage, docsTitle} from "@ctrlz/docs/DocsPage.tsx";

// A page of the guide (p7 11.1). The text is a build file of `content/<locale>/guide/<id>.mdx`; an id that is not in the manifest is the not-found
// page of the shell.
export async function generateMetadata({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  return {title: docsTitle("guide", locale, id)};
}

export default async function Page({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  return <DocsPage set="guide" locale={locale} id={id} />;
}
