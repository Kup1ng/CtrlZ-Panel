import {DocsPage, docsTitle, hasDocsPage} from "@ctrlz/docs/DocsPage.tsx";
import {notFound} from "next/navigation";

// A page of the guide (p7 11.1). The text is a build file of `content/<locale>/guide/<id>.mdx`; an id that is not in the manifest is the not-found
// page of the shell.
export async function generateMetadata({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  return {title: docsTitle("guide", locale, id)};
}

export default async function Page({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  // Decided here, in the segment, and not in the child: the status of the answer is 404 only when the route itself throws.
  if (!hasDocsPage("guide", locale, id)) notFound();
  return <DocsPage set="guide" locale={locale} id={id} />;
}
