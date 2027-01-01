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
  // Decided here, in the segment, so the child never starts a load for a page that is not there. The answer is 200 all the same: the session gate of
  // the shell draws a skeleton on the server and the page is read only after hydration, where the not-found boundary shows the screen (spec 8.7).
  if (!hasDocsPage("guide", locale, id)) notFound();
  return <DocsPage set="guide" locale={locale} id={id} />;
}
