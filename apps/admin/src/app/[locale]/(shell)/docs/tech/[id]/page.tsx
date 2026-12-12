import {DocsPage, docsTitle, hasDocsPage} from "@ctrlz/docs/DocsPage.tsx";
import {notFound} from "next/navigation";

// A technical document (p7 11.1), for the person who runs the servers. The same shell as the guide, with the `tech` set.
export async function generateMetadata({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  return {title: docsTitle("tech", locale, id)};
}

export default async function Page({params}: {params: Promise<{locale: string; id: string}>}) {
  const {locale, id} = await params;
  // Decided here, in the segment, and not in the child: the status of the answer is 404 only when the route itself throws.
  if (!hasDocsPage("tech", locale, id)) notFound();
  return <DocsPage set="tech" locale={locale} id={id} />;
}
