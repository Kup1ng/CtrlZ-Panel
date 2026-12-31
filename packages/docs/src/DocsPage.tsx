import {isLocale, type Locale} from "@ctrlz/i18n/locale.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {PageHeader} from "@ctrlz/ui/shell/PageHeader.tsx";
import {getTranslations} from "next-intl/server";
import {notFound} from "next/navigation";

import {DocsSearch} from "./components/DocsSearch.tsx";
import {Prose} from "./components/Prose.tsx";
import {ValuesScope} from "./components/Values.tsx";
import {PAGE_META, PAGES} from "./generated/meta.generated.ts";
import {PAGE_LOADERS} from "./generated/pages.generated.ts";
import {navigation, pageHref, type DocSet} from "./manifest.ts";

// One page of the documentation inside the shell of an app (p7 11.1, 11.2): the header, the search box, the navigation of the set, the
// contents of the page and the page itself. Both apps call it, the panel for `guide` and the admin app for `tech`. An unknown id, or a
// language the page has no file for, is the not-found page of the shell (FE 8.7). Nothing here calls an API: the page is a build file.
//
// Not static: the CSP carries a nonce that is made for each request (FE 15), so the app renders on request, and `generateStaticParams`
// would only prerender what the nonce makes dynamic again. The page is still a compiled file and the server holds no state for it.

/** The title of a page in a language, for the metadata of the route. */
export function docsTitle(set: DocSet, locale: string, id: string): string | undefined {
  return PAGE_META[`${locale}/${set}/${id}`]?.title;
}

/**
 * Whether a page of the set exists in the language. The route calls this itself and answers `notFound()` from the page segment, as the other
 * routes of the shell do (profiles/[id]). The status of that answer is still 200 (run 48984476500): the session gate of the shell draws a skeleton on
 * the server, so the page is not read until hydration, and the not-found screen comes from client recovery (spec 8.7). DocsPage checks again, so a
 * caller that forgets still gets the not-found screen.
 */
export function hasDocsPage(set: DocSet, locale: string, id: string): boolean {
  if (!isLocale(locale)) return false;
  return PAGE_META[`${locale}/${set}/${id}`] !== undefined && typeof PAGE_LOADERS[set][locale as Locale][id] === "function";
}

export async function DocsPage({set, locale, id}: {set: DocSet; locale: string; id: string}) {
  if (!hasDocsPage(set, locale, id)) notFound();
  const meta = PAGE_META[`${locale}/${set}/${id}`]!;
  const load = (PAGE_LOADERS[set][locale as Locale] as Record<string, (typeof PAGE_LOADERS)["guide"]["fa"][string]>)[id]!;
  const [{default: Content}, t] = await Promise.all([load(), getTranslations("docs")]);
  const sections = navigation(PAGES, set);
  const contents = meta.headings.filter((h) => h.id !== null && h.depth >= 2 && h.depth <= 3);

  return (
    <div data-screen="docs-page" data-docs-set={set} data-docs-page={id}>
      <PageHeader icon="help" title={meta.title} subtitle={t(`sets.${set}`)} helpKey="docs" />
      <div className="flex w-full max-w-6xl flex-col gap-6 pb-8">
        <DocsSearch set={set} />
        <div className="grid gap-8 md:grid-cols-[14rem_minmax(0,1fr)]">
          <nav aria-label={t("nav.label")} className="flex flex-col gap-4 text-sm" data-docs-nav>
            {sections.map(({section, pages}) => (
              <div key={section} className="flex flex-col gap-1">
                <h2 className="text-muted text-xs font-medium">{t(`sections.${section}` as "sections.concepts")}</h2>
                <ul className="flex flex-col">
                  {pages.map((page) => (
                    <li key={page.id}>
                      <Link
                        href={pageHref(page)}
                        aria-current={page.id === id ? "page" : undefined}
                        className={`flex min-h-9 items-center rounded-(--radius-box) px-2 ${page.id === id ? "bg-default font-medium" : "hover:bg-default"}`}
                      >
                        {PAGE_META[`${locale}/${set}/${page.id}`]?.title ?? page.id}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>
          <article className="min-w-0">
            {contents.length >= 3 ? (
              <nav aria-label={t("nav.onThisPage")} className="bg-surface mb-4 flex max-w-3xl flex-col gap-1 rounded-(--radius-box) p-3 text-sm" data-docs-contents>
                <h2 className="text-muted text-xs font-medium">{t("nav.onThisPage")}</h2>
                <ul className="flex flex-col">
                  {contents.map((h) => (
                    <li key={h.id} className={h.depth === 3 ? "ps-4" : undefined}>
                      <a href={`#${h.id}`} className="inline-flex min-h-8 items-center underline underline-offset-2">
                        {h.text}
                      </a>
                    </li>
                  ))}
                </ul>
              </nav>
            ) : null}
            <ValuesScope>
              <Prose>
                <Content />
              </Prose>
            </ValuesScope>
          </article>
        </div>
      </div>
    </div>
  );
}
