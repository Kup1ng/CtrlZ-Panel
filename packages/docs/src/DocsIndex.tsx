import {Icon} from "@ctrlz/icons/Icon.tsx";
import {ListRow, RowList} from "@ctrlz/ui/data/ListRow.tsx";
import {getTranslations} from "next-intl/server";

import {PAGE_META, PAGES} from "./generated/meta.generated.ts";
import {navigation, pageHref, type DocSet} from "./manifest.ts";

// The pages of a set as rows, section by section, for the index page of an app (`/docs`). The rows of the panel's own guides (profiles,
// endpoints, the certificate, the API) stay where they are in ui/docs/DocsScreen; this adds what the manifest lists. A set with no page
// draws nothing.

export async function DocsIndex({set, locale}: {set: DocSet; locale: string}) {
  const sections = navigation(PAGES, set);
  if (sections.length === 0) return null;
  const t = await getTranslations("docs");
  return (
    <div className="flex w-full max-w-3xl flex-col gap-8 pb-8" data-docs-index={set}>
      {sections.map(({section, pages}) => (
        <section key={section} aria-labelledby={`docs-index-${section}`} className="flex flex-col gap-2">
          <h2 id={`docs-index-${section}`} className="text-muted text-xs font-medium">
            {t(`sections.${section}` as "sections.concepts")}
          </h2>
          <RowList aria-label={t(`sections.${section}` as "sections.concepts")}>
            {pages.map((page) => (
              <ListRow key={page.id} icon={<Icon name="help" className="size-5" />} title={PAGE_META[`${locale}/${set}/${page.id}`]?.title ?? page.id} href={pageHref(page)} />
            ))}
          </RowList>
        </section>
      ))}
    </div>
  );
}
