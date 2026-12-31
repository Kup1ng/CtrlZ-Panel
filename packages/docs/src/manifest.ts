// The list of documentation pages (p7 11.1). `content/manifest.json` is the one file that says which pages exist; a page is
// `content/<locale>/<set>/<id>.mdx`, with the same ids in both languages. This module is plain TypeScript with no import, so the generator,
// the checks and the app all run the same code (Node strips the types).

export const LOCALES = ["fa", "en"] as const;
export type DocLocale = (typeof LOCALES)[number];

/** `guide` is shown in the panel (the guide and the concepts), `tech` in the admin app. */
/** The page id of the search entries of /docs/api. It is no page of the manifest. */
export const RESERVED_ID = "api";

export const SETS = ["guide", "tech"] as const;
export type DocSet = (typeof SETS)[number];

/**
 * The sections of each set, in the order the navigation shows them (p7 11.1). The concepts are a section of the guide, since a page is
 * either `guide` or `tech`. A new section is a line here and a text in `messages/<locale>/docs.json`; the test of the sections keeps both.
 */
export const SECTIONS = {
  guide: ["getting-started", "set-up-a-device", "filters-and-services", "rules", "endpoints-and-clients", "analytics", "account-and-security", "problems", "concepts"],
  tech: ["servers-and-ports", "install", "root-ceremony", "nodes", "domain-and-certificates", "sms", "backup-and-restore", "upgrade-and-rollback", "key-rotation", "compromise", "growth"],
} as const satisfies Record<DocSet, readonly string[]>;

export type ManifestPage = {
  id: string;
  set: DocSet;
  section: string;
  /** A platform page of the guide: the id of a setup file (packages/ui/src/setup/content). */
  platform?: string;
  order: number;
};

export const ID_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/** What a manifest file must be, as a list of problems (empty when it is right). Nothing is repaired: a wrong file fails the build. */
export function parseManifest(value: unknown): {pages: ManifestPage[]; problems: string[]} {
  const problems: string[] = [];
  const pages: ManifestPage[] = [];
  if (!Array.isArray(value)) return {pages, problems: ["the manifest must be a JSON array of pages"]};
  const seen = new Set<string>();
  value.forEach((raw: unknown, index) => {
    const where = `manifest[${index}]`;
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      problems.push(`${where}: a page must be an object`);
      return;
    }
    const entry = raw as Record<string, unknown>;
    const known = new Set(["id", "set", "section", "platform", "order"]);
    for (const key of Object.keys(entry)) if (!known.has(key)) problems.push(`${where}: unknown field "${key}"`);
    const {id, set, section, platform, order} = entry;
    let ok = true;
    if (typeof id !== "string" || !ID_PATTERN.test(id)) {
      problems.push(`${where}: id must be lower-case words joined by hyphens`);
      ok = false;
    }
    // `api` is the id of the search entries of the API reference (p7 11.5), which hitHref sends to /docs/api; a page of that id would take their place.
    if (id === RESERVED_ID) {
      problems.push(`${where}: id "${RESERVED_ID}" is reserved for the API reference`);
      ok = false;
    }
    if (typeof set !== "string" || !(SETS as readonly string[]).includes(set)) {
      problems.push(`${where}: set must be one of ${SETS.join(", ")}`);
      ok = false;
    } else if (!(SECTIONS[set as DocSet] as readonly string[]).includes(section as string)) {
      problems.push(`${where}: section "${String(section)}" is not a section of ${set} (${SECTIONS[set as DocSet].join(", ")})`);
      ok = false;
    }
    if (platform !== undefined && (typeof platform !== "string" || !ID_PATTERN.test(platform) || set !== "guide")) {
      problems.push(`${where}: platform must be a setup file id, and only a guide page has one`);
      ok = false;
    }
    if (typeof order !== "number" || !Number.isInteger(order) || order < 0) {
      problems.push(`${where}: order must be a whole number from 0`);
      ok = false;
    }
    if (!ok) return;
    const key = `${set as string}/${id as string}`;
    if (seen.has(key)) {
      problems.push(`${where}: ${key} is listed twice`);
      return;
    }
    seen.add(key);
    pages.push({id: id as string, set: set as DocSet, section: section as string, ...(platform === undefined ? {} : {platform: platform as string}), order: order as number});
  });
  return {pages, problems};
}

/** The pages of one set in the order of the navigation: section by section, then `order`, then id. */
export function pagesOfSet(pages: readonly ManifestPage[], set: DocSet): ManifestPage[] {
  const sections: readonly string[] = SECTIONS[set];
  return pages
    .filter((p) => p.set === set)
    .sort((a, b) => sections.indexOf(a.section) - sections.indexOf(b.section) || a.order - b.order || a.id.localeCompare(b.id));
}

export type NavSection = {section: string; pages: ManifestPage[]};

/** The sections of a set that have a page, in order. A section with no page is not shown. */
export function navigation(pages: readonly ManifestPage[], set: DocSet): NavSection[] {
  const out: NavSection[] = [];
  for (const page of pagesOfSet(pages, set)) {
    const last = out[out.length - 1];
    if (last && last.section === page.section) last.pages.push(page);
    else out.push({section: page.section, pages: [page]});
  }
  return out;
}

/** The address of a page without the locale: the route of the shell that shows it. */
export const pageHref = (page: Pick<ManifestPage, "set" | "id">): string => `/docs/${page.set}/${page.id}`;
