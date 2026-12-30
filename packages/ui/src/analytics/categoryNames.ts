// The traffic categories of SC 9.5: 0 Uncategorized, 1 to 20 the native filter categories, 101 to 112 the service categories. The API sends
// the number only, so the names are the page's own messages (`categoryName.<id>`), the same words the filters and the service categories use.

export const CATEGORY_IDS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112] as const;
export type CategoryId = (typeof CATEGORY_IDS)[number];

const KNOWN = new Set<number>(CATEGORY_IDS);

/** The message key of a category's name, or null for an id the page does not know (a later catalog may add one). */
export function categoryNameKey(id: number): `categoryName.${CategoryId}` | null {
  return KNOWN.has(id) ? (`categoryName.${id as CategoryId}` as const) : null;
}
