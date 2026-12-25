// Which drawing a service gets, from the two lists of the logo table. Pure, and importing nothing but types: the table itself is large and
// reaches a page only through logoStore.ts.
export type LogoTables = {
  /** icon slug -> the `d` of its one path on a 24 grid. */
  LOGO_PATHS: ReadonlyMap<string, string>;
  /** service id -> icon slug, the reviewed table of logos/services.json. */
  SERVICE_LOGOS: ReadonlyMap<string, string>;
};

/**
 * The path of a service's logo, or undefined for the letter. The catalogue's own `logo_ref` comes first, since an admin may have chosen it,
 * then the reviewed table by the service's id. A service is never matched to an icon by its name: another company may own that name.
 */
export function findLogo(tables: LogoTables, service: string, logoRef: string | null | undefined): string | undefined {
  const chosen = logoRef ? tables.LOGO_PATHS.get(logoRef) : undefined;
  if (chosen) return chosen;
  const icon = tables.SERVICE_LOGOS.get(service);
  return icon === undefined ? undefined : tables.LOGO_PATHS.get(icon);
}
