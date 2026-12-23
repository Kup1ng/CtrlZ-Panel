"use client";

import {useSyncExternalStore} from "react";

import {findLogo} from "./logoLookup.ts";
import {logoTables, subscribeLogos} from "./logoStore.ts";
import {monogramLetter} from "./monogram.ts";

export type ServiceLogoProps = {
  /** The service's id (its slug), which the reviewed table of logos/services.json is keyed by. */
  service: string;
  /** The service's `logo_ref`: an icon slug the catalogue or an admin chose, else empty or absent. */
  logo: string | null | undefined;
  name: string;
  className?: string;
};

// The radius comes from the .service-logo row of radius.table.ts (D16: a size-9 tile is a
// control, so 0.4 of its height). The number lives there and nowhere else.
const TILE = "service-logo inline-flex size-9 shrink-0 items-center justify-center overflow-hidden bg-default text-foreground";

/**
 * The tile: the drawing when there is one, else the first letter. Both fill the same box, so the letter that stands there while the table loads
 * gives way to the drawing with nothing around it moving. Decorative in both forms: the name stands beside it in every use.
 *
 * Inline, not an <img> or a CSS mask over a file (spec p6-catalog 8.8, finding 13): it takes the text colour, so it reads in light and dark, the
 * CSP allows images from 'self' only, and a file under public/ would need its own line in each app's proxy matcher. The tile is neutral on
 * purpose: no colour is derived from the name, since hue is not decoration here (DESIGN.md).
 */
export function LogoTile({path, name, className}: {path: string | undefined; name: string; className?: string}) {
  const classes = className ? `${TILE} ${className}` : TILE;
  if (path) {
    return (
      <span className={classes} aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="currentColor" className="size-full p-1.5" focusable="false">
          <path d={path} />
        </svg>
      </span>
    );
  }
  return (
    <span className={`${classes} text-sm font-medium`} aria-hidden="true">
      {monogramLetter(name)}
    </span>
  );
}

// The server never loads the table, so it and the browser's first render agree on the letter.
const none = () => null;

/** A service's logo, or the first letter of its name when the reviewed table has no icon for it. */
export function ServiceLogo({service, logo, name, className}: ServiceLogoProps) {
  const tables = useSyncExternalStore(subscribeLogos, logoTables, none);
  return <LogoTile path={tables ? findLogo(tables, service, logo) : undefined} name={name} className={className} />;
}
