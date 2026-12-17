import {logoPath, monogramLetter} from "./monogram.ts";

export type ServiceLogoProps = {
  /** The service's `logo_ref`: the Simple Icons slug when the logo manifest has it, else empty or absent. Not the service slug. */
  logo: string | null | undefined;
  name: string;
  className?: string;
};

// The radius comes from the .service-logo row of radius.table.ts (D16: a size-9 tile is a
// control, so 0.4 of its height). The number lives there and nowhere else.
const TILE = "service-logo inline-flex size-9 shrink-0 items-center justify-center overflow-hidden bg-default text-foreground";

/**
 * A service's logo drawn inline in the text colour (so it follows the theme and dark mode, spec p6-catalog 8.8, finding 13), or a
 * monogram tile when the service has none. Inline, not an <img> or a CSS mask over a file: the CSP allows images from 'self' only, and a
 * file under public/ would need its own line in each app's proxy matcher. The path comes from a table made from our own files.
 * The tile is neutral on purpose: no colour is derived from the name, since hue is not decoration here (DESIGN.md).
 */
export function ServiceLogo({logo, name, className}: ServiceLogoProps) {
  const d = logoPath(logo);
  const classes = className ? `${TILE} ${className}` : TILE;
  if (d) {
    // The name is next to the logo in every use, so the drawing is decorative.
    return (
      <span className={classes} aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="currentColor" className="size-full p-1.5" focusable="false">
          <path d={d} />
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
