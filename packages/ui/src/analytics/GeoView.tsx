"use client";

import {Flag} from "@ctrlz/icons/Flag.tsx";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";
import {useMemo, useState, type KeyboardEvent} from "react";

import world from "../map/world.json";
import {mapLevel, type GeoRow} from "./model.ts";

// The Geography card of the Statistics page (spec p5-analytics 8.5): our own SVG map of the world, and the list of the same countries beside it.
// `map/world.json` holds one path per ISO country, made once by scripts/gen-world-map.mjs, so nothing is fetched and no library draws it.
//
// Reading it without sight or a pointer: a country with traffic is a button on the map, named by Intl.DisplayNames in the active language, and the
// list holds every country with traffic, including those too small for the 110m map. The list is the full answer; the map is the picture of it.

type World = {viewBox: string; width: number; height: number; paths: Record<string, string>};
const WORLD = world as World;

/** The ISO codes the map can draw. Tests and the page use it to know which rows have a shape. */
export const MAP_CODES: readonly string[] = Object.keys(WORLD.paths);

/** A code `Intl.DisplayNames` can name. '' (a node with no GeoIP yet) or 'T1' make `of()` throw, and one bad row must not fail the whole card. */
const ISO_CODE = /^[A-Za-z]{2}$/;

/** Fill of a country by level: the accent mixed into the neutral fill, darker for more traffic. */
const levelFill = (level: number): string => `color-mix(in oklab, var(--accent) ${10 + level * 18}%, var(--default))`;

type Common = {
  rows: readonly GeoRow[];
  /** The country the page is refined by, if any. */
  selected?: string | null;
  /** Without it the map and the list only inform. */
  onSelect?: (code: string) => void;
};

export function WorldMap({rows, selected = null, onSelect}: Common) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const [hover, setHover] = useState<string | null>(null);
  const [focus, setFocus] = useState<string | null>(null);

  const byCode = useMemo(() => new Map(rows.map((r) => [r.code.toUpperCase(), r.count] as const)), [rows]);
  const max = useMemo(() => rows.reduce((m, r) => Math.max(m, r.count), 0), [rows]);

  const nameOf = (code: string, count: number) => t("geo.named", {country: format.regionName(code), queries: t("geo.queries", {count})});
  const press = (code: string) => (e: KeyboardEvent<SVGPathElement>) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onSelect?.(code);
    }
  };

  const overlay = (code: string | null, className: string, width: number) =>
    code && WORLD.paths[code] ? (
      <path aria-hidden className={`pointer-events-none ${className}`} d={WORLD.paths[code]} data-overlay={code} fill="none" strokeWidth={width} vectorEffect="non-scaling-stroke" />
    ) : null;

  return (
    <div className="flex flex-col gap-2" data-testid="geo-map">
      <svg aria-label={t("geo.map")} className="h-auto w-full" data-testid="geo-svg" role="group" viewBox={WORLD.viewBox}>
        {Object.entries(WORLD.paths).map(([code, d]) => {
          const count = byCode.get(code) ?? 0;
          if (count <= 0) {
            return <path key={code} aria-hidden className="fill-default stroke-surface" d={d} data-code={code} strokeWidth={0.6} vectorEffect="non-scaling-stroke" />;
          }
          const label = nameOf(code, count);
          return (
            <path
              key={code}
              aria-label={label}
              aria-pressed={onSelect ? selected === code : undefined}
              className="stroke-surface cursor-pointer outline-none"
              d={d}
              data-code={code}
              data-level={mapLevel(count, max)}
              onBlur={() => setFocus(null)}
              onClick={onSelect ? () => onSelect(code) : undefined}
              onFocus={() => setFocus(code)}
              onKeyDown={onSelect ? press(code) : undefined}
              onPointerEnter={() => setHover(code)}
              onPointerLeave={() => setHover(null)}
              role={onSelect ? "button" : "img"}
              strokeWidth={0.6}
              style={{fill: levelFill(mapLevel(count, max)), vectorEffect: "non-scaling-stroke"}}
              tabIndex={0}
            >
              <title>{label}</title>
            </path>
          );
        })}
        {overlay(selected, "stroke-foreground", 2)}
        {hover !== selected ? overlay(hover, "stroke-foreground", 1) : null}
        {overlay(focus, "stroke-[var(--focus)]", 3)}
      </svg>
      <div className="text-muted flex items-center gap-2 text-xs" data-testid="geo-scale">
        <span aria-hidden className="flex overflow-hidden rounded-full">
          {[1, 2, 3, 4, 5].map((level) => (
            <span key={level} className="h-2 w-5" style={{background: levelFill(level)}} />
          ))}
        </span>
        <span>{t("geo.scale")}</span>
      </div>
    </div>
  );
}

export function CountryList({rows, selected = null, onSelect}: Common) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const max = rows.reduce((m, r) => Math.max(m, r.count), 0);

  if (rows.length === 0) {
    return (
      <p className="text-muted py-6 text-center text-sm" data-testid="geo-empty">
        {t("geo.empty")}
      </p>
    );
  }

  return (
    <ol aria-label={t("geo.list")} className="flex flex-col gap-1" data-testid="geo-list">
      {rows.map((row, index) => {
        const code = row.code.toUpperCase();
        const known = ISO_CODE.test(code);
        // A row that is no country (no GeoIP yet) is still counted, but it cannot be named, drawn or used to refine the page.
        const name = known ? format.regionName(code) : t("geo.unknown");
        const drawn = code in WORLD.paths;
        const pick = onSelect && known ? onSelect : undefined;
        const body = (
          <>
            <Flag code={code} />
            <span className="flex min-w-0 flex-1 flex-col gap-1">
              <span className="flex items-baseline justify-between gap-2">
                <span className="truncate text-sm">{name}</span>
                <span className="text-muted text-xs tabular-nums">{t("geo.queries", {count: row.count})}</span>
              </span>
              <span aria-hidden className="bg-default h-1 overflow-hidden rounded-full">
                <span className="bg-accent block h-full rounded-full" style={{width: `${max > 0 ? Math.max(2, (row.count / max) * 100) : 0}%`}} />
              </span>
              {drawn || !known ? null : <span className="text-muted text-xs">{t("geo.noShape")}</span>}
            </span>
          </>
        );
        return (
          <li key={known ? code : `${index}:${code}`} data-code={code}>
            {pick ? (
              <button
                title={t("geo.refine", {country: name})}
                aria-pressed={selected === code}
                className="hover:bg-default/60 aria-pressed:bg-default flex min-h-11 w-full items-center gap-3 rounded-(--radius) px-2 py-1.5 text-start outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
                onClick={() => pick(code)}
                type="button"
              >
                {body}
              </button>
            ) : (
              <div className="flex min-h-11 items-center gap-3 px-2 py-1.5">{body}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/** The map and the list together: the map first, the list beside it from the medium width on, under it on a phone. */
export function GeoView(props: Common) {
  return (
    <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(14rem,20rem)]" data-testid="geo-view">
      <WorldMap {...props} />
      <CountryList {...props} />
    </div>
  );
}
