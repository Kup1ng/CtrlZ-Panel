# World map shapes: Natural Earth 1:110m (P5 A4)

**Outcome: allowed.**

Written for P5 package A4 on 2026-12-03. Read from the installed npm packages in `node_modules`, not from a website.

## What was read

| What | Version | Licence | Where it is used |
|---|---|---|---|
| `world-atlas` (npm) | 2.0.2 | ISC (`license` in `package.json`, `LICENSE`: Michael Bostock, 2013-2019) | dev dependency of `packages/ui`; its file `countries-110m.json` is the only data read |
| `topojson-client` (npm) | 3.1.0 | ISC | dev dependency of `packages/ui`; turns the topology into shapes and dissolves the three shapes below |
| Natural Earth admin-0 countries, 1:110m, version 4.1.0 | 4.1.0 (as the README of `world-atlas` states) | Public domain (Natural Earth's terms of use) | the shapes themselves |

The README of `world-atlas` says its files are a redistribution of Natural Earth's vector data, 1:110m small scale for `countries-110m.json`, quantised and not projected. The public-domain status is Natural Earth's own statement, which the owner's task and the spec (p5-analytics 8.5) give; the Natural Earth website was not opened for this note.

## How it ships

`packages/ui/scripts/gen-world-map.mjs` reads `countries-110m.json` once, on a developer's machine, applies the Equal Earth projection (a closed formula, written out in the script) and writes `packages/ui/src/map/world.json`: one path per ISO 3166-1 alpha-2 code, in integer units on a 4000-wide drawing. `node packages/ui/scripts/gen-world-map.mjs --check` fails when the committed file is not what the script makes. Neither npm package is imported by the application: the page imports the JSON, and nothing is fetched at run time (fixed rule 9).

## What the file does and does not hold

- 174 codes, all in `packages/i18n/src/countries.ts`. The 110m file has no shape for small states and territories (Singapore, Malta, Monaco and many others), so a country with traffic and no shape appears in the list beside the map and not on it.
- Three shapes of the 110m file carry no ISO code. They are drawn as part of the country that ISO 3166-1 counts them in: Kosovo with Serbia (RS), Northern Cyprus with Cyprus (CY), Somaliland with Somalia (SO). The product has no code for them to be asked about.
- The names of countries are not in the file: the page names each one with `Intl.DisplayNames` in the active language.
- Borders shown are those of Natural Earth's de facto boundaries at 1:110m. The product shows no border claim of its own.

## Conditions

1. Keep this note with the file. A new `world-atlas` version, another scale (50m) or another projection is a new run of this note.
2. The third-party notices file of the release (P8) lists `world-atlas` and `topojson-client` (ISC) with the other build-time packages. Neither is shipped to a visitor.
