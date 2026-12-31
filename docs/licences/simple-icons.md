# Simple Icons (T-471)

**Outcome: used for every brand of the catalogue that the set has (owner, Plan.md D167 item 10, question 39 option b, 2026-12-23).** A logo stands beside a service's name so that a person sees which service the name means. The trademark judgement is the owner's. The copyright licence of a drawing is a separate question and is still applied: an entry whose licence is non-commercial, no-derivatives, share-alike or copyleft is refused. A service with no icon shows its first letter.

`simple-icons` 16.38.1 is a pinned devDependency of `packages/icons` (CC0-1.0 for the collection). `packages/icons/logos/services.json` is the reviewed table from service id to icon. `node packages/icons/scripts/logos.mjs` bundles only the icons the table uses (`logos/*.svg`, `logos/manifest.json`, `src/logoTable.generated.ts`, `src/logoCredits.generated.ts` and the two Go copies under `internal/catalog/logos`); `--check` runs in `pnpm --filter @ctrlz/icons build:check`. Nothing is fetched at build or run time beyond the npm package.

As of 2026-12-23 the table gives 355 icons to 364 of the 1,016 services of the base. Of the 355, 352 have no licence entry (drawings of the CC0 collection), one is Apache-2.0 (Apache OpenOffice) and two are `custom` (Broadcom and Webex, whose entry points to the brand's own terms: the trademark judgement above). The data sources page (`/preferences/account/data-sources`) states the trademarks, the CC0 collection and these three lines. It names the Apache licence and says each drawing lost its `<title>`; it does not carry the full Apache-2.0 text.

## Adding a logo

1. Read the icon's `source` (and `guidelines`) in `data/simple-icons.json` of the pinned version and make sure it is the company of the service, against the service's domains. A name is not enough: `axios` is an HTTP library, `vox` a German television channel, `lumen` a PHP framework.
2. Add `["service-id", "icon"]` to `map`. When the icon already stands for another service of the same brand, list it in `shared`.
3. A near match that is another product goes to `refused` with the reason, so nobody adds it later.
4. Run the generator and commit what it writes. It refuses a licence that forbids the use.

## Big brands with no icon

The set does not have these (several brands asked to be removed from it). Each could come later from the company itself: its brand or press page, read for its terms, with the file added under a line of its own in `PROVENANCE.md`. Nothing has been downloaded from any of them, and a download needs the owner's yes (fixed rule 4).

| Services | Official source |
|---|---|
| Microsoft, Xbox, Azure, Outlook, OneDrive, Skype, Bing, Minecraft | Microsoft's trademark and brand guidelines (microsoft.com) |
| LinkedIn | LinkedIn's brand site (brand.linkedin.com) |
| Amazon, AWS, Prime Video, Amazon Music, Amazon devices, Kindle | Amazon's press centre and the AWS trademark guidelines (aboutamazon.com, aws.amazon.com) |
| Adobe, Oracle | their brand and logo permission pages (adobe.com, oracle.com) |
| OpenAI, ChatGPT | OpenAI's brand page (openai.com) |
| Disney+, Hulu | The Walt Disney Company's press site (thewaltdisneycompany.com) |
| Nintendo | Nintendo's corporate press site (nintendo.com) |
| Slack, Salesforce, Heroku | Slack's media kit and Salesforce's brand site (slack.com, salesforce.com) |
| Yahoo, BBC, BBC iPlayer, Reuters, Bloomberg | each company's press or brand page |
| Walmart, Temu, SHEIN, Canva, Canon, Philips, Kraken, Crypto.com, Citi, Peacock, Grok | each company's press or brand page |
| Digikala, Divar, Snapp, Snappfood, Tapsi, Torob, Basalam, Sheypoor | each company's own site (digikala.com, divar.ir, snapp.ir, snappfood.ir, tapsi.ir, torob.com, basalam.com, sheypoor.com) |
| Filimo, Namava, Filmnet, Telewebion | filimo.com, namava.ir, filmnet.ir, telewebion.com |
| Eitaa, Bale, Rubika, Soroush Plus, iGap, Virgool | eitaa.com, bale.ai, rubika.ir, soroushplus.com, igap.net, virgool.io |
| Cafe Bazaar, Myket, Neshan, Balad | cafebazaar.ir, myket.ir, neshan.org, balad.ir |
| Irancell, MCI, Rightel, Mokhaberat | irancell.ir, mci.ir, rightel.ir, tci.ir |
| Bank Melli, Mellat, Saderat, Sepah, Tejarat, Pasargad, Blu | each bank's own site |
| Nobitex, Wallex, Bitpin | nobitex.ir, wallex.ir, bitpin.ir |
| IRNA, ISNA, Tasnim, Varzesh3, Zoomit, Time.ir | each outlet's own site |

*Earlier outcomes, kept for the record:* **unknown** (P1 shipped an empty manifest, because no logo had been checked), then **allowed for explicit free-licence entries only** (P6 L1, 2026-12-03: 95 icons, few of them for any service). The owner's decision above replaced that default.

Written by WP2 (Icons) on 2026-11-07. Read from `npm pack simple-icons` (version 16.36.0) unpacked in a scratch folder. It is now a devDependency (see the outcome above); the counts below are of 16.36.0.

## What was read

- `package.json` says `license: CC0-1.0`, and `LICENSE.md` is the CC0 1.0 Universal text. That waives the maintainers' own rights in the collection and in their drawings.
- `LICENSE.md` also says, in the CC0 text, that no trademark or patent rights held by the affirmer are waived or licensed. That clause concerns the affirmer's rights, and the brands are not the affirmer, so it does not reach their marks either way. It only means CC0 gives us nothing on trademarks.
- `DISCLAIMER.md` is the part that decides the outcome. In my words: the collection is CC0, but that does not mean every icon in it is CC0. The project carries per-icon licence data where it has it, and says its absence does not mean there is no licence. It asks users to read each brand's guidelines, says it cannot be held responsible for legal action by a brand, and tells users to get the permissions their own project needs. Brands can ask for an icon to be updated or removed.
- `data/simple-icons.json` has 3,467 icons. Only 224 of them have a `license` entry, and 839 have a `guidelines` link. The licences that do appear are mixed: CC0, MIT, Apache-2.0, BSD, but also CC-BY, CC-BY-SA, CC-BY-NC, CC-BY-NC-ND, GPL and AGPL, and 23 "custom". A logo under CC-BY-SA, a non-commercial term, or GPL could not be bundled into a product that is sold. So "the package is CC0" is not enough to copy a logo, and a logo with no licence entry is not cleared either.

## Questions in the spec

- **What are the terms?** CC0 for the collection. For each logo, whatever its entry says, or nothing; and every logo is the owner's trademark.
- **Trademark terms for the logos we would copy.** The package states none of its own. It points to each brand's guidelines, via the `guidelines` link and the `source` URL of each entry. Those are the terms that apply.

## Why it was `unknown` before D167

Nothing forbade the use. What was missing was the owner's judgement on showing a brand's mark next to its name in a DNS filtering product, which D167 gave.
