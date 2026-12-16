import {useTranslations} from "next-intl";

import {IMAGES} from "../generated/images.generated.ts";

// `Figure` (p7 11.2): one of our own drawings from content/images, with the alternative text of the page's language and its licence entry.
// An unknown name is an error at build time, not an empty box: check-docs reads the same list.

export function Figure({name, alt, caption}: {name: string; alt: string; caption?: string}) {
  const t = useTranslations("docs");
  const entry = IMAGES[name];
  if (!entry) throw new Error(`Figure: content/images has no drawing named ${name}`);
  return (
    <figure className="my-4 flex flex-col gap-2" data-docs-figure={name}>
      {/* A drawing of ours from the build, an SVG: next/image has nothing to optimise, and the CSP allows our own origin only. */}
      <img src={entry.image.src} alt={alt} width={entry.image.width} height={entry.image.height} loading="lazy" className="bg-surface h-auto max-w-full rounded-(--radius-box) p-3" />
      <figcaption className="text-muted text-xs">
        {caption ? <span>{caption} </span> : null}
        <span>{t("figure.licence", {licence: entry.licence})}</span>
      </figcaption>
    </figure>
  );
}
