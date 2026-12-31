"use client";

import {Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";

// The one loading block of an admin section that has no grid: a single placeholder the size of what is coming, announced as busy with
// the same words everywhere. A bare Skeleton is silent to a screen reader, so a section never uses one on its own.

export function BlockSkeleton({height = "h-24", label}: {/** A Tailwind height class, about the size of the content that replaces it. */ height?: string; /** The words for a reader, when the section has its own. */ label?: string}) {
  const c = useTranslations("common");
  return (
    <div role="status" aria-busy="true">
      <span className="sr-only">{label ?? c("loading")}</span>
      <Skeleton aria-hidden className={`${height} w-full rounded-(--radius-box)`} />
    </div>
  );
}
