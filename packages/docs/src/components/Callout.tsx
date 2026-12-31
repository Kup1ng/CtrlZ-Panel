"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

// `Note` and `Warning` of the documentation (p7 11.2). A box with a mark and a word, so the difference is not carried by colour alone.
// The border is on the start side, which is the right side in Persian.

function Callout({kind, children}: {kind: "note" | "warning"; children: ReactNode}) {
  const t = useTranslations("docs");
  const warning = kind === "warning";
  return (
    <aside
      role="note"
      aria-label={t(`callout.${kind}`)}
      data-docs-callout={kind}
      className={`my-4 flex gap-3 rounded-(--radius-box) border-s-4 px-4 py-3 text-sm ${warning ? "border-warning bg-warning/15" : "border-accent bg-accent/10"}`}
    >
      <Icon name={warning ? "warning" : "info"} className="mt-0.5 size-5 shrink-0" />
      <div className="min-w-0 flex-1 [&>p]:my-0">
        <p className="font-medium">{t(`callout.${kind}`)}</p>
        {children}
      </div>
    </aside>
  );
}

export const Note = ({children}: {children?: ReactNode}) => <Callout kind="note">{children}</Callout>;
export const Warning = ({children}: {children?: ReactNode}) => <Callout kind="warning">{children}</Callout>;
