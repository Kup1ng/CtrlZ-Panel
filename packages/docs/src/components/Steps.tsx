"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";
import {Children, isValidElement, type ReactElement, type ReactNode} from "react";

// `Steps` (p7 11.2): the ordered list inside it, drawn as numbered steps, one number badge to a step. The numbers are the language's own
// digits. The step count is the number of list items, which is what the parity check of 11.6 counts in both languages. `StepList` is the
// same drawing for `SetupSteps`, whose steps come from the wizard's file and not from a list in the page.

type WithChildren = {children?: ReactNode};

export function StepList({items}: {items: ReactNode[]}) {
  const t = useTranslations("docs");
  const format = useAppFormat();
  return (
    <ol aria-label={t("steps.label")} data-docs-steps={items.length} className="my-4 flex list-none flex-col gap-3 ps-0">
      {items.map((item, index) => (
        <li key={index} className="flex items-start gap-3">
          <span className="bg-accent text-accent-foreground mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full text-xs" aria-hidden="true">
            {format.number(index + 1)}
          </span>
          <div className="min-w-0 flex-1 [&>p]:my-0">
            <span className="sr-only">{t("steps.step", {n: format.number(index + 1)})}: </span>
            {item}
          </div>
        </li>
      ))}
    </ol>
  );
}

export function Steps({children}: {children?: ReactNode}) {
  const list = Children.toArray(children).find((child): child is ReactElement<WithChildren> => isValidElement(child) && child.type === "ol");
  const items = list ? Children.toArray((list.props as WithChildren).children).filter((child): child is ReactElement<WithChildren> => isValidElement(child)) : [];
  if (items.length === 0) return <>{children}</>;
  return <StepList items={items.map((item) => (item.props as WithChildren).children)} />;
}
