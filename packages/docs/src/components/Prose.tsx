import type {ReactNode} from "react";

// The reading column of a page: spacing of paragraphs, lists and headings, set from here because the MDX elements carry no class of
// their own. Logical properties only (ps-, text-start), so one rule serves both directions.

export function Prose({children}: {children: ReactNode}) {
  return (
    <div
      data-docs-prose
      className={[
        "text-foreground flex max-w-3xl flex-col text-sm leading-7",
        "[&_p]:my-3",
        "[&_h2]:mt-8 [&_h2]:mb-2 [&_h2]:scroll-mt-20 [&_h2]:text-lg [&_h2]:font-medium",
        "[&_h3]:mt-6 [&_h3]:mb-2 [&_h3]:scroll-mt-20 [&_h3]:text-base [&_h3]:font-medium",
        "[&_h4]:mt-4 [&_h4]:mb-1 [&_h4]:scroll-mt-20 [&_h4]:text-sm [&_h4]:font-medium",
        "[&_th]:text-start [&_ul]:my-3 [&_ul]:list-disc [&_ul]:ps-6 [&_ol]:my-3 [&_ol]:list-decimal [&_ol]:ps-6",
        "[&_a]:underline [&_a]:underline-offset-2",
        "[&_:not(pre)>code]:bg-default [&_:not(pre)>code]:rounded-(--radius-box) [&_:not(pre)>code]:px-1 [&_:not(pre)>code]:font-mono [&_:not(pre)>code]:text-xs",
      ].join(" ")}
    >
      {children}
    </div>
  );
}
