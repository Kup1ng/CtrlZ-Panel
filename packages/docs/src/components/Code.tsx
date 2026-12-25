"use client";

import {CopyBlock} from "@ctrlz/ui/setup/CopyBlock.tsx";
import {useTranslations} from "next-intl";
import {Children, isValidElement, type ReactNode} from "react";

// `Code` (p7 11.2): a sample with a Copy button, left to right in both languages. A fenced block of Markdown is drawn by it too (`pre` is
// mapped to `PreCode`), so an author writes ``` and gets the copy button. It is the one place a sample is drawn, so check-docs counts them
// in one way and the sample never holds an address of an installation (check-docs refuses it in the source).

function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (isValidElement(node)) return textOf((node.props as {children?: ReactNode}).children);
  return "";
}

export function Code({text, label}: {text: string; label?: string}) {
  const t = useTranslations("docs");
  return (
    <div className="my-4" data-docs-code>
      <CopyBlock label={label ?? t("code.label")} text={text} />
    </div>
  );
}

/** The `pre` of a fenced block: its text is the text of the `code` element inside. */
export function PreCode({children}: {children?: ReactNode}) {
  const text = Children.toArray(children).map(textOf).join("").replace(/\n$/, "");
  return <Code text={text} />;
}
