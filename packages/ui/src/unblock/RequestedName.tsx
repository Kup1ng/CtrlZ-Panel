"use client";

import {useTranslations} from "next-intl";
import {useState} from "react";

import {DomainName} from "../data/DomainName.tsx";
import {shortName} from "../data/domainParts.ts";

// The name somebody asks to have allowed (WEB-1). Whoever fills the block page's form chooses it, and can put a site the owner trusts at its
// start, so the row shows its end. A name too long for a row loses whole labels from the START and is shown whole on a press. Its button is named
// with the whole name, so a screen reader never gets the shortened one.

export function RequestedName({name}: {name: string}) {
  const t = useTranslations("rules");
  const [whole, setWhole] = useState(false);
  const short = shortName(name);
  if (short === null) return <DomainName name={name} />;
  const word = t(whole ? "unblock.shortenName" : "unblock.wholeName");
  return (
    <button
      type="button"
      aria-expanded={whole}
      aria-label={`${word}: ${name}`}
      onClick={() => setWhole(!whole)}
      className="focus-visible:outline-focus block max-w-full cursor-[var(--cursor-interactive)] rounded-(--radius) text-start focus-visible:outline-2 focus-visible:outline-offset-2"
      data-testid="requested-name"
    >
      {whole ? <DomainName name={name} /> : <DomainName name={short} cut />}
      <span className="text-muted block text-xs font-normal underline underline-offset-2">{word}</span>
    </button>
  );
}
