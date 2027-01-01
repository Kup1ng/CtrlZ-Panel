"use client";

import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

// p6-catalog 10.3 and 16.2: the credit that the DB-IP Lite licence (CC BY 4.0) asks for on every page that shows a result of its data, which here
// is a city, an ISP or the name of a network. It is text with one link the visitor may follow; nothing loads it. A page shows it only while the
// rows it holds carry such a value, so a page with no place to show makes no claim.

/** The one address of the credit: a link the visitor may follow, never a request the page makes. */
export const DBIP_URL = "https://db-ip.com";

export function DbipLink({children}: {children: ReactNode}) {
  return (
    <a href={DBIP_URL} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
      {children}
    </a>
  );
}

export function DbipCredit({className}: {className?: string}) {
  const t = useTranslations("common");
  return (
    <p className={className ? `text-muted text-xs ${className}` : "text-muted text-xs"} data-testid="dbip-credit">
      {t.rich("dbip", {link: (chunks) => <DbipLink>{chunks}</DbipLink>})}
    </p>
  );
}
