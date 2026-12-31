"use client";

import {Link} from "@heroui/react";
import {useTranslations} from "next-intl";

import type {TechDocId} from "./techDocs.ts";

// A line under the header of an admin page that leads to the page of the technical documents about it (p7 11.2). The documents are part of the
// admin app, so the path is our own and no address leaves it.
export function TechDocLink({id}: {id: TechDocId}) {
  const t = useTranslations("admin");
  return (
    <p className="text-muted my-2 text-sm">
      <Link href={`/docs/tech/${id}`} className="underline underline-offset-2" data-testid={`tech-doc-link-${id}`}>
        {t(`techLinks.${id}`)}
      </Link>
    </p>
  );
}
