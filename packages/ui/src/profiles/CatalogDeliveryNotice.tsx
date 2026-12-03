"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";

import {CATALOG_DELIVERY_READY} from "./catalogDelivery.ts";

/** The one line of PR-03 on the Filters and Services tabs: the choices are saved, but no list reaches the network yet. Nothing when delivery is ready. */
export function CatalogDeliveryNotice({kind}: {kind: "filters" | "services"}) {
  const t = useTranslations("profiles");
  if (CATALOG_DELIVERY_READY) return null;
  return (
    <p className="text-muted flex items-start gap-2 text-sm" data-testid="catalog-delivery-notice">
      <Icon name="info" className="mt-0.5 size-4 shrink-0" />
      <span>{t(`delivery.${kind}`)}</span>
    </p>
  );
}
