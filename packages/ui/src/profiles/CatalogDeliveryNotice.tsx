"use client";

import {useCatalogPublished} from "@ctrlz/api-client/hooks/catalogPublished.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert} from "@heroui/react";
import {useTranslations} from "next-intl";

/**
 * D99. Shown on the Filters, 3rd Party and Services tabs while no service catalogue is current: the choices are saved, and they act on DNS the moment
 * the operator publishes one, but until then every service and filter falls through to allow. The fact comes from the list the page already read
 * (`catalog_published`), so it is the server's word and not a build switch. It is a warning and not a muted line, because a person who blocks a service and
 * sees nothing happen has been misled. Domain rules do not need the catalogue, and the text says so. Also under a template in the Add dialog, where no
 * list has been read yet: the line shows until a list says a catalogue is current. The three pages show it for `false` only.
 */
export function CatalogDeliveryNotice({kind}: {kind: "filters" | "services" | "template"}) {
  const t = useTranslations("profiles");
  const published = useCatalogPublished();
  // Pages: `false` only, as the spec says, so a flag not heard yet (a collected cache entry) shows a healthy tenant nothing. The template line has no list behind
  // it yet, so it shows until a list says a catalogue is current.
  if (kind === "template" ? published === true : published !== false) return null;
  if (kind === "template") {
    return (
      <p className="text-muted flex items-start gap-1.5 pt-1" data-testid="catalog-delivery-notice">
        <Icon name="info" className="mt-0.5 size-4 shrink-0" />
        <span>{t("delivery.template")}</span>
      </p>
    );
  }
  return (
    <Alert status="warning">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{t("delivery.title")}</Alert.Title>
        <Alert.Description data-testid="catalog-delivery-notice">{t(`delivery.${kind}`)}</Alert.Description>
      </Alert.Content>
    </Alert>
  );
}
