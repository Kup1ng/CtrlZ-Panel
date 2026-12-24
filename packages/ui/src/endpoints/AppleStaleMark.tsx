"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip} from "@heroui/react";
import {useTranslations} from "next-intl";

// The mark of `apple_profile_stale` (spec p3 7.3, T-248) on the Endpoint list and the Endpoint page: an Apple profile that was downloaded no longer
// matches the Endpoint, so the device that holds it may have no DNS. A person who only uses the profile has no other reason to open Help Me
// Configure, so the mark is where they look and it leads there. It is words and a mark, never a colour alone.

/** `onPress` opens Help Me Configure; without it (the selection mode of the list, where rows have no buttons) the mark is only words. */
export function AppleStaleMark({endpointName, onPress}: {endpointName: string; onPress?: () => void}) {
  const t = useTranslations("endpoints");
  if (!onPress) {
    return (
      <Chip size="sm" variant="soft" color="warning" data-testid="apple-stale-mark">
        <Chip.Label>{t("appleStale.label")}</Chip.Label>
      </Chip>
    );
  }
  return (
    <Button
      size="sm"
      variant="tertiary"
      className="bg-warning-soft text-warning-soft-foreground underline-offset-2 hover:underline"
      aria-label={t("appleStale.aria", {name: endpointName})}
      onPress={onPress}
      data-testid="apple-stale-mark"
    >
      <Icon name="download" className="size-3.5" />
      {t("appleStale.label")}
    </Button>
  );
}
