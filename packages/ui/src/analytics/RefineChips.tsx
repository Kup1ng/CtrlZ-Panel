"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../data/Tech.tsx";
import {categoryNameKey} from "./categoryNames.ts";
import type {Chip as RefineChip} from "./statsModel.ts";

// The chips under the header that Refine adds (spec p5-analytics 8.5). Each closes by itself, and Clear all closes them together. A chip of a
// domain is the page's state and not its address; a chip that came from a link may have no name yet, and then it says its kind and its value.

export function useChipText() {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  return (chip: RefineChip): {kind: string; value: ReactNode; plain: string} => {
    const kind = t(`stats.chips.kind.${chip.kind}`);
    let plain: string;
    switch (chip.kind) {
      case "source_country":
      case "destination_country":
        plain = format.regionName(chip.value);
        break;
      case "source_network":
      case "destination_network":
        plain = t("stats.chips.network", {number: format.number(Number(chip.value))});
        break;
      case "category": {
        const key = categoryNameKey(Number(chip.value));
        plain = key ? t(key) : t("categoryName.unknown", {id: chip.value});
        break;
      }
      default:
        plain = chip.label ?? t("stats.chips.unnamed", {kind, value: chip.value});
    }
    return {kind, plain, value: chip.kind === "domain" ? <Tech>{chip.value}</Tech> : plain};
  };
}

export function RefineChips({chips, onRemove, onClear}: {chips: readonly RefineChip[]; onRemove: (kind: RefineChip["kind"]) => void; onClear: () => void}) {
  const t = useTranslations("analytics");
  const text = useChipText();
  if (chips.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="refine-chips" role="group" aria-label={t("stats.chips.label")}>
      <span className="text-muted text-sm">{t("stats.chips.label")}</span>
      {chips.map((chip) => {
        const {kind, value, plain} = text(chip);
        return (
          <Chip key={chip.kind} variant="soft" size="md" className="gap-1 ps-3 pe-1" data-testid={`chip-${chip.kind}`}>
            <span className="text-muted">{kind}:</span>
            <span className="min-w-0 truncate">{value}</span>
            <button
              type="button"
              aria-label={t("stats.chips.remove", {name: plain})}
              className="hover:bg-default inline-flex size-6 items-center justify-center rounded-full outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
              onClick={() => onRemove(chip.kind)}
            >
              <Icon name="close" className="size-3.5" />
            </button>
          </Chip>
        );
      })}
      {chips.length > 1 ? (
        <Button size="sm" variant="ghost" onPress={onClear}>
          {t("stats.chips.clear")}
        </Button>
      ) : null}
    </div>
  );
}
