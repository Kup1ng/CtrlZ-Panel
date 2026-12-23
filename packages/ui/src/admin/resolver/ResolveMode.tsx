"use client";

import type {ResolveMode} from "@ctrlz/api-client/admin/hooks/resolver.ts";
import {Description, Label, Radio, RadioGroup} from "@heroui/react";
import {useTranslations} from "next-intl";

import {MODES} from "./resolveParts.ts";

// p4b-proxy 8.2: the mode, and what leaves the node in each. The line under the chosen mode is the answer to "who sees my clients' queries", which
// is what the admin is deciding, so it is shown for every mode and not only in a help text.

export function ResolveModeField({value, onChange, isDisabled}: {value: ResolveMode; onChange: (mode: ResolveMode) => void; isDisabled: boolean}) {
  const t = useTranslations("nodes");
  return (
    <div className="flex flex-col gap-3" data-testid="resolve-mode">
      <RadioGroup name="mode" value={value} isDisabled={isDisabled} onChange={(next) => onChange(next as ResolveMode)}>
        <Label>{t("node.resolve.mode.label")}</Label>
        {MODES.map((m) => (
          <Radio key={m} value={m}>
            <Radio.Control>
              <Radio.Indicator />
            </Radio.Control>
            <Radio.Content>
              <Label>{t(`node.resolve.mode.${m}.title`)}</Label>
              <Description>{t(`node.resolve.mode.${m}.hint`)}</Description>
            </Radio.Content>
          </Radio>
        ))}
      </RadioGroup>
      <p className="bg-surface-secondary flex flex-col gap-1 rounded-(--radius-box) p-3 text-sm" data-testid="resolve-leaves" data-mode={value}>
        <span className="font-medium">{t("node.resolve.leaves.title")}</span>
        <span className="text-muted">{t(`node.resolve.leaves.${value}`)}</span>
      </p>
    </div>
  );
}
