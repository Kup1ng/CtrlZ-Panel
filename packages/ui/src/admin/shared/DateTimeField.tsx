"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {DateTimePicker} from "../../calendar/DateTimePicker.tsx";

// One instant that an admin enters: the start and the end of an announcement, the end of the maintenance banner (p7-admin-ops 8.1, 8.3). "Times are entered and
// shown in Asia/Tehran in the locale's calendar": the picker is the calendar with a clock of the rules' expiry (Jalali in `fa`, Persian digits, Iran's zone), and the
// summary is the page formatter's, so the same instant reads the same here and in the list. The value is a JS `Date`, an instant, which is what the API takes.

export function DateTimeField({
  label,
  value,
  onChange,
  maxDays,
  emptyText,
  isDisabled,
  testId,
}: {
  label: string;
  value: Date | null;
  onChange: (value: Date | null) => void;
  /** The farthest day, counted from now. */
  maxDays: number;
  /** What an empty value says ("Starts now", "No end"). */
  emptyText: string;
  isDisabled?: boolean;
  testId?: string;
}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const [open, setOpen] = useState(false);

  return (
    <div className="flex flex-col gap-1.5" data-testid={testId}>
      <span className="text-sm font-medium">{label}</span>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" isDisabled={isDisabled} aria-label={`${label}: ${t("time.pick")}`} aria-expanded={open} onPress={() => setOpen((v) => !v)}>
          <Icon name="calendar" className="size-4" />
          {t("time.pick")}
        </Button>
        <span className="text-sm" aria-live="polite" data-testid={testId ? `${testId}-summary` : undefined}>
          {value ? format.dateTime(value) : emptyText}
        </span>
        {value ? (
          <Button isIconOnly size="sm" variant="ghost" isDisabled={isDisabled} aria-label={t("time.clear", {label})} onPress={() => onChange(null)}>
            <Icon name="close" className="size-4" />
          </Button>
        ) : null}
      </div>
      {open ? (
        <div className="bg-default/40 rounded-(--radius-box) p-3">
          <DateTimePicker
            label={label}
            value={value}
            maxDays={maxDays}
            problemText={{past: t("time.past"), tooFar: t("time.tooFar", {days: maxDays})}}
            onApply={(next) => {
              onChange(next);
              setOpen(false);
            }}
            onCancel={() => setOpen(false)}
          />
        </div>
      ) : null}
    </div>
  );
}
