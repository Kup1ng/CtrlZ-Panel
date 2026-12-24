"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {TIME_ZONE} from "@ctrlz/i18n/locale.ts";
import {Button, Label, RangeCalendar, TimeField} from "@heroui/react";
import {GregorianCalendar, Time, fromDate, toCalendar, toCalendarDate, today, type CalendarDate, type DateValue} from "@internationalized/date";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {joinDateTime} from "../calendar/dateTime.ts";
import {DialogFrame} from "../dialog/DialogFrame.tsx";
import {PrimaryButton} from "../forms/PrimaryButton.tsx";
import {MiniSelect} from "../profiles/rules/MiniSelect.tsx";
import {customProblem, RANGE_IDS, rangeDisabled, retentionStart, type RangeChoice, type RangeId, type Window} from "./statsModel.ts";

// The range menu of the Statistics header (spec p5-analytics 8.5): last hour to 12 months, and Custom with a calendar, a time at each end and
// Apply. A range past the aggregate retention is listed and disabled, with the reason under it, so nobody wonders where it went. The calendar
// and the clocks are the language's own (Jalali in fa, through the page's I18nProvider), and the times are Iran's, as the Rules expiry is.

const toGregorian = (d: DateValue): CalendarDate => toCalendarDate(toCalendar(d, new GregorianCalendar()));

export function RangeSelect({range, aggregateMonths, onPreset, onCustom}: {range: RangeChoice; aggregateMonths: number | undefined; onPreset: (id: RangeId) => void; onCustom: () => void}) {
  const t = useTranslations("analytics");
  return (
    <MiniSelect
      label={t("stats.toolbar.range")}
      value={range}
      className="min-w-44"
      onChange={(id) => (id === "custom" ? onCustom() : onPreset(id as RangeId))}
      options={[
        ...RANGE_IDS.map((id) => {
          const off = rangeDisabled(id, aggregateMonths);
          return {
            id,
            textValue: t(`stats.range.${id}`),
            isDisabled: off,
            label: (
              <span className="flex flex-col">
                <span>{t(`stats.range.${id}`)}</span>
                {off ? <span className="text-muted text-xs">{t("stats.range.disabled", {months: aggregateMonths ?? 0})}</span> : null}
              </span>
            ),
          };
        }),
        {id: "custom", textValue: t("stats.range.custom"), label: t("stats.range.custom")},
      ]}
    />
  );
}

/** The window as a short line, for the button that reopens the custom dialog. */
export function CustomShown({window, onPress}: {window: Window; onPress: () => void}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  return (
    <Button size="sm" variant="tertiary" onPress={onPress} data-testid="custom-shown">
      {t("stats.range.customShown", {from: format.dateTime(window.from * 1000), to: format.dateTime(window.to * 1000)})}
    </Button>
  );
}

export function CustomRangeDialog({isOpen, onClose, current, aggregateMonths, onApply}: {isOpen: boolean; onClose: () => void; current: Window | null; aggregateMonths: number | undefined; onApply: (w: Window) => void}) {
  // Mounted only while open, so each opening starts from the window in force (or, for a first one, from the last 7 days).
  if (!isOpen) return null;
  return <CustomForm onClose={onClose} current={current} aggregateMonths={aggregateMonths} onApply={onApply} />;
}

function CustomForm({onClose, current, aggregateMonths, onApply}: Omit<Parameters<typeof CustomRangeDialog>[0], "isOpen">) {
  const t = useTranslations("analytics");
  const c = useTranslations("common");
  const zone = TIME_ZONE;
  // The instant the dialog opened: the calendar ends today and an end after it is refused.
  const [nowSec] = useState(() => Math.floor(Date.now() / 1000));
  const todayDate = today(zone);
  const floor = retentionStart(nowSec, aggregateMonths);
  const minDate = floor === undefined ? undefined : toCalendarDate(fromDate(new Date(floor * 1000), zone));
  const initial = current ?? {from: nowSec - 7 * 86_400, to: nowSec};
  const [range, setRange] = useState<{start: DateValue; end: DateValue} | null>(() => ({
    start: toCalendarDate(fromDate(new Date(initial.from * 1000), zone)),
    end: toCalendarDate(fromDate(new Date(initial.to * 1000), zone)),
  }));
  const [startTime, setStartTime] = useState<Time | null>(() => {
    const z = fromDate(new Date(initial.from * 1000), zone);
    return new Time(z.hour, z.minute);
  });
  const [endTime, setEndTime] = useState<Time | null>(() => {
    const z = fromDate(new Date(initial.to * 1000), zone);
    return new Time(z.hour, z.minute);
  });

  const picked: Window | null =
    range && startTime && endTime
      ? {
          from: Math.floor(joinDateTime(toGregorian(range.start), startTime, zone).getTime() / 1000),
          // The end minute is included: 23:59 means up to the end of that minute.
          to: Math.floor(joinDateTime(toGregorian(range.end), endTime, zone).getTime() / 1000) + 59,
        }
      : null;
  const problem = picked ? customProblem(picked, nowSec) : null;

  const clock = (label: string, value: Time | null, onChange: (v: Time | null) => void, testId: string) => (
    <TimeField aria-label={label} value={value} onChange={onChange} hourCycle={24} granularity="minute" data-testid={testId}>
      <Label>{label}</Label>
      <TimeField.Group>
        <TimeField.Input>{(segment) => <TimeField.Segment segment={segment} className="inline-flex min-h-6 min-w-6 items-center justify-center" />}</TimeField.Input>
      </TimeField.Group>
    </TimeField>
  );

  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      title={t("stats.custom.title")}
      footer={
        <>
          <Button variant="tertiary" onPress={onClose}>
            {c("cancel")}
          </Button>
          <PrimaryButton
            isDisabled={!picked || problem !== null}
            onPress={() => {
              if (picked && !problem) {
                onApply(picked);
                onClose();
              }
            }}
          >
            {t("stats.custom.apply")}
          </PrimaryButton>
        </>
      }
    >
      <div className="flex flex-col gap-4" data-testid="custom-range">
        <RangeCalendar aria-label={t("stats.custom.calendar")} value={range} onChange={setRange} minValue={minDate} maxValue={todayDate}>
          <RangeCalendar.Header>
            <RangeCalendar.YearPickerTrigger className="min-h-6">
              <RangeCalendar.YearPickerTriggerHeading />
              <RangeCalendar.YearPickerTriggerIndicator />
            </RangeCalendar.YearPickerTrigger>
            <RangeCalendar.NavButton slot="previous" aria-label={c("calendar.previous")} />
            <RangeCalendar.NavButton slot="next" aria-label={c("calendar.next")} />
          </RangeCalendar.Header>
          <RangeCalendar.Grid weekdayStyle="narrow">
            <RangeCalendar.GridHeader>{(day) => <RangeCalendar.HeaderCell>{day}</RangeCalendar.HeaderCell>}</RangeCalendar.GridHeader>
            <RangeCalendar.GridBody>{(d) => <RangeCalendar.Cell date={d} />}</RangeCalendar.GridBody>
          </RangeCalendar.Grid>
          <RangeCalendar.YearPickerGrid>
            <RangeCalendar.YearPickerGridBody>{({year}) => <RangeCalendar.YearPickerCell year={year} />}</RangeCalendar.YearPickerGridBody>
          </RangeCalendar.YearPickerGrid>
        </RangeCalendar>
        <div className="grid grid-cols-2 gap-3">
          {clock(t("stats.custom.startTime"), startTime, setStartTime, "custom-start-time")}
          {clock(t("stats.custom.endTime"), endTime, setEndTime, "custom-end-time")}
        </div>
        <p className={problem ? "text-danger-soft-foreground text-sm" : "text-muted text-sm"} role={problem ? "alert" : undefined}>
          {problem ? t(`stats.custom.${problem}`) : t("stats.custom.pick")}
        </p>
      </div>
    </DialogFrame>
  );
}
