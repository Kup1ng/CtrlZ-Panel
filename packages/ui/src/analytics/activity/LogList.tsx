"use client";

import {hasCode} from "@ctrlz/api-client/errors.ts";
import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {Button, Skeleton, Spinner} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useCallback, useRef, useSyncExternalStore} from "react";

import {VirtualRows} from "../../data/VirtualRows.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {LogRowView, type RowMenuAction} from "./LogRowView.tsx";

// The rows of the Activity Log (spec p5-analytics 8.7, FE 8.10): a windowed list drawn only in the browser, so a hundred rows (and the 500 that
// Real-Time keeps) cost a screenful of elements. It is the same list the Rules page draws (`VirtualRows`), one scroll for the whole page.
//
// A row is one line from a list width of 42rem and two lines under it. The list's width, not the window's, decides, since the sidebar takes 280px;
// the width is read from the box around the list and gives the pitch of the rows. A row of the narrow layout may wrap its second line, so it has room
// for three lines.

const NARROW_BELOW = 672; // 42rem, where the row classes of LogRowView go from two lines to one
const PITCH_WIDE = 56;
const PITCH_NARROW = 92;

function useWidth(ref: {current: HTMLElement | null}) {
  const subscribe = useCallback(
    (notify: () => void) => {
      const el = ref.current;
      if (!el || typeof ResizeObserver === "undefined") return () => undefined;
      const observer = new ResizeObserver(notify);
      observer.observe(el);
      return () => observer.disconnect();
    },
    [ref],
  );
  return useSyncExternalStore(subscribe, () => ref.current?.clientWidth ?? 0, () => 0);
}

export type LogListProps = {
  label: string;
  rows: readonly AnalyticsLogRow[];
  isPending: boolean;
  error: unknown;
  /** The empty state's words: nothing found for a range, or a stream that is waiting for its first row. */
  empty: {title: string; text?: string};
  /** A failed read that has a word of its own (the range is too long for the raw log). */
  rawDays?: number;
  onRetry: () => void;
  hasMore: boolean;
  isFetchingMore: boolean;
  onLoadMore: () => void;
  resetKey: string;
  isSelecting: boolean;
  isSelected: (id: string) => boolean;
  onPress: (row: AnalyticsLogRow) => void;
  onToggle: (row: AnalyticsLogRow, selected: boolean) => void;
  onInfo: (row: AnalyticsLogRow) => void;
  onMenu: (row: AnalyticsLogRow, action: RowMenuAction) => void;
};

export function LogList(props: LogListProps) {
  const t = useTranslations("analytics");
  const box = useRef<HTMLDivElement>(null);
  const width = useWidth(box);
  // Before the box is measured (the first paint) the list is the wide one: it is the shorter, and the row classes decide by the real width at once.
  const pitch = width > 0 && width < NARROW_BELOW ? PITCH_NARROW : PITCH_WIDE;
  const {rows, error} = props;

  let body;
  if (props.isPending) {
    body = (
      <div role="status" aria-busy="true" aria-label={t("stats.state.loading")} className="flex flex-col gap-2" data-testid="log-loading">
        {Array.from({length: 8}, (_, i) => (
          <Skeleton key={i} aria-hidden className="h-12 w-full rounded-(--radius)" />
        ))}
      </div>
    );
  } else if (error && rows.length === 0) {
    if (hasCode(error, "analytics_unavailable")) body = <p className="text-muted text-sm" role="status" data-testid="log-maintenance">{t("maintenance")}</p>;
    else if (hasCode(error, "analytics_too_heavy")) body = <p className="text-muted text-sm" role="status" data-testid="log-too-heavy">{t("too_heavy")}</p>;
    else if (hasCode(error, "range_outside_retention")) body = <p className="text-muted text-sm" role="status" data-testid="log-raw-range">{t("raw_range", {days: props.rawDays ?? 0})}</p>;
    else body = <SectionError error={error} text={t("stats.state.failed")} onRetry={props.onRetry} />;
  } else if (rows.length === 0) {
    body = (
      <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="log-empty">
        <SectionEmpty icon="activityLog" title={props.empty.title} description={props.empty.text} size="md" className="py-10" />
      </div>
    );
  } else {
    body = (
      <VirtualRows
        label={props.label}
        count={rows.length}
        pitch={pitch}
        scroll="page"
        resetKey={props.resetKey}
        keyOf={(i) => rows[i]!.row_id}
        renderRow={(index, place) => {
          const row = rows[index]!;
          return (
            <LogRowView
              key={row.row_id}
              row={row}
              index={index}
              count={rows.length}
              style={{...place.style, height: pitch - 4}}
              isSelecting={props.isSelecting}
              isSelected={props.isSelected(row.row_id)}
              onPress={() => props.onPress(row)}
              onToggle={(on) => props.onToggle(row, on)}
              onInfo={() => props.onInfo(row)}
              onMenu={(action) => props.onMenu(row, action)}
              testId="log-row"
            />
          );
        }}
        footer={
          <div className="flex flex-col items-center gap-2 py-3" data-testid="log-footer">
            {error ? <SectionError error={error} text={t("stats.state.failed")} onRetry={props.onRetry} className="w-full" /> : null}
            {props.isFetchingMore ? <Spinner size="md" /> : null}
            {props.hasMore && !props.isFetchingMore ? (
              <Button variant="secondary" onPress={props.onLoadMore} data-testid="log-more">
                {t("log.list.more")}
              </Button>
            ) : null}
          </div>
        }
      />
    );
  }

  return (
    <div ref={box} className="min-w-0">
      {body}
    </div>
  );
}
