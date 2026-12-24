"use client";

import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Flag} from "@ctrlz/icons/Flag.tsx";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {SubIcon} from "@ctrlz/icons/SubIcon.tsx";
import {Button, Checkbox, Dropdown, Label} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState, type CSSProperties, type ReactNode} from "react";

import {DomainEnd} from "../../data/DomainName.tsx";
import {Tech} from "../../data/Tech.tsx";
import {ROW_FOCUS, RowMain} from "../../data/RowMain.tsx";
import {categoryNameKey} from "../categoryNames.ts";
import {actionOf, qtypeName, rcodeName, reasonOf, reportKindOf, type Reason, type RowAction} from "./logModel.ts";

// One row of the Activity Log (spec p5-analytics 8.7, WF "Activity Log"): protocol, record type, what was done, who decided, the name, tags, and
// at the end the time, the Endpoint, the client, the flag of the answer's country and the information button.
//
// One element tree serves every width. The list is a container, and a row reads its width, not the window's (the sidebar takes 280px): from 42rem
// it is a single line; narrower it is two, the name and the action first, and a break (a full-width empty item) sends the rest under them. The
// order classes below are that second line, and `@2xl:order-none` puts everything back in reading order.

const ACTION_COLOUR: Record<RowAction, string> = {block: "text-(--danger-text)", bypass: "text-(--success-text)", redirect: "", cut: "text-(--danger-text)", none: "text-muted"};

export function ActionMark({action}: {action: RowAction}) {
  const t = useTranslations("analytics");
  if (action === "none") return <span role="img" aria-label={t("log.action.none")} className="text-muted grid size-5 shrink-0 place-items-center text-lg">·</span>;
  // A cut name got no answer, as a blocked one: it takes that mark, under its own word.
  return <SubIcon group="rules" name={`action-${action === "cut" ? "block" : action}`} label={t(`log.action.${action}`)} className={`size-5 shrink-0 ${ACTION_COLOUR[action]}`} />;
}

export function ProtocolMark({protocol}: {protocol: string}) {
  const t = useTranslations("analytics");
  const known = ["udp", "tcp", "doh", "dot", "doq", "doh3"].includes(protocol);
  const encrypted = protocol === "doh" || protocol === "dot" || protocol === "doq" || protocol === "doh3";
  return <SubIcon group="protocols" name={encrypted ? "encrypted" : "plain"} label={known ? t(`stats.security.protocol.${protocol as "udp"}`) : protocol} className="text-muted size-4 shrink-0" />;
}

export function TypeChip({qtype}: {qtype: number}) {
  return (
    <Tech className="bg-default text-foreground shrink-0 rounded-(--radius-field) px-1.5 py-0.5 text-xs" mono>
      {qtypeName(qtype)}
    </Tech>
  );
}

/** The words of who decided, with the name the server resolved. A name that is deleted says so. */
export function useReasonText() {
  const t = useTranslations("analytics");
  return (reason: Reason): string => (reason.name ? t(`log.reason.named.${reason.kind as "rule"}`, {name: reason.name}) : t(`log.reason.${reason.kind}`));
}

/** The tags of a row: through a CNAME, an answer that was not NOERROR, and the traffic category. */
export function RowTags({row}: {row: AnalyticsLogRow}) {
  const t = useTranslations("analytics");
  const tags: ReactNode[] = [];
  if (row.cname_chain.length > 0) tags.push(<span key="cname">{t("log.tag.cname")}</span>);
  if (row.rcode !== 0) tags.push(<Tech key="rcode">{rcodeName(row.rcode)}</Tech>);
  const category = categoryNameKey(row.traffic_cat);
  if (row.traffic_cat !== 0 && category) tags.push(<span key="cat">{t(category)}</span>);
  return (
    <>
      {tags.map((tag, i) => (
        <span key={i} className="bg-default text-muted shrink-0 rounded-(--radius-field) px-1.5 py-0.5 text-xs">
          {tag}
        </span>
      ))}
    </>
  );
}

export type RowMenuAction = "copy-domain" | "copy-row" | "edit" | "report";

export function LogRowView({
  row,
  style,
  index,
  count,
  isSelecting,
  isSelected,
  onPress,
  onToggle,
  onInfo,
  onMenu,
  testId,
}: {
  row: AnalyticsLogRow;
  style: CSSProperties;
  index: number;
  count: number;
  isSelecting: boolean;
  isSelected: boolean;
  /** The row's own press: it starts the selection, and in selection it ticks or unticks the row. */
  onPress: () => void;
  onToggle: (selected: boolean) => void;
  onInfo: () => void;
  onMenu: (action: RowMenuAction) => void;
  testId?: string;
}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const reasonText = useReasonText();
  const action = actionOf(row);
  const reason = reasonOf(row);
  const ms = row.ts * 1000;
  // Read once when the row appears: Date.now() in the render body is impure, and a row that crosses the 20 hour line while it is on screen need not change its text.
  const [now] = useState(() => Date.now());
  // Within the day it is the clock; further back the date goes with it, since a week of rows has the same hours many times.
  const time = Math.abs(now - ms) < 20 * 3_600_000 ? format.time(ms) : format.dateTime(ms);
  const reportKind = reportKindOf(row);
  const name = row.qname;

  return (
    <div
      role="listitem"
      data-testid={testId}
      data-selected={isSelected || undefined}
      data-action={action}
      data-index={index}
      data-key={row.row_id}
      aria-posinset={index + 1}
      aria-setsize={count}
      style={style}
      className={[
        "group relative flex items-center gap-2 overflow-hidden px-3",
        "rounded-(--radius)",
        isSelected ? "bg-accent/10 hover:bg-accent/15" : "bg-surface hover:bg-default",
        ROW_FOCUS,
      ].join(" ")}
    >
      {isSelecting ? (
        <Checkbox aria-label={t("log.row.select", {domain: name})} isSelected={isSelected} onChange={onToggle} className="relative z-10 shrink-0">
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
          </Checkbox.Content>
        </Checkbox>
      ) : null}

      <RowMain onPress={onPress} className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-0.5 @2xl:flex-nowrap @2xl:gap-x-3">
        <span className="order-4 flex shrink-0 items-center @2xl:order-none">
          <ProtocolMark protocol={row.protocol} />
        </span>
        <span className="order-5 flex shrink-0 items-center @2xl:order-none">
          <TypeChip qtype={row.qtype} />
        </span>
        <span className="order-1 flex shrink-0 items-center @2xl:order-none">
          <ActionMark action={action} />
        </span>
        <span className="text-muted order-6 min-w-0 truncate text-xs @2xl:order-none @2xl:w-44 @2xl:shrink-0 @2xl:text-sm" data-testid="row-reason">
          {reasonText(reason)}
        </span>
        {/* A rule is made from this list, so a long name loses its start and never its end. */}
        <span className="order-2 min-w-0 flex-1 text-sm @2xl:order-none" data-testid="row-domain">
          <DomainEnd name={name} />
        </span>
        {/* The break: a full-width empty item that ends the first line below 42rem and takes no room from it. */}
        <span aria-hidden className="order-3 h-0 basis-full @2xl:hidden" />
        <span className="order-7 flex shrink-0 flex-wrap items-center gap-1 @2xl:order-none">
          <RowTags row={row} />
        </span>
        <span className="text-muted order-8 shrink-0 text-xs @2xl:order-none @2xl:w-28 @2xl:text-end" data-testid="row-time">
          {time}
        </span>
        <span className="text-muted order-9 min-w-0 max-w-40 truncate text-xs @2xl:order-none @2xl:w-32 @2xl:max-w-none @2xl:text-sm" data-testid="row-endpoint">
          {row.endpoint_name ?? ""}
          {row.endpoint_deleted ? ` (${t("log.deleted")})` : ""}
        </span>
        <span className="text-muted hidden min-w-0 truncate text-sm @4xl:block @4xl:w-28" data-testid="row-client">
          {row.client_label ?? ""}
        </span>
        <span className="order-10 hidden shrink-0 items-center @2xl:order-none @2xl:flex">
          {row.answer_country ? <Flag code={row.answer_country} label={t("log.row.answerFlag", {country: format.regionName(row.answer_country)})} /> : <span className="inline-block h-4 w-6" aria-hidden />}
        </span>
      </RowMain>

      <div className="relative z-10 flex shrink-0 items-center gap-0.5">
        <Button isIconOnly size="sm" variant="ghost" aria-label={t("log.row.info", {domain: name})} onPress={onInfo} data-testid="row-info">
          <Icon name="info" className="size-4" />
        </Button>
        <Dropdown>
          <Button isIconOnly size="sm" variant="ghost" aria-label={t("log.row.more", {domain: name})} data-testid="row-menu">
            <Icon name="more" className="size-4" />
          </Button>
          <Dropdown.Popover placement="bottom end">
            <Dropdown.Menu aria-label={t("log.row.more", {domain: name})} onAction={(key) => onMenu(String(key) as RowMenuAction)}>
              <Dropdown.Item id="copy-domain" textValue={t("log.menu.copyDomain")}>
                <Icon name="copy" className="size-4 shrink-0" />
                <Label>{t("log.menu.copyDomain")}</Label>
              </Dropdown.Item>
              <Dropdown.Item id="copy-row" textValue={t("log.menu.copyRow")}>
                <Icon name="copy" className="size-4 shrink-0" />
                <Label>{t("log.menu.copyRow")}</Label>
              </Dropdown.Item>
              <Dropdown.Item id="edit" textValue={t("log.menu.edit")}>
                <Icon name="edit" className="size-4 shrink-0" />
                <Label>{t("log.menu.edit")}</Label>
              </Dropdown.Item>
              {reportKind ? (
                <Dropdown.Item id="report" textValue={t(`log.menu.${reportKind}`)}>
                  <Icon name="warning" className="size-4 shrink-0" />
                  <Label>{t(`log.menu.${reportKind}`)}</Label>
                </Dropdown.Item>
              ) : null}
            </Dropdown.Menu>
          </Dropdown.Popover>
        </Dropdown>
      </div>
    </div>
  );
}
