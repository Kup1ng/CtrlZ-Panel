"use client";

import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {useProfileLocations} from "@ctrlz/api-client/hooks/profiles.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Flag} from "@ctrlz/icons/Flag.tsx";
import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useTargetName} from "../../destinations/DestinationsDialog.tsx";
import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {categoryNameKey} from "../categoryNames.ts";
import {ActionMark, ProtocolMark, useReasonText} from "./LogRowView.tsx";
import {actionOf, qtypeName, rcodeName, reasonOf} from "./logModel.ts";
import {TestNowButton} from "./TestNowButton.tsx";

// More Info of a log row (spec p5-analytics 8.7, T-300): what decided (stage, reference, profile, second profile, schedule window, location), the
// CNAME chain, the response code, the protocol, the client and the source address, the countries and networks, the category, the response time,
// and the two versions the decision was made under. It is state only, since it holds a domain, and nothing in it changes the row.

function Fact({label, children, testId}: {label: string; children: ReactNode; testId?: string}) {
  return (
    <div className="col-span-2 grid grid-cols-subgrid items-baseline" data-testid={testId}>
      <dt className="text-muted text-sm">{label}</dt>
      <dd className="min-w-0 text-sm [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

export function MoreInfoDialog({row, onClose}: {row: AnalyticsLogRow | null; onClose: () => void}) {
  return row ? <Body row={row} onClose={onClose} /> : null;
}

function Body({row, onClose}: {row: AnalyticsLogRow; onClose: () => void}) {
  const t = useTranslations("analytics");
  const c = useTranslations("common");
  const format = useAppFormat();
  const reasonText = useReasonText();
  // A row names its location by the node's number; the deciding profile's set is where that number has a place, as Domain Test names it.
  // With no profile, or a location that left the set, the number stays.
  const locations = useProfileLocations(row.location > 0 ? row.profile_id : undefined);
  const targetName = useTargetName();
  const place = row.location > 0 ? locations.data?.locations.find((l) => l.wire_id === row.location) : undefined;
  const action = actionOf(row);
  const reason = reasonOf(row);
  const named = (name: string | undefined, deleted: boolean | undefined) => (name ? `${name}${deleted ? ` (${t("log.deleted")})` : ""}` : t("log.deleted"));
  const category = categoryNameKey(row.traffic_cat);
  const country = (code: string, asn: number) => (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
      {code ? (
        <span className="inline-flex items-center gap-1.5">
          <Flag code={code} />
          <span>{format.regionName(code)}</span>
        </span>
      ) : (
        <span className="text-muted">{t("log.info.unknown")}</span>
      )}
      {asn > 0 ? <span className="text-muted">{t("stats.chips.network", {number: format.number(asn)})}</span> : null}
    </span>
  );

  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      title={t("log.info.title")}
      className="sm:max-w-[560px]"
      footer={
        <Button variant="tertiary" onPress={onClose}>
          {c("close")}
        </Button>
      }
    >
      <div className="flex flex-col gap-4" data-testid="more-info">
        <p className="min-w-0 text-base [overflow-wrap:anywhere]">
          <Tech>{row.qname}</Tech>
        </p>
        <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-4 gap-y-2">
          <Fact label={t("log.info.time")}>{format.dateTime(row.ts * 1000)}</Fact>
          <Fact label={t("log.info.action")}>
            <span className="inline-flex items-center gap-1.5">
              <ActionMark action={action} />
              <span>{t(`log.action.${action}`)}</span>
            </span>
          </Fact>
          {/* No stage of a profile decided a cut: the node records it under Default, which would read as the profile's doing. */}
          {action === "cut" ? null : <Fact label={t("log.info.stage")}>{t(`log.stage.${(row.decision_stage || "none") as "rule"}`)}</Fact>}
          <Fact label={t("log.info.reason")} testId="info-reason">
            {reasonText(reason)}
            {row.decision_ref ? (
              <>
                {" "}
                <Tech className="text-muted text-xs">{row.decision_ref}</Tech>
              </>
            ) : null}
          </Fact>
          {row.profile_id ? <Fact label={t("log.info.profile")}>{named(row.profile_name, row.profile_deleted)}</Fact> : null}
          {row.profile2_id ? <Fact label={t("log.info.profile2")}>{named(row.profile2_name, row.profile2_deleted)}</Fact> : null}
          {row.schedule_window_id ? <Fact label={t("log.info.schedule")}>{t("log.info.scheduleActive")}</Fact> : null}
          {row.location > 0 ? (
            <Fact label={t("log.info.location")}>
              {place ? targetName({kind: "location", location: place}) : t("log.info.locationNumber", {number: format.number(row.location)})}
              {action === "redirect" ? (
                // A row holds no flags, so it cannot say whether the location was up (p4b-proxy 6.5, "as built").
                <span className="text-muted mt-0.5 block text-xs" data-testid="info-location-note">
                  {t("log.info.locationNote")}
                </span>
              ) : null}
            </Fact>
          ) : null}
          <Fact label={t("log.info.type")}>
            <Tech>{qtypeName(row.qtype)}</Tech>
          </Fact>
          <Fact label={t("log.info.rcode")}>
            <Tech>{rcodeName(row.rcode)}</Tech>
          </Fact>
          {row.cname_chain.length > 0 ? (
            <Fact label={t("log.info.cname")} testId="info-cname">
              <ol className="flex flex-col gap-0.5">
                {row.cname_chain.map((name, i) => (
                  <li key={`${i}-${name}`}>
                    <Tech>{name}</Tech>
                  </li>
                ))}
              </ol>
            </Fact>
          ) : null}
          <Fact label={t("log.info.protocol")}>
            <span className="inline-flex items-center gap-1.5">
              <ProtocolMark protocol={row.protocol} />
              <span>{["udp", "tcp", "doh", "dot", "doq", "doh3"].includes(row.protocol) ? t(`stats.security.protocol.${row.protocol as "udp"}`) : row.protocol}</span>
            </span>
          </Fact>
          <Fact label={t("log.info.endpoint")}>{named(row.endpoint_name, row.endpoint_deleted)}</Fact>
          {row.client_label || row.client_deleted ? <Fact label={t("log.info.client")}>{named(row.client_label, row.client_deleted)}</Fact> : null}
          <Fact label={t("log.info.sourceAddress")}>
            <Tech>{row.source_ip}</Tech>
          </Fact>
          <Fact label={t("log.info.sourceCountry")}>{country(row.source_country, row.source_asn)}</Fact>
          <Fact label={t("log.info.answerCountry")}>{country(row.answer_country, row.asn)}</Fact>
          <Fact label={t("log.info.category")}>{row.traffic_cat !== 0 && category ? t(category) : row.traffic_cat === 0 ? t("categoryName.0") : t("categoryName.unknown", {id: row.traffic_cat})}</Fact>
          <Fact label={t("log.info.latency")}>{t("log.info.latencyValue", {ms: format.number(row.latency_us / 1000, {maximumFractionDigits: 1})})}</Fact>
          <Fact label={t("log.info.configSeq")}>
            <Tech>{row.config_seq}</Tech>
          </Fact>
          <Fact label={t("log.info.catalogVersion")}>
            <Tech>{row.catalog_version}</Tech>
          </Fact>
        </dl>
        <TestNowButton row={row} />
      </div>
    </DialogFrame>
  );
}
