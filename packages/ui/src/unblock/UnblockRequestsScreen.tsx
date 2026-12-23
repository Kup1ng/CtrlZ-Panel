"use client";

import {
  useAllowUnblock,
  usePatchUnblock,
  useUnblockRequests,
  type UnblockRequest,
} from "@ctrlz/api-client/hooks/blockPage.ts";
import {flattenEndpoints, useEndpoints} from "@ctrlz/api-client/hooks/endpoints.ts";
import {useProfiles} from "@ctrlz/api-client/hooks/profiles.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, ListBox, Select, ToggleButton, ToggleButtonGroup, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {ListRow, ListRowSkeleton, RowList} from "../data/ListRow.tsx";
import {DomainName} from "../data/DomainName.tsx";
import {shortName} from "../data/domainParts.ts";
import {ConfirmFrame} from "../dialog/ConfirmFrame.tsx";
import {PrimaryButton} from "../forms/PrimaryButton.tsx";
import {SectionEmpty} from "../feedback/SectionEmpty.tsx";
import {SectionError} from "../feedback/SectionError.tsx";
import {useErrorText} from "../feedback/errorText.ts";
import {PageHeader} from "../shell/PageHeader.tsx";
import {RequestedName} from "./RequestedName.tsx";

// /unblock-requests (P4b 10.5, 14.2): what people wrote on the block page of the account's profiles. A row: the name, the message, the Endpoint,
// the profile and the time; Allow writes a Bypass rule for the name through the profile's guard and the request is handled, Dismiss puts it out
// of the inbox. The name is never cut at its end, and Allow asks once more for a name too long to have been shown whole (RequestedName.tsx).
// The inbox shows the open ones (new and read); Handled and Dismissed are a tab each. A request that is new is marked read by the
// person's own press ("Mark read"), never by the page being opened, so the counter of the sidebar says what nobody has looked at.

type Filter = "open" | "handled" | "dismissed";
const FILTERS: readonly Filter[] = ["open", "handled", "dismissed"];
const EXPIRIES = ["forever", "1h", "1d", "1w", "1m"] as const;
type Expiry = (typeof EXPIRIES)[number];

export function UnblockRequestsScreen() {
  const t = useTranslations("rules");
  const c = useTranslations("common");
  const format = useAppFormat();
  const errorText = useErrorText();
  const [filter, setFilter] = useState<Filter>("open");
  const [expiry, setExpiry] = useState<Expiry>("forever");
  const [confirming, setConfirming] = useState<UnblockRequest | null>(null);
  const list = useUnblockRequests(filter);
  const profiles = useProfiles();
  const endpoints = useEndpoints();
  const patch = usePatchUnblock();
  const allow = useAllowUnblock();
  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const newCount = list.data?.pages[0]?.new_count ?? 0;
  const profileName = useMemo(() => new Map((profiles.data ?? []).map((p) => [p.id, p.name])), [profiles.data]);
  const endpointName = useMemo(() => new Map(flattenEndpoints(endpoints.data).map((e) => [e.id, e.name])), [endpoints.data]);

  const fail = (error: unknown) => void toast.danger(errorText(error));

  function markRead(row: UnblockRequest) {
    patch.mutate({id: row.id, status: "read"}, {onError: fail});
  }
  function dismiss(row: UnblockRequest) {
    patch.mutate({id: row.id, status: "dismissed"}, {onError: fail});
  }
  function pressAllow(row: UnblockRequest) {
    if (shortName(row.qname) === null) allowName(row);
    else setConfirming(row);
  }
  function allowName(row: UnblockRequest) {
    setConfirming(null);
    allow.mutate(
      {id: row.id, profileId: row.profile_id, ...(expiry === "forever" ? {} : {expiresIn: expiry})},
      {onSuccess: () => void toast.success(t("unblock.allowed", {name: row.qname})), onError: fail},
    );
  }

  return (
    <div data-screen="unblock-requests">
      <PageHeader icon="inbox" title={t("unblock.title")} subtitle={t("unblock.subtitle")} />
      <div className="flex w-full max-w-4xl flex-col gap-4 pb-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <ToggleButtonGroup
            aria-label={t("unblock.filters.label")}
            selectionMode="single"
            disallowEmptySelection
            selectedKeys={[filter]}
            onSelectionChange={(keys) => {
              const next = [...keys][0];
              if (typeof next === "string" && (FILTERS as readonly string[]).includes(next)) setFilter(next as Filter);
            }}
          >
            {FILTERS.map((f, index) => (
              <ToggleButton key={f} id={f} data-testid={`unblock-filter-${f}`}>
                {index > 0 ? <ToggleButtonGroup.Separator /> : null}
                {t(`unblock.filters.${f}`)}
                {f === "open" && newCount > 0 ? <span className="bg-accent text-accent-foreground ms-2 rounded-full px-2 text-xs">{format.number(newCount)}</span> : null}
              </ToggleButton>
            ))}
          </ToggleButtonGroup>
          <Select aria-label={t("unblock.allowFor.label")} variant="secondary" value={expiry} onChange={(key) => typeof key === "string" && setExpiry(key as Expiry)} className="w-52">
            <Select.Trigger>
              <Select.Value />
              <Select.Indicator />
            </Select.Trigger>
            <Select.Popover>
              <ListBox aria-label={t("unblock.allowFor.label")}>
                {EXPIRIES.map((e) => (
                  <ListBox.Item key={e} id={e} textValue={t(`unblock.allowFor.${e}`)}>
                    {t(`unblock.allowFor.${e}`)}
                    <ListBox.ItemIndicator />
                  </ListBox.Item>
                ))}
              </ListBox>
            </Select.Popover>
          </Select>
        </div>

        {list.isError && !list.data ? (
          <SectionError error={list.error} onRetry={() => void list.refetch()} />
        ) : list.isPending ? (
          <div role="status" aria-label={t("unblock.loading")} className="flex flex-col gap-2">
            {[0, 1, 2].map((i) => (
              <ListRowSkeleton key={i} />
            ))}
          </div>
        ) : rows.length === 0 ? (
          <SectionEmpty icon="inbox" title={t(`unblock.empty.${filter}.title`)} description={t(`unblock.empty.${filter}.text`)} />
        ) : (
          <RowList aria-label={t("unblock.title")}>
            {rows.map((row) => (
              <ListRow
                key={row.id}
                icon={<Icon name="inbox" className="size-5" />}
                title={
                  <span className="flex items-start gap-2">
                    <span className="min-w-0">
                      <RequestedName name={row.qname} />
                    </span>
                    {row.status === "new" ? <span className="bg-accent text-accent-foreground shrink-0 rounded-full px-2 text-xs">{t("unblock.status.new")}</span> : null}
                  </span>
                }
                subtitle={row.message ? row.message : t("unblock.noMessage")}
                counters={
                  <span className="text-muted flex flex-wrap items-center gap-x-3 text-xs" data-testid="unblock-meta">
                    <span>{endpointName.get(row.endpoint_id) ?? t("unblock.unknownEndpoint")}</span>
                    <span>{profileName.get(row.profile_id) ?? t("unblock.unknownProfile")}</span>
                    <span>{format.dateTime(row.created_at)}</span>
                  </span>
                }
                trailing={
                  row.status === "new" || row.status === "read" ? (
                    <div className="flex flex-wrap items-center gap-2">
                      {row.status === "new" ? (
                        <Button size="sm" variant="tertiary" isDisabled={patch.isPending} aria-label={`${t("unblock.markRead")}: ${row.qname}`} onPress={() => markRead(row)}>
                          {t("unblock.markRead")}
                        </Button>
                      ) : null}
                      <Button size="sm" variant="tertiary" isDisabled={patch.isPending} aria-label={`${t("unblock.dismiss")}: ${row.qname}`} onPress={() => dismiss(row)}>
                        {t("unblock.dismiss")}
                      </Button>
                      <PrimaryButton size="sm" isDisabled={allow.isPending} aria-label={`${t("unblock.allow")}: ${row.qname}`} onPress={() => pressAllow(row)}>
                        {t("unblock.allow")}
                      </PrimaryButton>
                    </div>
                  ) : (
                    <span className="text-muted text-xs">{t(`unblock.status.${row.status}`)}</span>
                  )
                }
                // The name takes the width it can: the counters and three buttons share its line only in the widest list.
                roomy
                stacked
                wrapTitle
              />
            ))}
          </RowList>
        )}
        {list.hasNextPage ? (
          <Button variant="secondary" className="self-center" isDisabled={list.isFetchingNextPage} onPress={() => void list.fetchNextPage()}>
            {t("unblock.more")}
          </Button>
        ) : null}
      </div>
      <ConfirmFrame
        isOpen={confirming !== null}
        onOpenChange={(open) => {
          if (!open) setConfirming(null);
        }}
        title={t("unblock.confirm.title")}
        status="warning"
        footer={
          <>
            <Button slot="close" variant="tertiary">
              {c("cancel")}
            </Button>
            <PrimaryButton isDisabled={allow.isPending} onPress={() => confirming && allowName(confirming)}>
              {t("unblock.allow")}
            </PrimaryButton>
          </>
        }
      >
        {confirming ? (
          <div className="flex flex-col gap-3" data-testid="allow-confirm">
            <p className="text-muted text-sm">{t("unblock.confirm.text")}</p>
            <p className="text-base">
              <DomainName name={confirming.qname} />
            </p>
          </div>
        ) : null}
      </ConfirmFrame>
    </div>
  );
}
