"use client";

import {useProfiles, type Profile} from "@ctrlz/api-client/hooks/profiles.ts";
import {searchTerm, useFolders, useRules, type Rule} from "@ctrlz/api-client/hooks/rules.ts";
import {Button, Description, Radio, RadioGroup} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useEffect, useMemo, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {parseRuleDialog} from "../../dialog/dialogValues.ts";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {RuleDialog} from "../../profiles/rules/RuleDialog.tsx";
import {clearRuleDraftDomain, setRuleDraftDomains} from "../../profiles/rules/ruleDraft.ts";
import {Chosen, Picker} from "../StatsRuleHost.tsx";
import {entryOffers} from "./logModel.ts";
import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";

// The rule dialogs of the Activity Log (spec p5-analytics 8.7). All of them end in P2's own `RuleDialog`, `ruleDialog=add-edit-rule[:id]`, so every
// check, lock and quota of P2 applies and nothing is posted here. The names wait in `ruleDraft` for the one opening and never reach the address.
//
//  - `create`: Create rule of a selection. The distinct names (at most 100), a choice of profile, then the dialog with one tag for each name.
//  - `entry`: Edit log entry (T-302). A row decided by a rule that still exists opens that rule. Any other row offers the name, a wildcard over its
//    parent and the parent, then the profile it was made under (or a choice when that one is gone), then the dialog with the chosen name as a tag
//    that can still be edited before saving. No log row is ever changed.

export type RuleRequest =
  | {kind: "create"; domains: string[]; preferredProfile: string | null}
  | {kind: "entry"; row: AnalyticsLogRow}
  | {kind: "existing"; profileId: string; ruleId: string; hint: string};

function Offers({name, onPick, onClose}: {name: string; onPick: (pattern: string) => void; onClose: () => void}) {
  const t = useTranslations("analytics");
  const c = useTranslations("common");
  const offers = useMemo(() => entryOffers(name), [name]);
  const [choice, setChoice] = useState(offers[0]!.pattern);
  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      title={t("log.entry.title")}
      footer={
        <>
          <Button variant="tertiary" onPress={onClose}>
            {c("cancel")}
          </Button>
          <PrimaryButton onPress={() => onPick(choice)}>{t("log.entry.continue")}</PrimaryButton>
        </>
      }
    >
      <div className="flex flex-col gap-3" data-testid="entry-offers">
        <p className="text-muted text-sm">{t("log.entry.text")}</p>
        <RadioGroup aria-label={t("log.entry.choose")} value={choice} onChange={setChoice}>
          {offers.map((o) => (
            <Radio key={o.id} value={o.pattern}>
              <Radio.Content className="min-w-0 items-start">
                <Radio.Control className="mt-0.5">
                  <Radio.Indicator />
                </Radio.Control>
                {/* Plain wrapping and not DomainName: this is the radio's accessible name, which a box inside it would split with a space. */}
                <Tech className="min-w-0 [overflow-wrap:anywhere]">{o.pattern}</Tech>
              </Radio.Content>
              <Description>{t(`log.entry.offer.${o.id}`)}</Description>
            </Radio>
          ))}
        </RadioGroup>
      </div>
    </DialogFrame>
  );
}

/** A rule that decided a row, found by its id in its profile's list (searched by the name the row carries, then page after page until it ends). */
function ExistingRule({profileId, ruleId, hint, onClose}: {profileId: string; ruleId: string; hint: string; onClose: () => void}) {
  const profiles = useProfiles();
  const profile = profiles.data?.find((p) => p.id === profileId);
  const folders = useFolders(profileId);
  const list = useRules(profileId, {q: searchTerm(hint)});
  const found: Rule | undefined = list.rules.find((r) => r.id === ruleId);
  const {hasNextPage, isFetchingNextPage, isError, fetchNextPage} = list;
  useEffect(() => {
    if (!found && hasNextPage && !isFetchingNextPage && !isError) void fetchNextPage();
  }, [found, hasNextPage, isFetchingNextPage, isError, fetchNextPage]);
  const rule: Rule | undefined | false | "failed" = found ?? (isError ? "failed" : list.isSuccess && !hasNextPage ? false : undefined);
  return (
    <RuleDialog
      profileId={profileId}
      profileName={profile?.name ?? ""}
      isOpen
      onClose={onClose}
      rule={rule}
      onRetry={() => void (hasNextPage ? fetchNextPage() : list.refetch())}
      folders={folders.data ?? []}
    />
  );
}

export function ActivityRuleHost({request, onDone}: {request: RuleRequest | null; onDone: () => void}) {
  // The screen opens the URL dialog with the request (as Statistics does), so Back and Escape close every step at once. The steps before P2's
  // dialog (the offers, the choice of profile) are shown under that same parameter, and the parent gives each request its own `key`.
  const dialog = useUrlDialog("ruleDialog");
  const parsed = parseRuleDialog(dialog.value);
  const opened = parsed?.kind === "rule" ? parsed : null;
  const open = opened !== null;
  const [pattern, setPattern] = useState<string | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const profiles = useProfiles({enabled: open && request !== null && request.kind !== "existing"});

  // Back or Escape takes the parameter away with no click of ours: the next opening starts at its first step again.
  if (!open && (profile || pattern !== null)) {
    setProfile(null);
    setPattern(null);
  }
  if (!request || !opened) return null;

  const close = () => {
    setPattern(null);
    setProfile(null);
    clearRuleDraftDomain();
    dialog.close();
    onDone();
  };

  if (request.kind === "existing") {
    return opened.ruleId === request.ruleId ? <ExistingRule profileId={request.profileId} ruleId={request.ruleId} hint={request.hint} onClose={close} /> : null;
  }
  if (opened.ruleId !== null) return null;

  if (request.kind === "entry" && pattern === null) {
    return (
      <Offers
        name={request.row.qname}
        onPick={(p) => {
          setRuleDraftDomains([p]);
          setPattern(p);
        }}
        onClose={close}
      />
    );
  }

  // The profile a row was decided under is used as it is while it still exists. Otherwise, and for a selection, the person picks.
  const rowProfile = request.kind === "entry" && request.row.profile_id && !request.row.profile_deleted ? request.row.profile_id : null;
  const given = rowProfile ? (profiles.data?.find((p) => p.id === rowProfile) ?? null) : null;
  const chosen = profile ?? given;
  if (chosen) return <Chosen profile={chosen} onClose={close} />;
  if (rowProfile && profiles.isPending) return null;

  const domains = request.kind === "create" ? request.domains : [pattern!];
  return (
    <Picker
      domain={domains.length === 1 ? domains[0]! : null}
      profiles={profiles}
      preferred={request.kind === "create" ? request.preferredProfile : (request.row.profile_id ?? null)}
      onPick={(p) => {
        setRuleDraftDomains(domains);
        setProfile(p);
      }}
      onClose={close}
    />
  );
}
