"use client";

import {useFolders} from "@ctrlz/api-client/hooks/rules.ts";
import {useProfiles, type Profile} from "@ctrlz/api-client/hooks/profiles.ts";
import {Button, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {DomainName} from "../data/DomainName.tsx";
import {parseRuleDialog} from "../dialog/dialogValues.ts";
import {DialogFrame} from "../dialog/DialogFrame.tsx";
import {useUrlDialog} from "../dialog/useUrlDialog.ts";
import {SectionError} from "../feedback/SectionError.tsx";
import {RuleDialog} from "../profiles/rules/RuleDialog.tsx";
import {clearRuleDraftDomain, setRuleDraftDomain} from "../profiles/rules/ruleDraft.ts";

// "Add custom rule" on a domain row (spec p5-analytics 8.5, T-283): P2's rule dialog, `ruleDialog=add-edit-rule`, with the domain and a profile
// picker in front of it. The rule is posted by P2's own dialog and route, so every check, lock and quota of P2 applies and nothing is repeated
// here. The domain waits in `ruleDraft` for the one opening, as it does when Choose Service hands one over, so it never reaches the address.

export function Picker({domain, profiles, preferred, onPick, onClose}: {domain: string | null; profiles: ReturnType<typeof useProfiles>; preferred: string | null; onPick: (p: Profile) => void; onClose: () => void}) {
  const t = useTranslations("analytics");
  const c = useTranslations("common");
  const list = [...(profiles.data ?? [])].sort((a, b) => Number(b.id === preferred) - Number(a.id === preferred));
  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      title={t("stats.rule.title")}
      footer={
        <Button variant="tertiary" onPress={onClose}>
          {c("cancel")}
        </Button>
      }
    >
      <div className="flex flex-col gap-3" data-testid="rule-profile-picker">
        {domain ? (
          <p className="text-sm">
            <DomainName name={domain} />
          </p>
        ) : null}
        <p className="text-muted text-sm">{t("stats.rule.text")}</p>
        {profiles.isPending ? (
          <div role="status" aria-label={t("stats.rule.loading")} className="flex flex-col gap-2">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : profiles.isError ? (
          <SectionError error={profiles.error} onRetry={() => void profiles.refetch()} />
        ) : list.length === 0 ? (
          <p className="text-sm" role="status">
            {t("stats.rule.none")}
          </p>
        ) : (
          <ul aria-label={t("stats.rule.choose")} className="flex flex-col gap-2">
            {list.map((p) => (
              <li key={p.id}>
                <Button fullWidth variant="secondary" className="justify-start" onPress={() => onPick(p)} data-testid={`rule-profile-${p.id}`}>
                  {p.name}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </DialogFrame>
  );
}

export function Chosen({profile, onClose}: {profile: Profile; onClose: () => void}) {
  const folders = useFolders(profile.id);
  return (
    <RuleDialog
      profileId={profile.id}
      profileName={profile.name}
      isOpen
      onClose={onClose}
      rule={folders.isError ? "failed" : folders.data ? null : undefined}
      onRetry={() => void folders.refetch()}
      folders={folders.data ?? []}
    />
  );
}

export function StatsRuleHost({domain, preferredProfile, onDone}: {domain: string | null; preferredProfile: string | null; onDone: () => void}) {
  const dialog = useUrlDialog("ruleDialog");
  const parsed = parseRuleDialog(dialog.value);
  const open = parsed?.kind === "rule" && parsed.ruleId === null;
  const [profile, setProfile] = useState<Profile | null>(null);
  const profiles = useProfiles({enabled: open});
  // Back or Escape takes the parameter away with no click of ours: the next opening starts at the picker again.
  if (!open && profile) setProfile(null);
  if (!open) return null;
  const close = () => {
    setProfile(null);
    clearRuleDraftDomain();
    dialog.close();
    onDone();
  };
  if (!profile) {
    return (
      <Picker
        domain={domain}
        profiles={profiles}
        preferred={preferredProfile}
        onClose={close}
        onPick={(p) => {
          if (domain) setRuleDraftDomain(domain);
          setProfile(p);
        }}
      />
    );
  }
  return <Chosen profile={profile} onClose={close} />;
}
