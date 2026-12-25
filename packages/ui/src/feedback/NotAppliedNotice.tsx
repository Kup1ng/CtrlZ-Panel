"use client";

import {pollEvery} from "@ctrlz/api-client/activity.ts";
import {profileDetailQuery, type Profile} from "@ctrlz/api-client/hooks/profiles.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Alert} from "@heroui/react";
import {useQuery} from "@tanstack/react-query";
import {useTranslations} from "next-intl";

import {Tech} from "../data/Tech.tsx";
import {profileHref} from "../profiles/profileRoutes.ts";

// p2-profiles 9.3 (T-403). The compiler works after the save has answered, so a profile it cannot compile is not a failed request: the
// person sees their change on screen while DNS keeps answering by the version before it. This says so, on every page of the profile, with
// the reason, until the next change that compiles.

export type NotApplied = NonNullable<Profile["not_applied"]>;

/** While the notice is up the person is putting it right: ask often, so it goes soon after the fix has compiled. */
export const NOTICE_POLL_MS = 5_000;
/** Without it, seldom: a change the compiler refuses shows on the open page within a minute, with no reload. */
export const QUIET_POLL_MS = 60_000;

/** The poll stops with nobody at the page, as every poll does (activity.ts): a request slides the session's idle limit. */
export const notAppliedPoll = (profile: Profile | undefined): number | false => pollEvery(profile?.not_applied ? NOTICE_POLL_MS : QUIET_POLL_MS)();

/** Mounted by the layout of a profile's pages. It shares the frame's query and only adds its own refetch interval to it. */
export function NotAppliedNotice({id}: {id: string}) {
  const {data} = useQuery({...profileDetailQuery(id), refetchInterval: (query) => notAppliedPoll(query.state.data)});
  return data?.not_applied ? <NotAppliedAlert id={id} problem={data.not_applied} /> : null;
}

export function NotAppliedAlert({id, problem}: {id: string; problem: NotApplied}) {
  const t = useTranslations("profiles");
  const format = useAppFormat();
  return (
    <Alert status="warning" role="status" data-testid="not-applied">
      <Alert.Indicator />
      <Alert.Content className="min-w-0">
        <Alert.Title>{t("notApplied.title")}</Alert.Title>
        <Alert.Description className="[overflow-wrap:anywhere]">
          {t("notApplied.text", {since: format.dateTime(problem.since)})}
          <br />
          {/* The suffix is the person's own domain: it is shown to them and to nobody else (alerts and logs never carry it). */}
          {/* The notice is on every tab, so the one reason that names a place to act in links to it: from Options or Services the rules
              are otherwise a tab to be found. */}
          {t.rich(`notApplied.reasons.${problem.reason}`, {
            suffix: problem.suffix ?? "",
            tech: (chunks) => <Tech>{chunks}</Tech>,
            rules: (chunks) => (
              <Link href={profileHref(id, "rules")} className="underline underline-offset-2">
                {chunks}
              </Link>
            ),
          })}
        </Alert.Description>
      </Alert.Content>
    </Alert>
  );
}
