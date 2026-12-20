import {ANALYTICS_PAGES, type AnalyticsPages} from "./analyticsPages.ts";
import type {NavItem, NavLink} from "./nav.ts";

// The tenant panel's sidebar (WF "اسکلت": Profiles and Endpoints with counters,
// Analytics and Preferences that open). Labels come from the `shell.nav.*` keys.

export type PanelNavLabels = {
  profiles: string;
  endpoints: string;
  unblock: string;
  analytics: string;
  statistics: string;
  activityLog: string;
  domainTest: string;
  preferences: string;
  account: string;
  api: string;
  logout: string;
};

export function panelNav(l: PanelNavLabels, pages: AnalyticsPages = ANALYTICS_PAGES): NavItem[] {
  // A page that is only a stub is not offered; a group with no page left is not offered either.
  const analytics: NavLink[] = [];
  if (pages.statistics) analytics.push({kind: "link", id: "statistics", href: "/analytics/statistics", label: l.statistics, icon: "statistics"});
  if (pages.activityLog) analytics.push({kind: "link", id: "activity-log", href: "/analytics/activity-log", label: l.activityLog, icon: "activityLog"});
  if (pages.domainTest) analytics.push({kind: "link", id: "domain-test", href: "/analytics/domain-test", label: l.domainTest, icon: "domainTest"});
  return [
    {kind: "link", id: "profiles", href: "/profiles", label: l.profiles, icon: "profiles", countKey: "profiles"},
    {kind: "link", id: "endpoints", href: "/endpoints", label: l.endpoints, icon: "endpoints", countKey: "endpoints"},
    // The inbox of the branded block page (P4b 14.2); its counter is the new requests, and is left out while there are none.
    {kind: "link", id: "unblock-requests", href: "/unblock-requests", label: l.unblock, icon: "inbox", countKey: "unblock"},
    ...(analytics.length > 0 ? [{kind: "group" as const, id: "analytics", label: l.analytics, icon: "analytics" as const, items: analytics}] : []),
    {
      kind: "group",
      id: "preferences",
      label: l.preferences,
      icon: "preferences",
      items: [
        {kind: "link", id: "account", href: "/preferences/account", label: l.account, icon: "account"},
        {kind: "link", id: "api", href: "/preferences/api", label: l.api, icon: "api"},
        {kind: "action", id: "logout", label: l.logout, icon: "logout"},
      ],
    },
  ];
}
