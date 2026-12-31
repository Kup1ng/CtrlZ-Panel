import {describe, expect, it} from "vitest";

import {flattenLinks, groupsHolding, isCurrentPath} from "./nav.ts";
import {ANALYTICS_PAGES} from "./analyticsPages.ts";
import {panelNav, type PanelNavLabels} from "./panelNav.ts";

const labels: PanelNavLabels = {
  profiles: "Profiles",
  endpoints: "Endpoints",
  unblock: "Unblock requests",
  analytics: "Analytics",
  statistics: "Statistics",
  activityLog: "Activity log",
  domainTest: "Domain test",
  preferences: "Preferences",
  account: "Account",
  api: "API",
  logout: "Log out",
};

describe("isCurrentPath", () => {
  it("matches the page and its children, not a lookalike", () => {
    expect(isCurrentPath("/profiles", "/profiles")).toBe(true);
    expect(isCurrentPath("/profiles/abc", "/profiles")).toBe(true);
    expect(isCurrentPath("/profiles-old", "/profiles")).toBe(false);
    expect(isCurrentPath("/", "/profiles")).toBe(false);
  });
});

describe("panelNav", () => {
  // Every Analytics page is built, so by default the sidebar offers all three; a flag that is off keeps its page out of the sidebar.
  const allOn = {statistics: true, activityLog: true, domainTest: true};
  const nav = panelNav(labels, allOn);

  it("has the entries of WF: Profiles, Endpoints, then the unblock inbox of P4b, Analytics once its pages exist, Preferences", () => {
    expect(nav.map((i) => i.id)).toEqual(["profiles", "endpoints", "unblock-requests", "analytics", "preferences"]);
  });

  it("offers a page exactly when its shipped flag is on", () => {
    const shipped = panelNav(labels);
    const links = flattenLinks(shipped).map((l) => l.href);
    for (const [key, href] of [
      ["statistics", "/analytics/statistics"],
      ["activityLog", "/analytics/activity-log"],
      ["domainTest", "/analytics/domain-test"],
    ] as const) {
      expect(links.includes(href)).toBe(ANALYTICS_PAGES[key]);
    }
    expect(shipped.some((i) => i.id === "analytics")).toBe(Object.values(ANALYTICS_PAGES).some(Boolean));
  });

  it("offers one Analytics page at a time, and the group only while it holds one", () => {
    const one = panelNav(labels, {statistics: true, activityLog: false, domainTest: false});
    const group = one.find((i) => i.id === "analytics");
    expect(group?.kind === "group" ? group.items.map((i) => i.id) : []).toEqual(["statistics"]);
    expect(panelNav(labels, {statistics: false, activityLog: false, domainTest: false}).some((i) => i.id === "analytics")).toBe(false);
  });

  it("puts Log out in Preferences as an action, never a link", () => {
    const prefs = nav.find((i) => i.id === "preferences");
    expect(prefs?.kind).toBe("group");
    const logout = prefs?.kind === "group" ? prefs.items.find((i) => i.id === "logout") : undefined;
    expect(logout?.kind).toBe("action");
  });

  it("gives every link a locale-free absolute path", () => {
    for (const link of flattenLinks(nav)) expect(link.href).toMatch(/^\/[a-z-/]+$/);
  });

  it("matches the routes of spec 8.9", () => {
    expect(flattenLinks(nav).map((l) => l.href)).toEqual([
      "/profiles",
      "/endpoints",
      "/unblock-requests",
      "/analytics/statistics",
      "/analytics/activity-log",
      "/analytics/domain-test",
      "/preferences/account",
      "/preferences/api",
    ]);
  });

  it("opens the group that holds the current page", () => {
    expect(groupsHolding(nav, "/analytics/activity-log")).toEqual(["analytics"]);
    expect(groupsHolding(nav, "/preferences/api")).toEqual(["preferences"]);
    expect(groupsHolding(nav, "/profiles")).toEqual([]);
  });
});
