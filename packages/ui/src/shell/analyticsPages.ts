// One flag per Analytics page: the sidebar (and the link on an endpoint row) offers a page only when its flag is true, so a page whose route is
// still a stub can stay out of reach. All three pages are built (P5 C12 and C6), so every flag is on and no stub is left; a flag stays for a
// page that a later phase adds before it is ready.
export type AnalyticsPages = {
  statistics: boolean;
  activityLog: boolean;
  domainTest: boolean;
};

export const ANALYTICS_PAGES: AnalyticsPages = {
  statistics: true,
  activityLog: true,
  domainTest: true,
};
