// One flag per Analytics page. The routes exist but hold only a "coming soon" stub until P5 builds them, so
// the sidebar (and the link on an endpoint row) offers a page only when its flag is true. The P5 C packages
// turn their own flag on in the same commit that replaces the stub; when all three are on the group is whole.
export type AnalyticsPages = {
  statistics: boolean;
  activityLog: boolean;
  domainTest: boolean;
};

export const ANALYTICS_PAGES: AnalyticsPages = {
  statistics: false,
  activityLog: false,
  domainTest: false,
};
