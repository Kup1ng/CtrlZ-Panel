import {describe, expect, it} from "vitest";

import {ADMIN_ROUTES} from "@ctrlz/ui/testing/routes.ts";

import {adminNav, type AdminNavLabels} from "./nav.ts";

const labels: AdminNavLabels = {
  overview: "Overview", nodes: "Nodes", pair: "Pair", domain: "Domain", certificates: "Certificates", catalog: "Catalog", updates: "Updates", locations: "Locations", xray: "Xray",
  users: "Users", invites: "Invites", claims: "IP claims", plans: "Plans", announcements: "Announcements", feedback: "Feedback", sms: "SMS", backup: "Backup", upgrade: "Upgrade",
  settings: "Settings", audit: "Audit", docs: "Technical documents",
};

describe("adminNav", () => {
  const nav = adminNav(labels);

  it("points every entry at a page of the admin app", () => {
    for (const item of nav) {
      expect(item.kind, item.id).toBe("link");
      if (item.kind === "link") expect(ADMIN_ROUTES, item.id).toContain(item.href);
    }
  });

  it("ends with the technical documents, which open the index of /docs", () => {
    const last = nav[nav.length - 1]!;
    expect(last).toMatchObject({kind: "link", id: "docs", href: "/docs", label: "Technical documents"});
  });

  it("has no id twice", () => {
    const ids = nav.map((item) => item.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});
