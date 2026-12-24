import {cookies} from "next/headers";
import {getTranslations} from "next-intl/server";
import type {ReactNode} from "react";

import {adminNav, adminUserMenu} from "../../../nav.ts";
import {AdminShellFrame} from "@ctrlz/ui/admin/shell/AdminShellFrame.tsx";

// The admin shell, as a function of the request. Used by (shell)/layout.tsx and by not-found.tsx, which renders
// inside the shell for a visitor who has an admin session cookie.
export async function AdminShell({children}: {children: ReactNode}) {
  const [t, n, o, c, p, store] = await Promise.all([getTranslations("admin"), getTranslations("nodes"), getTranslations("ops"), getTranslations("catalog"), getTranslations("p7"), cookies()]);
  // The first byte already has the sidebar as the admin left it (T-114), so it does not flash open.
  const defaultSidebarOpen = store.get("sidebar_state")?.value !== "false";

  const nav = adminNav({
    overview: n("nav.overview"),
    nodes: n("nav.nodes"),
    pair: n("nav.pair"),
    domain: n("nav.domain"),
    certificates: o("nav.certificates"),
    catalog: c("nav.catalog"),
    updates: o("nav.updates"),
    locations: n("nav.locations"),
    xray: n("nav.xray"),
    users: t("nav.users"),
    invites: t("nav.invites"),
    claims: p("nav.claims"),
    plans: p("nav.plans"),
    announcements: p("nav.announcements"),
    feedback: p("nav.feedback"),
    sms: t("nav.sms"),
    backup: p("nav.backup"),
    upgrade: p("nav.upgrade"),
    settings: t("nav.settings"),
    audit: t("nav.audit"),
    docs: t("nav.docs"),
  });
  const userMenu = adminUserMenu({account: t("userMenu.account"), logout: t("userMenu.logout")});

  return (
    <AdminShellFrame nav={nav} userMenu={userMenu} defaultSidebarOpen={defaultSidebarOpen}>
      {children}
    </AdminShellFrame>
  );
}
