import type {AdminUserMenuItem} from "@ctrlz/ui/admin/shell/userMenu.ts";
import type {NavItem} from "@ctrlz/ui/shell/nav.ts";

// Spec 13 and p4-nodes 10.1. The admin's sidebar and its user menu, as data, built by the server layout with its own translator. Twenty
// pages, no groups, no counters, no bell and no profile switcher. Icons are general ones of the allowlist: users, invite, sms, settings,
// audit, and for P4 overview, nodes, pair and domain. P6 adds two (p6-ops 10.2): Certificates after Domain, and Updates after Xray, which
// stands for its three pages (updates, bundles and trust) and is current on all of them. P6 CAT A0 adds Catalogue after Locations (`/catalog`, one page of seven tabs).

export type AdminNavLabels = {overview: string; nodes: string; pair: string; domain: string; certificates: string; catalog: string; updates: string; locations: string; xray: string; users: string; invites: string; claims: string; plans: string; announcements: string; feedback: string; sms: string; backup: string; upgrade: string; settings: string; audit: string; docs: string};

export function adminNav(l: AdminNavLabels): NavItem[] {
  return [
    {kind: "link", id: "overview", href: "/overview", label: l.overview, icon: "overview"},
    {kind: "link", id: "nodes", href: "/nodes", label: l.nodes, icon: "nodes"},
    {kind: "link", id: "pair", href: "/pair", label: l.pair, icon: "pair"},
    {kind: "link", id: "domain", href: "/domain", label: l.domain, icon: "domain"},
    {kind: "link", id: "certificates", href: "/certificates", label: l.certificates, icon: "shield"},
    {kind: "link", id: "locations", href: "/locations", label: l.locations, icon: "globe"},
    {kind: "link", id: "catalog", href: "/catalog", label: l.catalog, icon: "services"},
    {kind: "link", id: "xray", href: "/xray", label: l.xray, icon: "download"},
    {kind: "link", id: "updates", href: "/updates", label: l.updates, icon: "inbox"},
    {kind: "link", id: "users", href: "/users", label: l.users, icon: "users"},
    {kind: "link", id: "invites", href: "/invites", label: l.invites, icon: "invite"},
    {kind: "link", id: "claims", href: "/claims", label: l.claims, icon: "shield"},
    {kind: "link", id: "plans", href: "/plans", label: l.plans, icon: "services"},
    {kind: "link", id: "announcements", href: "/announcements", label: l.announcements, icon: "bell"},
    {kind: "link", id: "feedback", href: "/feedback", label: l.feedback, icon: "inbox"},
    {kind: "link", id: "sms", href: "/sms", label: l.sms, icon: "sms"},
    {kind: "link", id: "backup", href: "/backup", label: l.backup, icon: "download"},
    {kind: "link", id: "upgrade", href: "/upgrade", label: l.upgrade, icon: "upload"},
    {kind: "link", id: "settings", href: "/settings", label: l.settings, icon: "settings"},
    {kind: "link", id: "audit", href: "/audit", label: l.audit, icon: "audit"},
    // The technical documents of P7 (p7-admin-ops 11.2) end the list: they are read, not worked in, and they have no page of their own beside the tree under /docs.
    {kind: "link", id: "docs", href: "/docs", label: l.docs, icon: "runbook"},
  ];
}

/**
 * The menu on the username in `Sidebar.Footer`. Account opens a state-only dialog (a password is typed in it, so it is
 * never bound to the URL) and Log out asks for confirmation, then ends the session.
 */
export type AdminUserMenuLabels = {account: string; logout: string};

export function adminUserMenu(l: AdminUserMenuLabels): AdminUserMenuItem[] {
  return [
    {id: "account", label: l.account, icon: "account"},
    {id: "logout", label: l.logout, icon: "logout"},
  ];
}

// P7 A3 adds six (p7-admin-ops 13): IP claims, Plans, Announcements and Feedback after Invites, and Backup and Upgrade before Settings. A user's own page (`/users/<id>`) is current under Users; the Erasures page is reached from Users and has no entry of its own.
