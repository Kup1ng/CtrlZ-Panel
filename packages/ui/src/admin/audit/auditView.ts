import type {AuditRow} from "@ctrlz/api-client/admin/hooks/audit.ts";

// What the audit page knows about the rows it shows (spec 13.5). The actions are the registry of internal/auth/audit (AdminEvents), in the
// order the filter lists them: a person's own accounts first, then the settings, then the nodes. A row whose action is not here (a newer
// server, an event of a retired version) is shown with its raw name; the filter is a list of the known names (spec 13.5), so such a row cannot be isolated by it.
// The words of each action and of each param name are `audit.actions.<group>.<name>` and `audit.params.<key>` in the admin messages.

export const AUDIT_ACTIONS = [
  "admin.login",
  "admin.logout",
  "admin.login_failed",
  "admin.password_change",
  "admin.totp_enroll",
  "admin.totp_fresh",
  "admin.notices_ack",
  "admin.bootstrap",
  "admin.password_reset_cli",
  "admin.totp_reset_cli",
  "admin.unlock_cli",
  "user.create",
  "user.password_reissue",
  "invite.create",
  "invite.revoke",
  "registration.mode_change",
  "webauthn.config_change",
  "sms.gateway_change",
  "sms.routing_change",
  "sms.template_change",
  "sms.limits_change",
  "sms.test_send",
  "key.rotated",
  "key.declared_lost",
  "key.rekeyed",
  "alert.ack",
  "node_enrollment.create",
  "node_enrollment.confirm",
  "node_enrollment.reject",
  "node_enrollment.source",
  "node.approve",
  "node.revoke",
  "node.remove",
  "node.addresses_change",
  "node.update",
  "node.dns_request",
  "node.resolver_update",
  "node.bind_change",
  "pair.create",
  "pair.update",
  "pair.delete",
  "settings.global_pair",
  "settings.free_dns",
  "settings.domain",
  "settings.proxy",
  "certificate.upload",
  "certificate.retire",
  "certificate.serve",
  "certificate.automatic",
  "xray_config.create",
  "xray_config.update",
  "xray_config.delete",
  "xray_config.reveal",
  "xray_config.copy",
  "acme.settings",
  "acme.terms_accepted",
  "acme.account_deactivate",
  "acme.issue",
  "certificate.revoke",
  "bundle.upload",
  "bundle.activate",
  "bundle.rollback",
  "node.bundle_fetch",
  "node.target",
  "update.class",
  "catalog.source",
  "catalog.request",
  "catalog.override_add",
  "catalog.override_delete",
  "claim.suspend",
  "claim.lift",
  "claim.admin_add",
  "claim.admin_delete",
  "plan.create",
  "plan.update",
  "plan.delete",
  "plan.default",
  "tenant.suspend",
  "tenant.activate",
  "tenant.delete",
  "tenant.undelete",
  "endpoint.hold",
  "user.reset",
  "user.logout",
  "profile.unlock_admin",
  "invite.renew",
  "tenant.plan_change",
  "tenant.caps_change",
  "announcement.create",
  "announcement.update",
  "announcement.cancel",
  "settings.maintenance",
  "feedback.status",
  "feedback.reply",
  "backup.recipients",
  "user.unlock",
  "key.policy_rotated",
  "key.backup_rotated",
  "key.hub_identity_rotated",
  "tenant.restore",
  "system.restore",
  "user.phone_settled",
  "user.phone_change_request",
  "user.phone_change_cancel",
  "release.upgraded",
  "release.rolled_back",
  "os.upgraded",
] as const;

const KNOWN_ACTIONS: ReadonlySet<string> = new Set(AUDIT_ACTIONS);

/** The message path of an action's words, or null for a name this page does not know. Names have one dot, which a message key cannot hold. */
export function actionMessageKey(action: string): string | null {
  if (!KNOWN_ACTIONS.has(action)) return null;
  const dot = action.indexOf(".");
  return `audit.actions.${action.slice(0, dot)}.${action.slice(dot + 1)}`;
}

/** The param names that have words in the messages (internal/auth/audit json tags); any other name is shown as it came. */
export const AUDIT_PARAM_KEYS: ReadonlySet<string> = new Set([
  "accepted_unknown", "audience", "automatic", "auto_admin", "auto_panel", "banner", "before_clear", "bound", "bound_ip", "ca", "change_id", "changed", "class", "cleared", "count", "credentials", "database_cleared", "dns_changed", "eab_changed", "endpoint_id", "enabled", "failed", "fetch", "fields", "for", "fragment_changed",
  "from", "from_analytics", "from_config_id", "from_enabled", "from_grant_width", "from_rp", "from_zone", "grace_days", "graced", "groups", "hosts_changed", "kept", "key",
  "key_number", "kind", "left", "locale", "locations_lost", "make_global", "max_api_tokens", "max_authorized_ips", "max_clients_per_endpoint", "max_endpoints", "max_ip_claims", "max_log_rows_per_day", "max_profiles", "max_publishes_per_hour", "max_realtime_sessions", "max_rules_per_profile", "max_rules_per_request", "max_wildcards_per_profile", "method", "mode", "name", "new", "new_ip", "new_masked", "node_id", "old", "old_dns_ip", "old_free_bind_ip", "old_free_ip", "old_ip", "old_proxy_ip",
  "prefix_len", "previous", "priority", "probe_urls", "proxy_blocked", "proxy_changed", "purpose", "qps", "reason", "reboot_required", "renamed", "revoked_sessions", "rewritten", "released_claim_ids", "released_tenant_ids", "rows", "rules", "severity", "size_bytes", "slot", "started", "suspended_at_once", "tag", "tenant_id", "to",
  "to_analytics", "to_enabled", "to_grant_width", "to_rp", "to_zone", "transition_days", "ttl_hours", "upstreams", "user_id", "users", "valkey_cleared", "version", "via",
  "was_expired", "panel_source",
]);

export const PARAM_VALUE_MAX_CHARS = 120;
export const PARAMS_MAX_SHOWN = 12;

export type ParamPart = {key: string; value: string | number | boolean};

/**
 * One part per param, in the order the server sent: scalars as they are, lists joined with a comma. A text value is cut at a bound so one long
 * row cannot push the grid wide, and at most PARAMS_MAX_SHOWN parts are returned; `hidden` says how many were left out. All of it is text for
 * React to escape, never markup.
 */
export function paramParts(params: AuditRow["params"]): {parts: ParamPart[]; hidden: number} {
  const all = Object.entries(params as Record<string, unknown>).map(([key, raw]): ParamPart => {
    if (typeof raw === "boolean" || typeof raw === "number") return {key, value: raw};
    const text = Array.isArray(raw) ? raw.join(",") : String(raw);
    return {key, value: text.length > PARAM_VALUE_MAX_CHARS ? `${text.slice(0, PARAM_VALUE_MAX_CHARS)}…` : text};
  });
  return {parts: all.slice(0, PARAMS_MAX_SHOWN), hidden: Math.max(0, all.length - PARAMS_MAX_SHOWN)};
}
