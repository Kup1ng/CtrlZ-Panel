// Package facts is what a restore may not bring back (p7-admin-ops 9.7): the reader that takes the facts from the newest database there
// is, the pinned file they live in, and the replay that applies them to the restored database in one superuser transaction.
//
// Everything that reaches PostgreSQL goes through the Script seam, which the host tool fills with the `psql` verb of
// scripts/host-backup.sh (no Go file of the host names a container runtime, and a statement of the repository is a constant). The reader
// and the replay are therefore scripts: the reader is built here from constants (names of tables and columns written in this file),
// and the replay is replay.sql, an embedded constant whose only input is data, never text that becomes a statement: the facts reach
// it as one dollar-quoted literal that the Go side proves does not contain its own closing tag.
package facts

// Source is one fact: a table (or a filtered part of it) and the columns the restore needs from it.
type Source struct {
	// Name is the key of the fact in the file and in replay.sql.
	Name string
	// Table is the table of schema ctrlz.
	Table string
	// Cols are the columns taken, or nil for the whole row. A column that the schema of the database read lacks is left out and named
	// in the report, so a base of an older release and a database of a newer one both read (9.7: "the columns that their schema has").
	Cols []string
	// Where is a constant filter, or "".
	Where string
	// Order makes the file the same for the same database (the pinned hash and the golden vector depend on it).
	Order string
}

// Sources is the list of 9.7, in the order of the file. The first paragraph of the section is the whole rows, the second the facts by id.
// A table that is named in none of them has no fact, and restore.yaml (X8, package C1 part d) must say why that is right.
func Sources() []Source {
	return []Source{
		// Whole rows.
		{Name: "account_erasures", Table: "account_erasures", Order: "id"},
		{Name: "nodes", Table: "nodes", Order: "id"},
		{Name: "node_pairs", Table: "node_pairs", Order: "id"},
		{Name: "node_upstreams", Table: "node_upstreams", Order: "id"},
		{Name: "node_resolver_rules", Table: "node_resolver_rules", Order: "id"},
		{Name: "node_spki_retired", Table: "node_spki_retired", Order: "spki_sha256"},
		{Name: "bundles", Table: "bundles", Order: "id"},
		{Name: "node_bundle_wants", Table: "node_bundle_wants", Order: "node_id, kind"},
		{Name: "domain_settings", Table: "domain_settings", Order: "singleton"},
		{Name: "webauthn_config", Table: "webauthn_config", Order: "singleton"},
		{Name: "certificates", Table: "certificates", Order: "id"},
		{Name: "acme_accounts", Table: "acme_accounts", Order: "ca"},
		{Name: "certificate_revocations", Table: "certificate_revocations", Order: "certificate_id"},
		{Name: "acme_settings", Table: "acme_settings", Order: "singleton"},
		{Name: "catalog_revisions_rejected", Table: "catalog_revisions", Where: "state = 'rejected'", Order: "id"},
		{Name: "restore_phones", Table: "restore_phones", Order: "tenant_id, user_id, phone_e164"},
		{Name: "user_resets", Table: "user_resets", Order: "tenant_id, id"},
		{Name: "analytics_read_floors", Table: "analytics_read_floors", Order: "tenant_id, id"},
		{Name: "analytics_purges", Table: "analytics_purges", Order: "tenant_id, id"},
		{Name: "sms_gateways", Table: "sms_gateways", Order: "id"},
		{Name: "sms_provider_templates", Table: "sms_provider_templates", Order: "gateway_id, key, locale"},
		// catalog_overrides: the three never-proxied lists, the services that say iranian and the domains of those services.
		{Name: "catalog_overrides_lists", Table: "catalog_overrides", Where: "target IN ('no_redirect', 'protected', 'infra_denylist')", Order: "id"},
		{Name: "catalog_overrides_service", Table: "catalog_overrides", Where: `target = 'service' AND value @> '{"iranian": true}'`, Order: "id"},
		{Name: "catalog_overrides_domains", Table: "catalog_overrides", Where: `target = 'service_domain' AND op = 'add' AND split_part(key, '/', 1) IN (SELECT o.key FROM ctrlz.catalog_overrides o WHERE o.target = 'service' AND o.value @> '{"iranian": true}')`, Order: "id"},
		// The base rows of the three lists (each table holds one version at a time: the pattern is the key, there is no version column). They come back as `add` overrides with the note `restore` (replay.sql).
		{Name: "base_protected", Table: "catalog_protected_domains", Where: "origin = 'base'", Order: "pattern", Cols: []string{"pattern"}},
		{Name: "base_infra_denylist", Table: "catalog_infra_denylist", Where: "origin = 'base'", Order: "pattern", Cols: []string{"pattern"}},
		{Name: "base_no_redirect", Table: "catalog_no_redirect_domain", Where: "origin = 'base'", Order: "pattern", Cols: []string{"pattern"}},
		{Name: "audit_log", Table: "audit_log", Where: "at >= now() - interval '36 days'", Order: "id"},
		// The head of the log of the newest database: one number, the greatest sequence any node can hold (9.8). The log itself is not a fact; the restore
		// empties it and the compiler starts a new one above this and the restored heads. replay.sql does not read it; restart.go does.
		{Name: "log_head", Table: "config_log", Cols: []string{"seq"}, Where: "seq = (SELECT max(seq) FROM ctrlz.config_log)", Order: "seq"},

		// By id.
		{Name: "tenants", Table: "tenants", Order: "id", Cols: []string{"id", "status", "admin_hold", "deleted_at", "raw_retention_days", "aggregate_retention_months", "client_cleanup_days", "ip_cleanup_days", "delete_analytics", "purge_seq"}},
		{Name: "endpoints", Table: "endpoints", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "resolver_id", "doh_token_ct", "doh_token_hash", "claim_link_hash", "claim_link_ct", "claim_link_key", "claim_link_at", "admin_state", "admin_hold", "legacy_dns", "require_authorized_ips", "authorize_secure_dns", "authorize_ddns", "expose_ip", "analytics_level"}},
		{Name: "authorized_ips", Table: "authorized_ips", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "endpoint_id", "ddns_host_id"}},
		{Name: "endpoint_ddns_hosts", Table: "endpoint_ddns_hosts", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "endpoint_id"}},
		// Every client, one with no level of its own too: a level that was cleared after the point must be cleared again (T407-backup-S2).
		{Name: "clients", Table: "clients", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "analytics_level"}},
		{Name: "profiles_locks", Table: "profiles", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "lock_state", "lock_message", "lock_password_hash", "locked_by", "locked_at"}},
		{Name: "ip_claims", Table: "ip_claims", Where: "state <> 'released'", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "state", "proof_method", "proven_at", "grace_until", "first_grace_at", "displaced_at", "approved_by_admin"}},
		{Name: "invites", Table: "invites", Order: "id", Cols: []string{"id", "used_at", "revoked_at"}},
		{Name: "public_settings", Table: "public_settings", Order: "singleton", Cols: []string{"singleton", "global_pair_id"}},
		{Name: "node_location_configs", Table: "node_location_configs", Order: "id", Cols: []string{"id", "node_id", "enabled", "fragment"}},
		{Name: "catalog_sources", Table: "catalog_sources", Order: "id", Cols: []string{"id", "enabled"}},
		{Name: "update_status", Table: "update_status", Order: "class", Cols: []string{"class", "enabled"}},
		{Name: "announcements", Table: "announcements", Order: "id", Cols: []string{"id", "cancelled_at"}},
		{Name: "admin_action_days", Table: "admin_action_days", Where: "day >= (now() AT TIME ZONE 'Asia/Tehran')::date - 1", Order: "day, kind"},
		{Name: "sms_counters", Table: "sms_counters", Where: "day >= (now() AT TIME ZONE 'Asia/Tehran')::date - 1", Order: "day, scope, key"},
		{Name: "free_dns_settings", Table: "free_dns_settings", Order: "singleton", Cols: []string{"singleton", "enabled", "qps"}},
		{Name: "system_settings", Table: "system_settings", Order: "singleton", Cols: []string{"singleton", "registration_mode", "otp_cap_phone", "otp_cap_phone_net", "otp_cap_ip", "otp_cap_net24", "otp_cap_phone_trusted", "otp_cap_net48", "otp_cap_global", "otp_cooldown_s", "otp_soft_pct", "sms_cost_cap_daily", "sms_outbox_cap_daily"}},
		// The credential columns of AUTH 16.1b, the generation and the TOTP step.
		{Name: "users", Table: "users", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "phone_e164", "phone_verified_at", "password_hash", "password_changed_at", "password_expires_at", "must_reset", "totp_secret_ct", "totp_enabled_at", "totp_pending_at", "totp_last_step", "enforce_passkey", "enforce_lift_at", "passkey_review_at", "credential_gen"}},
		{Name: "admin_users", Table: "admin_users", Order: "id", Cols: []string{"id", "username", "password_hash", "password_changed_at", "password_expires_at", "must_change_password", "totp_secret_ct", "totp_enabled_at", "totp_last_step", "disabled_at", "credential_gen"}},
		{Name: "webauthn_credentials", Table: "webauthn_credentials", Order: "tenant_id, id"},
		{Name: "recovery_codes", Table: "recovery_codes", Order: "tenant_id, id"},
		{Name: "api_tokens", Table: "api_tokens", Where: "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "allowed_ips", "expires_at", "revoked_at"}},
		// A link is live as internal/store asks it: a spent one is not, and its count goes with it (T407-backup-S3).
		{Name: "setup_share_tokens", Table: "setup_share_tokens", Where: "revoked_at IS NULL AND expires_at > now() AND uses < max_uses", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "uses"}},
		{Name: "profile_download_tokens", Table: "profile_download_tokens", Where: "expires_at > now() AND uses < max_uses", Order: "tenant_id, id", Cols: []string{"tenant_id", "id", "uses"}},
	}
}

// SchemaMarker is the highest migration the database read has, written into the file so the replay can say that a release differs.
const SchemaMarker = "SELECT 'schema', coalesce(max(version_id), 0)::text FROM ctrlz.schema_migrations;"
