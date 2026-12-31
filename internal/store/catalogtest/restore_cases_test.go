package catalogtest_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// One replay case for each fact of p7-admin-ops 9.7 (13.2 X8). The list is facts.Sources(), so a new source without a case fails, and a case
// that names no source fails too. TestEveryFactSourceHasAReplayCase needs no container; TestRestoreReplayEverySource runs on GitHub.
//
// A case is a change made after the restored point in the newest database, and what the restored database holds after the replay, once in a
// normal run and once with --closing-only. The value of a normal run must differ from what the restored database held before it, so a case
// cannot pass with the fact left out of replay.sql.

type factCase struct {
	// both is run on the newest and on the restored database: rows that the seed does not give. after is run on the newest one alone.
	both, after []string
	// got reads one text value from the restored database after the replay.
	got             string
	normal, closing string
	// inFacts stands for got, normal and closing where replay.sql does not read the fact.
	inFacts func(t *testing.T, f *facts.Facts)
}

// Ids of rows that the cases make, and of the seed's global rows.
const (
	node1   = "00000000-0000-7000-8000-0000000000c1"
	node2   = "00000000-0000-7000-8000-0000000000c2"
	node3   = "00000000-0000-7000-8000-0000000000c3"
	pair1   = "00000000-0000-7000-8000-0000000000d1"
	pair2   = "00000000-0000-7000-8000-0000000000d2"
	caseSrc = `INSERT INTO ctrlz.catalog_sources (id, class) VALUES ('hagezi/light', 'filters'), ('hagezi/pro', 'filters'), ('dbip', 'geoip')`
)

// caseIDs replaces {A}, {uA} and the like with the ids of the lab, which the two databases share.
func caseIDs(l *replayLab) *strings.Replacer {
	a, b := l.live.A, l.live.B
	return strings.NewReplacer(
		"{A}", a.Tenant.String(), "{B}", b.Tenant.String(), "{uA}", a.User.String(), "{eA}", a.Endpoint.String(), "{eB}", b.Endpoint.String(),
		"{pA}", a.Profile.String(), "{pB}", b.Profile.String(), "{cA}", a.Claim.String(), "{cB}", b.Claim.String(),
		"{c1}", node1, "{c2}", node2, "{c3}", node3, "{d1}", pair1, "{d2}", pair2)
}

// perTenant reads the same value of tenant A and of tenant B as "a/b"; expr holds {T} where the tenant id goes.
func perTenant(expr string) string {
	return fmt.Sprintf("SELECT concat_ws('/', coalesce((%s), '-'), coalesce((%s), '-'))",
		strings.ReplaceAll(expr, "{T}", "{A}"), strings.ReplaceAll(expr, "{T}", "{B}"))
}

func same(want string, c factCase) factCase {
	c.normal, c.closing = want, want
	return c
}

var factCases = map[string]factCase{
	"account_erasures": same("1/deleting/active", factCase{
		after: []string{
			`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ('{A}', 'user', false)`,
			`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '{A}'`,
		},
		got: `SELECT concat_ws('/', (SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = '{A}' AND done_at IS NULL),
			(SELECT status FROM ctrlz.tenants WHERE id = '{A}'), (SELECT status FROM ctrlz.tenants WHERE id = '{B}'))`,
	}),
	// A node removed after the point frees its slot and the node enrolled next takes it.
	"nodes": {
		after: []string{
			`UPDATE ctrlz.public_settings SET global_pair_id = NULL`,
			`DELETE FROM ctrlz.node_pairs WHERE id = '{d1}'`,
			`DELETE FROM ctrlz.nodes WHERE id = '{c2}'`,
			`INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ('{c3}', 2, 'node-3', 'active', '192.0.2.3')`,
			`INSERT INTO ctrlz.node_pairs (id, primary_node_id, fallback_node_id) VALUES ('{d2}', '{c1}', '{c3}')`,
			`UPDATE ctrlz.public_settings SET global_pair_id = '{d2}'`,
		},
		got: `SELECT concat_ws('/', (SELECT string_agg(name || ':' || status, ',' ORDER BY name) FROM ctrlz.nodes),
			coalesce((SELECT global_pair_id::text FROM ctrlz.public_settings), '-'))`,
		normal:  "node-1:active,node-3:active/" + pair2,
		closing: "node-1:active,node-2:revoked/" + pair1,
	},
	"node_pairs": {
		after: []string{
			`INSERT INTO ctrlz.node_pairs (id, primary_node_id, fallback_node_id) VALUES ('{d2}', '{c2}', '{c1}')`,
			`UPDATE ctrlz.public_settings SET global_pair_id = '{d2}'`,
			`DELETE FROM ctrlz.node_pairs WHERE id = '{d1}'`,
		},
		got: `SELECT concat_ws('/', (SELECT string_agg(id::text, ',' ORDER BY id) FROM ctrlz.node_pairs),
			(SELECT global_pair_id::text FROM ctrlz.public_settings))`,
		normal:  pair2 + "/" + pair2,
		closing: pair1 + "/" + pair1,
	},
	// Two upstreams changed places, and a third goes through a location made after the point.
	"node_upstreams": {
		both: []string{`INSERT INTO ctrlz.node_upstreams (id, node_id, group_name, position, kind, address) VALUES
			('00000000-0000-7000-8000-000000000101', '{c1}', 'default', 0, 'udp', '192.0.2.53:53'),
			('00000000-0000-7000-8000-000000000102', '{c1}', 'default', 1, 'udp', '192.0.2.54:53')`},
		after: []string{
			`UPDATE ctrlz.node_upstreams SET position = 10 WHERE id = '00000000-0000-7000-8000-000000000101'`,
			`UPDATE ctrlz.node_upstreams SET position = 0 WHERE id = '00000000-0000-7000-8000-000000000102'`,
			`UPDATE ctrlz.node_upstreams SET position = 1 WHERE id = '00000000-0000-7000-8000-000000000101'`,
			`INSERT INTO ctrlz.locations (id, wire_id, country_code, city) VALUES ('00000000-0000-7000-8000-0000000000a2', 2, 'NL', 'Amsterdam')`,
			`INSERT INTO ctrlz.node_upstreams (id, node_id, group_name, position, kind, address, via_location_id) VALUES
				('00000000-0000-7000-8000-000000000103', '{c1}', 'default', 2, 'udp', '192.0.2.55:53', '00000000-0000-7000-8000-0000000000a2')`,
		},
		got:     `SELECT string_agg(address || '@' || position || ':' || coalesce(via_location_id::text, '-'), ',' ORDER BY position) FROM ctrlz.node_upstreams`,
		normal:  "192.0.2.54:53@0:-,192.0.2.53:53@1:-,192.0.2.55:53@2:-",
		closing: "192.0.2.53:53@0:-,192.0.2.54:53@1:-",
	},
	"node_resolver_rules": {
		both: []string{`INSERT INTO ctrlz.node_resolver_rules (id, node_id, position, match_type, match_value, target_group)
			VALUES ('00000000-0000-7000-8000-000000000111', '{c1}', 0, 'suffix', 'ir', 'default')`},
		after: []string{
			`DELETE FROM ctrlz.node_resolver_rules`,
			`INSERT INTO ctrlz.node_resolver_rules (id, node_id, position, match_type, match_value, target_group)
				VALUES ('00000000-0000-7000-8000-000000000112', '{c1}', 0, 'domain', 'example.com', 'default')`,
		},
		got:     `SELECT string_agg(match_value, ',' ORDER BY position) FROM ctrlz.node_resolver_rules`,
		normal:  "example.com",
		closing: "ir",
	},
	"node_spki_retired": same("1", factCase{
		after: []string{`INSERT INTO ctrlz.node_spki_retired (spki_sha256) VALUES (decode(repeat('0a', 32), 'hex'))`},
		got:   `SELECT count(*)::text FROM ctrlz.node_spki_retired`,
	}),
	// A version activated after the point, and one removed and uploaded again under another id.
	"bundles": same("geoip:1:previous:121,geoip:2:active:122,node:5:staged:124", factCase{
		both: []string{`INSERT INTO ctrlz.bundles (id, kind, version, sha256, store_ref, state) VALUES
			('00000000-0000-7000-8000-000000000121', 'geoip', 1, decode(repeat('01', 32), 'hex'), 'geoip/1', 'active'),
			('00000000-0000-7000-8000-000000000123', 'node', 5, decode(repeat('05', 32), 'hex'), 'node/5', 'staged')`},
		after: []string{
			`UPDATE ctrlz.bundles SET state = 'previous' WHERE id = '00000000-0000-7000-8000-000000000121'`,
			`INSERT INTO ctrlz.bundles (id, kind, version, sha256, store_ref, state) VALUES
				('00000000-0000-7000-8000-000000000122', 'geoip', 2, decode(repeat('02', 32), 'hex'), 'geoip/2', 'active')`,
			`DELETE FROM ctrlz.bundles WHERE id = '00000000-0000-7000-8000-000000000123'`,
			`INSERT INTO ctrlz.bundles (id, kind, version, sha256, store_ref, state) VALUES
				('00000000-0000-7000-8000-000000000124', 'node', 5, decode(repeat('06', 32), 'hex'), 'node/5', 'staged')`,
		},
		got: `SELECT string_agg(kind || ':' || version || ':' || state || ':' || right(id::text, 3), ',' ORDER BY kind, version) FROM ctrlz.bundles`,
	}),
	// A pin cleared after the point, one set, and one of a node enrolled after the point, which a closing-only run does not write.
	"node_bundle_wants": {
		both: []string{`INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version) VALUES ('{c2}', 'node', 2)`},
		after: []string{
			`DELETE FROM ctrlz.node_bundle_wants`,
			`INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ('{c3}', 3, 'node-3', 'active', '192.0.2.3')`,
			`INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version) VALUES ('{c1}', 'node', 3), ('{c3}', 'node', 3)`,
		},
		got:     `SELECT string_agg(right(node_id::text, 2) || ':' || version, ',' ORDER BY node_id) FROM ctrlz.node_bundle_wants`,
		normal:  "c1:3,c3:3",
		closing: "c1:3",
	},
	"domain_settings": {
		after:   []string{`UPDATE ctrlz.domain_settings SET dns_zone = 'dns.example.test'`},
		got:     `SELECT coalesce(dns_zone, '-') FROM ctrlz.domain_settings`,
		normal:  "dns.example.test",
		closing: "-",
	},
	"webauthn_config": {
		after:   []string{`UPDATE ctrlz.webauthn_config SET rp_id = 'example.test', enabled = true`},
		got:     `SELECT coalesce(rp_id, '-') || '/' || enabled::text FROM ctrlz.webauthn_config`,
		normal:  "example.test/true",
		closing: "-/false",
	},
	"certificates": same("k1:retired,k2:active", factCase{
		both: []string{`INSERT INTO ctrlz.certificates (id, kind, chain_pem, not_before, not_after, state)
			VALUES ('00000000-0000-7000-8000-000000000131', 'node_ca', 'k1', now() - interval '1 day', now() + interval '1 year', 'active')`},
		after: []string{
			`UPDATE ctrlz.certificates SET state = 'retired' WHERE id = '00000000-0000-7000-8000-000000000131'`,
			`INSERT INTO ctrlz.certificates (id, kind, chain_pem, not_before, not_after, state)
				VALUES ('00000000-0000-7000-8000-000000000132', 'node_ca', 'k2', now() - interval '1 day', now() + interval '1 year', 'active')`,
		},
		got: `SELECT string_agg(chain_pem || ':' || state, ',' ORDER BY chain_pem) FROM ctrlz.certificates`,
	}),
	// The closing-only run takes the facts' row and asks for the account to be deactivated.
	"acme_accounts": {
		// The migration makes the three rows.
		both:    []string{`UPDATE ctrlz.acme_accounts SET state = 'ready', kid_url = 'https://acme.example.test/1' WHERE ca = 'zerossl'`},
		after:   []string{`UPDATE ctrlz.acme_accounts SET kid_url = 'https://acme.example.test/2' WHERE ca = 'zerossl'`},
		got:     `SELECT kid_url || ' ' || (deactivate_requested_at IS NOT NULL)::text FROM ctrlz.acme_accounts WHERE ca = 'zerossl'`,
		normal:  "https://acme.example.test/2 false",
		closing: "https://acme.example.test/2 true",
	},
	"certificate_revocations": same("k3:key_compromise", factCase{
		after: []string{
			`INSERT INTO ctrlz.certificates (id, kind, chain_pem, not_before, not_after, state)
				VALUES ('00000000-0000-7000-8000-000000000133', 'node_ca', 'k3', now() - interval '1 day', now() + interval '1 year', 'retired')`,
			`INSERT INTO ctrlz.certificate_revocations (certificate_id, reason) VALUES ('00000000-0000-7000-8000-000000000133', 'key_compromise')`,
		},
		got: `SELECT coalesce((SELECT string_agg(c.chain_pem || ':' || r.reason, ',')
			FROM ctrlz.certificate_revocations r JOIN ctrlz.certificates c ON c.id = r.certificate_id), '-')`,
	}),
	"acme_settings": same("false/true/false", factCase{
		both:  []string{`UPDATE ctrlz.acme_settings SET enabled = true, auto_panel = true, auto_admin = true`},
		after: []string{`UPDATE ctrlz.acme_settings SET enabled = false, auto_admin = false`},
		got:   `SELECT concat_ws('/', enabled::text, auto_panel::text, auto_admin::text) FROM ctrlz.acme_settings`,
	}),
	// The accepted revision of three sources was rejected: one has older `previous` revisions (the newest of them comes back), one has none
	// (the source goes off), and geoip's comes back with its files' rows. A rebuild waits in every case.
	"catalog_revisions_rejected": same("previous,accepted,rejected,rejected,accepted,rejected/dbip:true,hagezi/light:true,hagezi/pro:false/old,old,old/1", factCase{
		both: []string{
			caseSrc,
			`INSERT INTO ctrlz.catalog_revisions (id, source_id, sha256, origin, state, fetched_at) VALUES
				('00000000-0000-7000-8000-000000000140', 'hagezi/light', decode(repeat('00', 32), 'hex'), 'online', 'previous', '2025-01-01'),
				('00000000-0000-7000-8000-000000000141', 'hagezi/light', decode(repeat('01', 32), 'hex'), 'online', 'previous', '2026-01-01'),
				('00000000-0000-7000-8000-000000000142', 'hagezi/light', decode(repeat('02', 32), 'hex'), 'online', 'accepted', '2026-02-01'),
				('00000000-0000-7000-8000-000000000143', 'hagezi/pro', decode(repeat('03', 32), 'hex'), 'online', 'accepted', '2026-02-01'),
				('00000000-0000-7000-8000-000000000144', 'dbip', decode(repeat('04', 32), 'hex'), 'online', 'previous', '2026-01-01'),
				('00000000-0000-7000-8000-000000000145', 'dbip', decode(repeat('05', 32), 'hex'), 'online', 'accepted', '2026-02-01')`,
			`INSERT INTO ctrlz.geoip_versions (kind, version, sha256, revision_id, active)
				SELECT k, v.version, decode(repeat('07', 32), 'hex'), v.rev::uuid, v.active FROM unnest(ARRAY['country', 'asn', 'city']) k,
				(VALUES ('old', '00000000-0000-7000-8000-000000000144', false), ('new', '00000000-0000-7000-8000-000000000145', true)) v(version, rev, active)`,
		},
		after: []string{`UPDATE ctrlz.catalog_revisions SET state = 'rejected' WHERE id IN
			('00000000-0000-7000-8000-000000000142', '00000000-0000-7000-8000-000000000143', '00000000-0000-7000-8000-000000000145')`},
		got: `SELECT concat_ws('/', (SELECT string_agg(state, ',' ORDER BY sha256) FROM ctrlz.catalog_revisions),
			(SELECT string_agg(id || ':' || enabled::text, ',' ORDER BY id) FROM ctrlz.catalog_sources WHERE id IN ('dbip', 'hagezi/light', 'hagezi/pro')),
			(SELECT string_agg(version, ',' ORDER BY kind) FROM ctrlz.geoip_versions WHERE active),
			(SELECT count(*) FROM ctrlz.catalog_requests WHERE kind = 'rebuild' AND state = 'queued'))`,
	}),
	// A kept number that was settled after the point goes in a normal run; a closing-only run only adds.
	"restore_phones": {
		after:   []string{`DELETE FROM ctrlz.restore_phones WHERE tenant_id = '{A}'`},
		got:     perTenant(`SELECT count(*)::text FROM ctrlz.restore_phones WHERE tenant_id = '{T}'`),
		normal:  "0/1",
		closing: "1/1",
	},
	"user_resets": same("password,totp/password", factCase{
		after: []string{`INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES ('{A}', '{uA}', 'totp')`},
		got:   perTenant(`SELECT string_agg(kind, ',' ORDER BY kind) FROM ctrlz.user_resets WHERE tenant_id = '{T}'`),
	}),
	"analytics_read_floors": same("true/false", factCase{
		after: []string{`UPDATE ctrlz.analytics_read_floors SET cleared_at = '2027-01-01T00:00:00Z' WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT bool_or(cleared_at = '2027-01-01T00:00:00Z')::text FROM ctrlz.analytics_read_floors WHERE tenant_id = '{T}'`),
	}),
	"analytics_purges": same("1/0", factCase{
		after: []string{`INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason) VALUES ('{A}', 'raw', now(), 'retention')`},
		got:   perTenant(`SELECT count(*)::text FROM ctrlz.analytics_purges WHERE tenant_id = '{T}' AND reason = 'retention'`),
	}),
	// The two gateways changed roles.
	"sms_gateways": {
		both: []string{`INSERT INTO ctrlz.sms_gateways (id, provider, role, credentials_ct) VALUES ('00000000-0000-7000-8000-000000000151', 'sms_ir', 'fallback', '\x01')`},
		after: []string{
			`UPDATE ctrlz.sms_gateways SET role = 'disabled' WHERE provider = 'noop'`,
			`UPDATE ctrlz.sms_gateways SET role = 'primary' WHERE provider = 'sms_ir'`,
			`UPDATE ctrlz.sms_gateways SET role = 'fallback' WHERE provider = 'noop'`,
		},
		got:     `SELECT string_agg(provider || ':' || role, ',' ORDER BY provider) FROM ctrlz.sms_gateways`,
		normal:  "noop:fallback,sms_ir:primary",
		closing: "noop:disabled,sms_ir:disabled",
	},
	"sms_provider_templates": same("999", factCase{
		after: []string{`UPDATE ctrlz.sms_provider_templates SET provider_template_id = '999' WHERE key = 'otp' AND locale = 'fa'`},
		got:   `SELECT string_agg(provider_template_id, ',') FROM ctrlz.sms_provider_templates WHERE key = 'otp' AND locale = 'fa'`,
	}),
	// A `remove` was turned back into an `add`.
	"catalog_overrides_lists": same("add", factCase{
		both: []string{`INSERT INTO ctrlz.catalog_overrides (target, key, op) VALUES ('protected', 'bank.example.ir', 'remove')`},
		after: []string{
			`DELETE FROM ctrlz.catalog_overrides`,
			`INSERT INTO ctrlz.catalog_overrides (target, key, op) VALUES ('protected', 'bank.example.ir', 'add')`,
		},
		got: `SELECT coalesce((SELECT string_agg(op, ',') FROM ctrlz.catalog_overrides WHERE target = 'protected' AND key = 'bank.example.ir'), '-')`,
	}),
	"catalog_overrides_service": same("true", factCase{
		after: []string{`INSERT INTO ctrlz.catalog_overrides (target, key, op, value) VALUES ('service', 'snapp', 'set', '{"iranian": true}')`},
		got:   `SELECT coalesce((SELECT value ->> 'iranian' FROM ctrlz.catalog_overrides WHERE target = 'service' AND key = 'snapp'), '-')`,
	}),
	// A domain of an Iranian service that was removed at the point and added after it.
	"catalog_overrides_domains": same("add", factCase{
		both: []string{`INSERT INTO ctrlz.catalog_overrides (target, key, op) VALUES ('service_domain', 'snapp/snapp.ir', 'remove')`},
		after: []string{
			`DELETE FROM ctrlz.catalog_overrides`,
			`INSERT INTO ctrlz.catalog_overrides (target, key, op, value) VALUES ('service', 'snapp', 'set', '{"iranian": true}')`,
			`INSERT INTO ctrlz.catalog_overrides (target, key, op) VALUES ('service_domain', 'snapp/snapp.ir', 'add')`,
		},
		got: `SELECT coalesce((SELECT op FROM ctrlz.catalog_overrides WHERE target = 'service_domain' AND key = 'snapp/snapp.ir'), '-')`,
	}),
	"base_protected": same("add:restore", factCase{
		after: []string{`INSERT INTO ctrlz.catalog_protected_domains (pattern, origin) VALUES ('bank.example.ir', 'base')`},
		got:   `SELECT coalesce((SELECT op || ':' || note FROM ctrlz.catalog_overrides WHERE target = 'protected' AND key = 'bank.example.ir'), '-')`,
	}),
	"base_infra_denylist": same("add:restore", factCase{
		after: []string{`INSERT INTO ctrlz.catalog_infra_denylist (pattern, origin) VALUES ('infra.example.ir', 'base')`},
		got:   `SELECT coalesce((SELECT op || ':' || note FROM ctrlz.catalog_overrides WHERE target = 'infra_denylist' AND key = 'infra.example.ir'), '-')`,
	}),
	"base_no_redirect": same("add:restore", factCase{
		after: []string{`INSERT INTO ctrlz.catalog_no_redirect_domain (pattern, scope, origin) VALUES ('gov.example.ir', 'domain', 'base')`},
		got:   `SELECT coalesce((SELECT op || ':' || note FROM ctrlz.catalog_overrides WHERE target = 'no_redirect' AND key = 'gov.example.ir'), '-')`,
	}),
	"audit_log": same("test.after", factCase{
		after: []string{`INSERT INTO ctrlz.audit_log (at, action, prev_hash, entry_hash)
			SELECT now(), 'test.after', (SELECT entry_hash FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1), decode(repeat('0b', 32), 'hex')`},
		got: `SELECT coalesce((SELECT string_agg(action, ',' ORDER BY id) FROM ctrlz.audit_log), '-')`,
	}),
	// The head of the log is read by the restart of 9.8 and not by replay.sql.
	"log_head": {
		after: []string{`INSERT INTO ctrlz.config_log (seq, class, entry_hash, payload) VALUES (7, 'global', '\x01', '\x01'), (41, 'global', '\x02', '\x02')`},
		inFacts: func(t *testing.T, f *facts.Facts) {
			if floor, err := facts.FloorOf(f, 0); err != nil || floor != 41 {
				t.Errorf("the floor of the facts is %d (%v), want the greatest sequence, 41", floor, err)
			}
		},
	},
	"tenants": same("suspended:1/active:7", factCase{
		after: []string{`UPDATE ctrlz.tenants SET status = 'suspended', raw_retention_days = 1 WHERE id = '{A}'`},
		got:   perTenant(`SELECT status || ':' || raw_retention_days FROM ctrlz.tenants WHERE id = '{T}'`),
	}),
	"endpoints": same("soft_disabled/enabled", factCase{
		after: []string{`UPDATE ctrlz.endpoints SET admin_state = 'soft_disabled' WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT string_agg(admin_state, ',') FROM ctrlz.endpoints WHERE tenant_id = '{T}'`),
	}),
	"authorized_ips": same("0/1", factCase{
		both: []string{
			`DELETE FROM ctrlz.authorized_ips`,
			`INSERT INTO ctrlz.authorized_ips (tenant_id, id, endpoint_id, cidr) VALUES
				('{A}', '00000000-0000-7000-8000-000000000161', '{eA}', '198.51.1.0/24'), ('{B}', '00000000-0000-7000-8000-000000000162', '{eB}', '198.51.2.0/24')`,
		},
		after: []string{`DELETE FROM ctrlz.authorized_ips WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT count(*)::text FROM ctrlz.authorized_ips WHERE tenant_id = '{T}'`),
	}),
	"endpoint_ddns_hosts": same("0/1", factCase{
		after: []string{`DELETE FROM ctrlz.authorized_ips WHERE tenant_id = '{A}'`, `DELETE FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT count(*)::text FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = '{T}'`),
	}),
	"clients": same("none/-", factCase{
		both: []string{
			`UPDATE ctrlz.clients SET id = '00000000-0000-7000-8000-000000000171' WHERE tenant_id = '{A}'`,
			`UPDATE ctrlz.clients SET id = '00000000-0000-7000-8000-000000000172' WHERE tenant_id = '{B}'`,
		},
		after: []string{`UPDATE ctrlz.clients SET analytics_level = 'none' WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT string_agg(analytics_level, ',') FROM ctrlz.clients WHERE tenant_id = '{T}'`),
	}),
	"profiles_locks": same("locked/unlocked", factCase{
		after: []string{`UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'argon2id$lock', locked_by = '{uA}', locked_at = now() WHERE id = '{pA}'`},
		got:   `SELECT (SELECT lock_state FROM ctrlz.profiles WHERE id = '{pA}') || '/' || (SELECT lock_state FROM ctrlz.profiles WHERE id = '{pB}')`,
	}),
	"ip_claims": {
		after:   []string{`UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = '{cA}'`},
		got:     `SELECT (SELECT state FROM ctrlz.ip_claims WHERE id = '{cA}') || '/' || (SELECT state FROM ctrlz.ip_claims WHERE id = '{cB}')`,
		normal:  "suspended/active",
		closing: "suspended/released",
	},
	"invites": same("true", factCase{
		both: []string{`INSERT INTO ctrlz.invites (id, token_hash, phone_e164, expires_at)
			VALUES ('00000000-0000-7000-8000-000000000181', decode(repeat('0c', 32), 'hex'), '+989130000555', now() + interval '1 day')`},
		after: []string{`UPDATE ctrlz.invites SET revoked_at = now() WHERE id = '00000000-0000-7000-8000-000000000181'`},
		got:   `SELECT (revoked_at IS NOT NULL)::text FROM ctrlz.invites WHERE id = '00000000-0000-7000-8000-000000000181'`,
	}),
	"public_settings": {
		after:   []string{`UPDATE ctrlz.public_settings SET global_pair_id = NULL`},
		got:     `SELECT coalesce(global_pair_id::text, '-') FROM ctrlz.public_settings`,
		normal:  "-",
		closing: pair1,
	},
	// One config deleted after the point and one disabled: neither is left enabled.
	"node_location_configs": same("x1:false,x2:false", factCase{
		both: []string{`INSERT INTO ctrlz.node_location_configs (id, node_id, location_id, tag, fragment, schema_version) VALUES
			('00000000-0000-7000-8000-000000000191', '{c1}', '00000000-0000-7000-8000-0000000000a1', 'x1', '{}', 'v26.10.31'),
			('00000000-0000-7000-8000-000000000192', '{c2}', '00000000-0000-7000-8000-0000000000a1', 'x2', '{}', 'v26.10.31')`},
		after: []string{
			`DELETE FROM ctrlz.node_location_configs WHERE id = '00000000-0000-7000-8000-000000000191'`,
			`UPDATE ctrlz.node_location_configs SET enabled = false WHERE id = '00000000-0000-7000-8000-000000000192'`,
		},
		got: `SELECT string_agg(tag || ':' || enabled::text, ',' ORDER BY tag) FROM ctrlz.node_location_configs`,
	}),
	"catalog_sources": same("dbip:true,hagezi/light:false", factCase{
		both:  []string{caseSrc},
		after: []string{`UPDATE ctrlz.catalog_sources SET enabled = false WHERE id = 'hagezi/light'`},
		got:   `SELECT string_agg(id || ':' || enabled::text, ',' ORDER BY id) FROM ctrlz.catalog_sources WHERE id IN ('dbip', 'hagezi/light')`,
	}),
	"update_status": same("false", factCase{
		after: []string{`UPDATE ctrlz.update_status SET enabled = false WHERE class = 'os'`},
		got:   `SELECT enabled::text FROM ctrlz.update_status WHERE class = 'os'`,
	}),
	"announcements": same("true", factCase{
		after: []string{`UPDATE ctrlz.announcements SET cancelled_at = now() WHERE id = '00000000-0000-7000-8000-0000000000b1'`},
		got:   `SELECT (cancelled_at IS NOT NULL)::text FROM ctrlz.announcements WHERE id = '00000000-0000-7000-8000-0000000000b1'`,
	}),
	"admin_action_days": same("5", factCase{
		both:  []string{`INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES ((now() AT TIME ZONE 'Asia/Tehran')::date, 'reset', 2)`},
		after: []string{`UPDATE ctrlz.admin_action_days SET n = 5 WHERE kind = 'reset'`},
		got:   `SELECT n::text FROM ctrlz.admin_action_days WHERE kind = 'reset'`,
	}),
	// `case` is in both and went up, `later` is only in the facts, already above one, and `past` is yesterday's: the guard of the table takes no
	// new row above one or of another day, and a replay that asks for one fails whole.
	"sms_counters": same("case:5,later:3", factCase{
		both: []string{`INSERT INTO ctrlz.sms_counters (day, scope, key, count) VALUES ((now() AT TIME ZONE 'Asia/Tehran')::date, 'phone', 'case', 1)`},
		after: []string{
			`UPDATE ctrlz.sms_counters SET count = 5 WHERE scope = 'phone' AND key = 'case'`,
			`INSERT INTO ctrlz.sms_counters (day, scope, key, count) VALUES ((now() AT TIME ZONE 'Asia/Tehran')::date, 'phone', 'later', 1)`,
			`UPDATE ctrlz.sms_counters SET count = 3 WHERE scope = 'phone' AND key = 'later'`,
			`ALTER TABLE ctrlz.sms_counters DISABLE TRIGGER USER`,
			`INSERT INTO ctrlz.sms_counters (day, scope, key, count) VALUES ((now() AT TIME ZONE 'Asia/Tehran')::date - 1, 'phone', 'past', 4)`,
			`ALTER TABLE ctrlz.sms_counters ENABLE TRIGGER USER`,
		},
		got: `SELECT string_agg(key || ':' || count, ',' ORDER BY key) FROM ctrlz.sms_counters WHERE scope = 'phone' AND key IN ('case', 'later', 'past')`,
	}),
	"free_dns_settings": same("false/5", factCase{
		after: []string{`UPDATE ctrlz.free_dns_settings SET enabled = false, qps = 5`},
		got:   `SELECT enabled::text || '/' || qps FROM ctrlz.free_dns_settings`,
	}),
	// A shorter wait is a looser cap, so a closing-only run keeps the longer one.
	"system_settings": {
		both:    []string{`UPDATE ctrlz.system_settings SET registration_mode = 'open'`},
		after:   []string{`UPDATE ctrlz.system_settings SET registration_mode = 'invite', otp_cooldown_s = 30, otp_soft_pct = 50, sms_cost_cap_daily = 10`},
		got:     `SELECT concat_ws('/', registration_mode, otp_cooldown_s, otp_soft_pct, coalesce(sms_cost_cap_daily::text, '-')) FROM ctrlz.system_settings`,
		normal:  "invite/30/50/10.0000",
		closing: "invite/60/50/10.0000",
	},
	"users": {
		after:   []string{`UPDATE ctrlz.users SET password_hash = 'argon2id$new' WHERE tenant_id = '{A}'`},
		got:     perTenant(`SELECT coalesce(u.password_hash, '-') || ':' || t.status FROM ctrlz.users u JOIN ctrlz.tenants t ON t.id = u.tenant_id WHERE t.id = '{T}'`),
		normal:  "argon2id$new:active/argon2id$seed:active",
		closing: "-:suspended/argon2id$seed:active",
	},
	"admin_users": {
		after:   []string{`UPDATE ctrlz.admin_users SET password_hash = 'argon2id$newadmin' WHERE username = 'seed-admin'`},
		got:     `SELECT password_hash || ' ' || (password_expires_at <= now())::text FROM ctrlz.admin_users WHERE username = 'seed-admin'`,
		normal:  "argon2id$newadmin false",
		closing: "argon2id$seed true",
	},
	// Removing a passkey moves no credential generation; it stays removed all the same.
	"webauthn_credentials": same("0/1", factCase{
		after: []string{`DELETE FROM ctrlz.webauthn_credentials WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT count(*)::text FROM ctrlz.webauthn_credentials WHERE tenant_id = '{T}'`),
	}),
	// The codes were made again: the old ones do not come back.
	"recovery_codes": {
		after: []string{
			`DELETE FROM ctrlz.recovery_codes WHERE tenant_id = '{A}'`,
			`INSERT INTO ctrlz.recovery_codes (tenant_id, id, user_id, code_hash) VALUES ('{A}', '00000000-0000-7000-8000-0000000001a1', '{uA}', convert_to('rc-new', 'UTF8'))`,
		},
		got:     perTenant(`SELECT string_agg(convert_from(code_hash, 'UTF8'), ',' ORDER BY code_hash) FROM ctrlz.recovery_codes WHERE tenant_id = '{T}'`),
		normal:  "rc-new/rc2",
		closing: "-/rc2",
	},
	"api_tokens": same("true/false", factCase{
		after: []string{`UPDATE ctrlz.api_tokens SET revoked_at = now() WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT bool_or(revoked_at IS NOT NULL)::text FROM ctrlz.api_tokens WHERE tenant_id = '{T}'`),
	}),
	"setup_share_tokens": same("true/false", factCase{
		both: []string{
			`UPDATE ctrlz.profile_download_tokens SET via_share_id = NULL`,
			`UPDATE ctrlz.setup_share_tokens SET id = '00000000-0000-7000-8000-0000000001b1' WHERE tenant_id = '{A}'`,
			`UPDATE ctrlz.setup_share_tokens SET id = '00000000-0000-7000-8000-0000000001b2' WHERE tenant_id = '{B}'`,
		},
		after: []string{`UPDATE ctrlz.setup_share_tokens SET revoked_at = now() WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT bool_or(revoked_at IS NOT NULL)::text FROM ctrlz.setup_share_tokens WHERE tenant_id = '{T}'`),
	}),
	"profile_download_tokens": same("0/1", factCase{
		both: []string{
			`UPDATE ctrlz.profile_download_tokens SET id = '00000000-0000-7000-8000-0000000001c1' WHERE tenant_id = '{A}'`,
			`UPDATE ctrlz.profile_download_tokens SET id = '00000000-0000-7000-8000-0000000001c2' WHERE tenant_id = '{B}'`,
		},
		after: []string{`DELETE FROM ctrlz.profile_download_tokens WHERE tenant_id = '{A}'`},
		got:   perTenant(`SELECT count(*)::text FROM ctrlz.profile_download_tokens WHERE tenant_id = '{T}'`),
	}),
}

// 13.2 X8: every fact has its case. It catches a source added to facts.Sources() with no case, and a case left behind by a removed one.
func TestEveryFactSourceHasAReplayCase(t *testing.T) {
	sources := map[string]bool{}
	for _, s := range facts.Sources() {
		sources[s.Name] = true
		c, ok := factCases[s.Name]
		switch {
		case !ok:
			t.Errorf("the fact %s has no replay case: add one to factCases", s.Name)
		case len(c.after) == 0:
			t.Errorf("the case of %s changes nothing after the point", s.Name)
		case c.inFacts == nil && (c.got == "" || c.normal == "" || c.closing == ""):
			t.Errorf("the case of %s expects nothing", s.Name)
		}
	}
	for name := range factCases {
		if !sources[name] {
			t.Errorf("a replay case names %s, which is no fact", name)
		}
	}
}

// Each fact, replayed into a restored database that lacks the change, in a normal run and with --closing-only. It catches a fact that
// replay.sql reads and does not write, and a write that meets a unique key or a foreign key and fails the whole replay.
func TestRestoreReplayEverySource(t *testing.T) {
	for _, s := range facts.Sources() {
		c, ok := factCases[s.Name]
		if !ok {
			continue // TestEveryFactSourceHasAReplayCase fails
		}
		for _, closing := range []bool{false, true} {
			want, mode := c.normal, "normal"
			if closing {
				want, mode = c.closing, "closing only"
			}
			if closing && c.inFacts != nil {
				continue
			}
			t.Run(s.Name+"/"+mode, func(t *testing.T) {
				l := newReplayLab(t)
				ids := caseIDs(l)
				for _, q := range c.both {
					l.execLive(ids.Replace(q))
					l.execOld(ids.Replace(q))
				}
				for _, q := range c.after {
					l.execLive(ids.Replace(q))
				}
				if c.inFacts != nil {
					f, err := facts.Take(l.live.ctx, psqlIn{db: l.live.db.Name})
					if err != nil {
						t.Fatalf("take: %v", err)
					}
					c.inFacts(t, f)
					return
				}
				read := func() string {
					var got string
					if err := l.old.super.QueryRow(l.old.ctx, ids.Replace(c.got)).Scan(&got); err != nil {
						t.Fatalf("read: %v", err)
					}
					return got
				}
				before := read()
				if !closing && before == want {
					t.Fatalf("the restored database already holds %q: the case proves nothing", want)
				}
				l.replay(facts.Options{ClosingOnly: closing})
				if got := read(); got != want {
					t.Errorf("after the replay: %q, want %q", got, want)
				}
			})
		}
	}
}
