package catalogtest_test

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// The replay runs after the data directory has moved, where `restore abort` is refused and `--resume` replays the same facts, so a row
// that a key, a guard or a foreign key of the database refuses leaves the panel down. Each case here is ordinary life between the restored
// state and the newest one that one of them could refuse, in a normal run and with --closing-only, on the two tenants of the lab. The
// reviewed list of restore_keys_test.go names these cases beside factCases.
//
// A case fails on the replay.sql that does not handle it, with the error of the database; the comment on it names the statement it holds.

type historyCase struct {
	// both runs on the newest and on the restored database, then old on the restored one alone (what only the restored moment or a
	// timeline that a later restore left holds), then live on the newest one alone (what happened after the point).
	both, old, live []string
	// got reads one text value from the restored database, and normal and closing are what it reads after each mode. The value of a
	// normal run differs from what the restored database held before it.
	got, normal, closing string
}

// Ids that only the cases use.
const (
	leftTenant = "00000000-0000-4000-8000-0000000000cc"
	seedAdmin  = "00000000-0000-7000-8000-0000000000e1"
)

var historyCases = map[string]historyCase{
	// The daily sweep deleted a floor and a later Clear raised it under a new id (analytics_read_floors is one row for its key). Both
	// tenants' floors come back with the newest id, and B's later time of the restored moment stays: the greater cleared_at wins. Holds
	// the conflict keys (tenant_id, endpoint_id, scope) of the floors' put.
	"floor_raised_again": {
		old: []string{`UPDATE ctrlz.analytics_read_floors SET cleared_at = '2038-01-01T00:00:00Z' WHERE tenant_id = '{B}'`},
		live: []string{
			`DELETE FROM ctrlz.analytics_read_floors`,
			`INSERT INTO ctrlz.analytics_read_floors (tenant_id, endpoint_id, cleared_at) VALUES ('{A}', '{eA}', '2037-01-01T00:00:00Z'), ('{B}', '{eB}', '2037-01-01T00:00:00Z')`,
		},
		got: perTenant(`SELECT string_agg(extract(year FROM cleared_at AT TIME ZONE 'UTC')::int::text, ',')
			FROM ctrlz.analytics_read_floors WHERE tenant_id = '{T}'`),
		normal:  "2037/2038",
		closing: "2037/2038",
	},
	// A DDNS hand-over moved the address to another host and the old host was deleted. A's new host existed at the point, so the address
	// follows it; B's was made after it, so the restored database has no host for the address and it goes. Holds the UPDATE and the first
	// DELETE of 3d: without either, the deferred foreign key refuses the commit.
	"address_follows_its_ddns_host": {
		both: []string{
			`UPDATE ctrlz.authorized_ips SET id = '00000000-0000-7000-8000-000000010a0a' WHERE tenant_id = '{A}'`,
			`UPDATE ctrlz.authorized_ips SET id = '00000000-0000-7000-8000-000000020a0a' WHERE tenant_id = '{B}'`,
			`INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, id, endpoint_id, hostname) VALUES ('{A}', '00000000-0000-7000-8000-000000010d02', '{eA}', 'other1.example.test')`,
		},
		live: []string{
			`UPDATE ctrlz.authorized_ips SET ddns_host_id = '00000000-0000-7000-8000-000000010d02' WHERE tenant_id = '{A}'`,
			`INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, id, endpoint_id, hostname) VALUES ('{B}', '00000000-0000-7000-8000-000000020d02', '{eB}', 'other2.example.test')`,
			`UPDATE ctrlz.authorized_ips SET ddns_host_id = '00000000-0000-7000-8000-000000020d02' WHERE tenant_id = '{B}'`,
			`DELETE FROM ctrlz.endpoint_ddns_hosts WHERE id IN ('00000000-0000-7000-8000-000000010d01', '00000000-0000-7000-8000-000000020d01')`,
		},
		got: perTenant(`SELECT concat_ws('|', coalesce((SELECT string_agg(right(ddns_host_id::text, 4), ',') FROM ctrlz.authorized_ips WHERE tenant_id = '{T}'), 'none'),
			(SELECT string_agg(right(id::text, 4), ',' ORDER BY id) FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = '{T}'))`),
		normal:  "0d02|0d02/none",
		closing: "0d02|0d02/none",
	},
	// A's deletion was taken back and asked for again; the newer request has the smaller id, so the facts hold it first. Holds the two
	// puts of the erasures, closed rows first: in one put the new open row meets the restored open one (account_erasures_open_uq).
	"erasure_taken_back_and_asked_again": {
		both: []string{
			`UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id IN ('{A}', '{B}')`,
			`INSERT INTO ctrlz.account_erasures (id, tenant_id, requested_by, keep_analytics) VALUES
				('00000000-0000-7000-8000-000000000901', '{A}', 'user', true), ('00000000-0000-7000-8000-000000000902', '{B}', 'user', true)`,
		},
		live: []string{
			`UPDATE ctrlz.account_erasures SET undone_at = now() WHERE id = '00000000-0000-7000-8000-000000000901'`,
			`INSERT INTO ctrlz.account_erasures (id, tenant_id, requested_by, keep_analytics) VALUES ('00000000-0000-7000-8000-000000000900', '{A}', 'user', true)`,
		},
		got: perTenant(`SELECT string_agg(right(id::text, 4) || ':' || (undone_at IS NULL AND done_at IS NULL)::text, ',' ORDER BY id)
			FROM ctrlz.account_erasures WHERE tenant_id = '{T}'`),
		normal:  "0900:true,0901:false/0902:true",
		closing: "0900:true,0901:false/0902:true",
	},
	// A timeline that a later restore left holds an open request that the newest database does not. It gives way where the facts hold
	// another open one of the account (A), and stays where they hold none (B): that is no refusal, and the account can be brought back in
	// the panel. Holds the DELETE before the puts of the erasures.
	"erasure_of_a_left_timeline": {
		both: []string{`UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = '{A}'`},
		old: []string{
			`UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = '{B}'`,
			`INSERT INTO ctrlz.account_erasures (id, tenant_id, requested_by, keep_analytics) VALUES
				('00000000-0000-7000-8000-000000000a11', '{A}', 'user', true), ('00000000-0000-7000-8000-000000000a12', '{B}', 'user', true)`,
		},
		live: []string{`INSERT INTO ctrlz.account_erasures (id, tenant_id, requested_by, keep_analytics) VALUES ('00000000-0000-7000-8000-000000000a21', '{A}', 'user', true)`},
		got: perTenant(`SELECT string_agg(right(id::text, 4) || ':' || (undone_at IS NULL AND done_at IS NULL)::text, ',' ORDER BY id)
			FROM ctrlz.account_erasures WHERE tenant_id = '{T}'`),
		normal:  "0a21:true/0a12:true",
		closing: "0a21:true/0a12:true",
	},
	// A's purge was applied and masked, and a newer one of the same key was raised; the newer has the smaller id. Holds the two puts of
	// the purges, masked rows first (analytics_purges_open_uq).
	"purge_masked_and_raised_again": {
		both: []string{`INSERT INTO ctrlz.analytics_purges (tenant_id, id, scope, before_ts, reason) VALUES
			('{A}', '00000000-0000-7000-8000-000000000911', 'raw', '2026-01-01T00:00:00Z', 'retention'),
			('{B}', '00000000-0000-7000-8000-000000000912', 'raw', '2026-01-01T00:00:00Z', 'retention')`},
		live: []string{
			`UPDATE ctrlz.analytics_purges SET masked_at = now() WHERE id = '00000000-0000-7000-8000-000000000911'`,
			`INSERT INTO ctrlz.analytics_purges (tenant_id, id, scope, before_ts, reason) VALUES ('{A}', '00000000-0000-7000-8000-000000000910', 'raw', '2026-02-01T00:00:00Z', 'retention')`,
		},
		got: perTenant(`SELECT string_agg(right(id::text, 4) || ':' || (masked_at IS NULL)::text, ',' ORDER BY id)
			FROM ctrlz.analytics_purges WHERE tenant_id = '{T}' AND reason = 'retention'`),
		normal:  "0910:true,0911:false/0912:true",
		closing: "0910:true,0911:false/0912:true",
	},
	// Two accounts swapped their numbers. Holds the two passes of 6b (users_phone_e164_key).
	"two_accounts_swap_numbers": {
		live: []string{
			`UPDATE ctrlz.users SET phone_e164 = '+989141110099' WHERE tenant_id = '{A}'`,
			`UPDATE ctrlz.users SET phone_e164 = '+989120000001' WHERE tenant_id = '{B}'`,
			`UPDATE ctrlz.users SET phone_e164 = '+989120000002' WHERE tenant_id = '{A}'`,
		},
		got:     perTenant(`SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '{T}'`),
		normal:  "+989120000002/+989120000001",
		closing: "+989120000001/+989120000002",
	},
	// Two timelines counted the same credential generation with different numbers: A's number moved with no generation step and B took it.
	// Holds the phone in the test of u_diff: without it A keeps the number and B's update meets users_phone_e164_key.
	"number_moved_at_the_same_generation": {
		live: []string{
			`ALTER TABLE ctrlz.users DISABLE TRIGGER credential_gen_bump`,
			`UPDATE ctrlz.users SET phone_e164 = '+989141110042' WHERE tenant_id = '{A}'`,
			`ALTER TABLE ctrlz.users ENABLE TRIGGER credential_gen_bump`,
			`UPDATE ctrlz.users SET phone_e164 = '+989120000001' WHERE tenant_id = '{B}'`,
		},
		got:     perTenant(`SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '{T}'`),
		normal:  "+989141110042/+989120000001",
		closing: "+989120000001/+989120000002",
	},
	// An account that the facts do not know (made on a timeline that a later restore left) holds the number that the newest database gave
	// A. Holds the UPDATE of such users before the second pass of 6b.
	"number_held_by_an_account_the_facts_do_not_know": {
		old: []string{
			`INSERT INTO ctrlz.tenants (id, plan_id) SELECT '` + leftTenant + `', id FROM ctrlz.plans WHERE is_default`,
			`INSERT INTO ctrlz.users (tenant_id, id, phone_e164, password_hash) VALUES ('` + leftTenant + `', '00000000-0000-7000-8000-0000000000cd', '+989141110031', 'argon2id$left')`,
		},
		live: []string{`UPDATE ctrlz.users SET phone_e164 = '+989141110031' WHERE tenant_id = '{A}'`},
		got: `SELECT concat_ws('/', (SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '{A}'),
			(SELECT left(phone_e164, 3) FROM ctrlz.users WHERE tenant_id = '` + leftTenant + `'))`,
		normal:  "+989141110031/+99",
		closing: "+989120000001/+98",
	},
	// A gateway was deleted and made again for the same provider. Holds the DELETE before gw_diff (sms_gateways_provider_uq), and the
	// join of gw_diff by provider: closing-only writes no gateway and disables the one made again since.
	"gateway_made_again": {
		both: []string{
			`INSERT INTO ctrlz.sms_gateways (id, provider, role, credentials_ct) VALUES ('00000000-0000-7000-8000-000000000151', 'sms_ir', 'fallback', '\x01')`,
			`INSERT INTO ctrlz.sms_provider_templates (gateway_id, key, locale, provider_template_id, param_names) VALUES ('00000000-0000-7000-8000-000000000151', 'otp', 'fa', '151', '{CODE}')`,
		},
		live: []string{
			`DELETE FROM ctrlz.sms_gateways WHERE provider = 'sms_ir'`,
			`INSERT INTO ctrlz.sms_gateways (id, provider, role, credentials_ct) VALUES ('00000000-0000-7000-8000-000000000152', 'sms_ir', 'fallback', '\x02')`,
			`INSERT INTO ctrlz.sms_provider_templates (gateway_id, key, locale, provider_template_id, param_names) VALUES ('00000000-0000-7000-8000-000000000152', 'otp', 'fa', '152', '{CODE}')`,
		},
		got: `SELECT concat_ws('/', (SELECT string_agg(right(id::text, 4) || ':' || role, ',' ORDER BY provider) FROM ctrlz.sms_gateways),
			(SELECT string_agg(provider_template_id, ',') FROM ctrlz.sms_provider_templates WHERE gateway_id <> '00000000-0000-7000-8000-0000000000f1'))`,
		normal:  "00f1:primary,0152:fallback/152",
		closing: "00f1:primary,0151:disabled/151",
	},
	// A claim is suspended on one timeline and active on the other, and the claim with its address the reverse. Holds the UPDATE that
	// suspends before anything is made active (ip_claims_no_overlap). There are two such pairs, mirrored, so that in whatever order the rows are
	// met one of the pairs has its claim activated while the other claim of its address is still live, were the UPDATE not there.
	"claim_suspended_on_a_left_timeline": {
		both: []string{`INSERT INTO ctrlz.ip_claims (tenant_id, id, endpoint_id, cidr, state, source, proof_method, proven_at) VALUES
			('{A}', '00000000-0000-7000-8000-000000000c1a', '{eA}', '10.9.0.1/32', 'active', 'link', 'link', now()),
			('{B}', '00000000-0000-7000-8000-000000000c2a', '{eB}', '10.9.0.1/32', 'suspended', 'link', 'link', now()),
			('{B}', '00000000-0000-7000-8000-000000000c2b', '{eB}', '10.9.0.2/32', 'active', 'link', 'link', now()),
			('{A}', '00000000-0000-7000-8000-000000000c1b', '{eA}', '10.9.0.2/32', 'suspended', 'link', 'link', now())`},
		old: []string{
			`UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = '00000000-0000-7000-8000-000000000c1a'`,
			`UPDATE ctrlz.ip_claims SET state = 'active' WHERE id = '00000000-0000-7000-8000-000000000c2a'`,
			`UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = '00000000-0000-7000-8000-000000000c2b'`,
			`UPDATE ctrlz.ip_claims SET state = 'active' WHERE id = '00000000-0000-7000-8000-000000000c1b'`,
		},
		got: perTenant(`SELECT string_agg(host(cidr) || ':' || state, ',' ORDER BY cidr) FROM ctrlz.ip_claims
			WHERE cidr <<= '10.9.0.0/24' AND tenant_id = '{T}'`),
		normal:  "10.9.0.1:active,10.9.0.2:suspended/10.9.0.1:suspended,10.9.0.2:active",
		closing: "10.9.0.1:suspended,10.9.0.2:suspended/10.9.0.1:suspended,10.9.0.2:suspended",
	},
	// A timeline that a later restore left holds nodes further on than the newest database: node-1's Xray revision is ahead, node-2 is
	// revoked there and node-3 approved there. Holds the two UPDATEs of the nodes' facts before the put (nodes_xray_rev_forward,
	// nodes_revoked_terminal). Closing-only without `facts` writes no node, so what the restored database holds stays.
	"nodes_of_a_left_timeline": {
		both: []string{`INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ('{c3}', 3, 'node-3', 'pending', '192.0.2.3')`},
		old: []string{
			`UPDATE ctrlz.nodes SET xray_rev = 5 WHERE id = '{c1}'`,
			`UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = '{c2}'`,
			`UPDATE ctrlz.nodes SET status = 'active' WHERE id = '{c3}'`,
		},
		got:     `SELECT string_agg(name || ':' || status || ':' || xray_rev, ',' ORDER BY name) FROM ctrlz.nodes`,
		normal:  "node-1:active:5,node-2:revoked:0,node-3:revoked:0",
		closing: "node-1:active:5,node-2:revoked:0,node-3:active:0",
	},
	// A left timeline gave up an address as a proxy address that the newest database gives node-1 as its DNS address. Holds the DELETE of
	// contradicting rows of node_addresses_retired (nodes_address_role, checked at the commit).
	"address_role_of_a_left_timeline": {
		old:  []string{`INSERT INTO ctrlz.node_addresses_retired (address, role, node_id) VALUES ('192.0.2.50', 'proxy', '{c1}')`},
		live: []string{`UPDATE ctrlz.nodes SET dns_advertised_ip = '192.0.2.50' WHERE id = '{c1}'`},
		got: `SELECT concat_ws('/', (SELECT host(dns_advertised_ip) FROM ctrlz.nodes WHERE id = '{c1}'),
			(SELECT count(*) FROM ctrlz.node_addresses_retired WHERE address = '192.0.2.50' AND role <> 'dns'))`,
		normal:  "192.0.2.50/0",
		closing: "192.0.2.1/1",
	},
	// The restored database is from before the admin was made (or has another one): what names the admin is written without the name.
	// Holds the UPDATE of the facts after section 7; each column it names meets its foreign key without it.
	"admin_the_restored_database_does_not_have": {
		both: []string{
			caseSrc,
			`INSERT INTO ctrlz.certificates (id, kind, chain_pem, not_before, not_after, state)
				VALUES ('00000000-0000-7000-8000-000000000135', 'node_ca', 'k5', now() - interval '1 day', now() + interval '1 year', 'retired')`,
		},
		old: []string{`DELETE FROM ctrlz.admin_users`},
		live: []string{
			`INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version, created_by) VALUES ('{c1}', 'node', 3, '` + seedAdmin + `')`,
			`INSERT INTO ctrlz.certificate_revocations (certificate_id, reason, requested_by) VALUES ('00000000-0000-7000-8000-000000000135', 'key_compromise', '` + seedAdmin + `')`,
			`INSERT INTO ctrlz.catalog_overrides (target, key, op, created_by) VALUES ('protected', 'bank.example.ir', 'add', '` + seedAdmin + `')`,
			`INSERT INTO ctrlz.catalog_revisions (id, source_id, sha256, origin, state, fetched_at, decided_by)
				VALUES ('00000000-0000-7000-8000-000000000150', 'hagezi/light', decode(repeat('0f', 32), 'hex'), 'online', 'rejected', '2026-01-01', '` + seedAdmin + `')`,
		},
		got: `SELECT concat_ws('/', (SELECT count(*) FROM ctrlz.node_bundle_wants WHERE created_by IS NULL),
			(SELECT count(*) FROM ctrlz.certificate_revocations WHERE requested_by IS NULL),
			(SELECT count(*) FROM ctrlz.catalog_overrides WHERE key = 'bank.example.ir' AND created_by IS NULL),
			(SELECT count(*) FROM ctrlz.catalog_revisions WHERE state = 'rejected' AND decided_by IS NULL))`,
		normal:  "1/1/1/1",
		closing: "1/1/1/1",
	},
	// A was erased and purged after the point. The one delete of the tenant takes its pages with their logo and its schedule windows, whose
	// keys to the logo and to the profiles do not cascade by themselves; B keeps its own.
	"purged_account": {
		live: []string{
			`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, purged_at) VALUES ('{A}', 'user', false, now())`,
			`DELETE FROM ctrlz.tenants WHERE id = '{A}'`,
		},
		got: perTenant(`SELECT concat_ws(',', (SELECT count(*) FROM ctrlz.block_pages WHERE tenant_id = '{T}' AND logo_asset_id IS NOT NULL),
			(SELECT count(*) FROM ctrlz.tenant_assets WHERE tenant_id = '{T}'),
			(SELECT count(*) FROM ctrlz.schedule_windows WHERE tenant_id = '{T}' AND profile2_id IS NOT NULL))`),
		normal:  "0,0,0/1,1,1",
		closing: "0,0,0/1,1,1",
	},
	// The certificate in an issue slot was replaced: the slot holds one active row (certificates_issue_slot_uq). Holds the UPDATE that
	// retires every restored row before the put.
	"certificate_slot_taken_again": {
		both: []string{`INSERT INTO ctrlz.certificates (id, kind, chain_pem, not_before, not_after, state, issue_slot)
			VALUES ('00000000-0000-7000-8000-000000000136', 'panel', 'p1', now() - interval '1 day', now() + interval '1 year', 'active', 1)`},
		live: []string{
			`UPDATE ctrlz.certificates SET state = 'retired' WHERE id = '00000000-0000-7000-8000-000000000136'`,
			`INSERT INTO ctrlz.certificates (id, kind, chain_pem, not_before, not_after, state, issue_slot)
				VALUES ('00000000-0000-7000-8000-000000000137', 'panel', 'p2', now() - interval '1 day', now() + interval '1 year', 'active', 1)`,
		},
		got:     `SELECT string_agg(chain_pem || ':' || state, ',' ORDER BY chain_pem) FROM ctrlz.certificates WHERE kind = 'panel'`,
		normal:  "p1:retired,p2:active",
		closing: "p1:retired,p2:active",
	},
}

// The histories above, replayed in both modes. A case that the database refuses fails in l.replay with the database's own error.
func TestRestoreReplayHistory(t *testing.T) {
	for name, c := range historyCases {
		for _, closing := range []bool{false, true} {
			want, mode := c.normal, "normal"
			if closing {
				want, mode = c.closing, "closing only"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				l := newReplayLab(t)
				ids := caseIDs(l)
				for _, q := range c.both {
					l.execLive(ids.Replace(q))
					l.execOld(ids.Replace(q))
				}
				for _, q := range c.old {
					l.execOld(ids.Replace(q))
				}
				for _, q := range c.live {
					l.execLive(ids.Replace(q))
				}
				read := func() string {
					var got string
					if err := l.old.super.QueryRow(l.old.ctx, ids.Replace(c.got)).Scan(&got); err != nil {
						t.Fatalf("read: %v", err)
					}
					return got
				}
				if before := read(); !closing && before == want {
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
