package catalogtest_test

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The reviewed list of the replay (p7-admin-ops 9.7): every unique key, exclusion constraint, row trigger, foreign key, check of more than one
// column and identity column of a table that replay.sql writes. A delete of replay.sql reaches further than the table it names: the list also
// has the delete triggers of every table a cascade goes on to, and every foreign key that points into those tables and does not itself
// cascade. A table that a delete rewrites (SET NULL, SET DEFAULT) counts as written. Each of these could refuse a row of the facts that was
// valid in the newest database, and a restore that stops there is past the point where `abort` is refused.
//
// An entry names the replay case that shows the handling, or says why the replay cannot meet it and names the code that makes it so. A
// migration that adds one of these, drops one or changes its columns turns TestRestoreReplayKeysAreReviewed red. When it does: read what
// replay.sql writes into that table, think of the restored database of weeks ago (the same key under another id, the key moved between two
// rows, a parent that is not there, a move the guard does not allow, a number given again) and add the entry with its handling.

type reviewedRule struct {
	// handled is a case of factCases or historyCases. cannot is why no row of the facts can be refused by it.
	handled, cannot string
}

func handledBy(c string) reviewedRule      { return reviewedRule{handled: c} }
func cannotRefuse(why string) reviewedRule { return reviewedRule{cannot: why} }

// Reasons that many entries share.
const (
	whyNotWritten = "replay.sql writes none of these columns: it updates other columns of rows that the restored database has, or deletes rows"
	whyEndsOnly   = "section 14 of replay.sql only moves open rows to an ended state, which leaves the partial index, and opens none"
	whyRevokes    = "replay.sql only revokes or deletes these rows (sections 8 and 15) and writes no token: sources.go carries none"
	whyWholeRow   = "pg_temp.put writes the whole row of the newest database, which passed the same rule there, and no other statement writes these columns"
	whyUsersThere = "the row is written only for a user that the restored database has (pg_temp.put's condition, or pg_temp.u_diff, which is made from ctrlz.users)"
)

var reviewedRules = map[string]reviewedRule{
	// Unique keys and exclusion constraints.
	"unique account_erasures(tenant_id) partial":                          handledBy("erasure_taken_back_and_asked_again"),
	"unique acme_accounts(ca)":                                            handledBy("acme_accounts"),
	"unique acme_orders(kind,names,expr) partial":                         cannotRefuse(whyEndsOnly),
	"unique acme_settings(singleton)":                                     cannotRefuse("section 10 of replay.sql updates the one row and never writes the column"),
	"unique admin_action_days(day,kind)":                                  handledBy("admin_action_days"),
	"unique admin_jobs(kind) partial":                                     cannotRefuse("every INSERT of a job in replay.sql is ON CONFLICT DO NOTHING"),
	"unique admin_phone_changes(tenant_id,user_id) partial":               cannotRefuse("sections 2 and 6b of replay.sql only end a change (ended_at), which leaves the index, and insert none"),
	"unique admin_sessions(token_hash)":                                   cannotRefuse(whyRevokes),
	"unique admin_users(username)":                                        cannotRefuse("there is one admin for the life of an installation (bootstrap inserts it WHERE NOT EXISTS and no role may delete it), and replay.sql inserts none"),
	"unique analytics_purges(tenant_id,endpoint_id,scope,reason) partial": handledBy("purge_masked_and_raised_again"),
	"unique analytics_read_floors(tenant_id,endpoint_id,scope)":           handledBy("floor_raised_again"),
	"unique api_tokens(token_hash)":                                       cannotRefuse(whyRevokes),
	"unique auth_tickets(token_hash)":                                     cannotRefuse("section 15 of replay.sql only deletes the tickets"),
	"unique authorized_ips(tenant_id,endpoint_id,cidr)":                   cannotRefuse("replay.sql inserts no address and writes neither cidr nor endpoint_id (section 3d sets ddns_host_id and deletes)"),
	"unique batch_jobs(tenant_id) partial":                                cannotRefuse(whyEndsOnly),
	"unique bundle_uploads(admin_id) partial":                             cannotRefuse(whyEndsOnly),
	"unique bundles(kind) partial x2":                                     handledBy("bundles"),
	"unique bundles(kind,version)":                                        handledBy("bundles"),
	"unique catalog_overrides(target,key)":                                handledBy("catalog_overrides_lists"),
	"unique catalog_requests(kind,params_sha256) partial":                 cannotRefuse("section 14 ends every open request first and inserts its one rebuild WHERE NOT EXISTS an open one"),
	"unique catalog_revisions(source_id) partial x2":                      handledBy("catalog_revisions_rejected"),
	"unique catalog_revisions(source_id,sha256)":                          cannotRefuse("the insert of section 12 of replay.sql is WHERE NOT EXISTS a row of that source and hash"),
	"unique certificate_revocations(certificate_id)":                      handledBy("certificate_revocations"),
	"unique certificates(kind,issue_slot) partial":                        handledBy("certificate_slot_taken_again"),
	"unique clients(tenant_id,endpoint_id,label)":                         cannotRefuse("replay.sql writes analytics_level of a client and nothing else, and inserts none"),
	"unique domain_settings(singleton)":                                   handledBy("domain_settings"),
	"unique endpoint_ddns_hosts(tenant_id,endpoint_id,hostname)":          cannotRefuse("replay.sql only deletes hosts (section 3d)"),
	"unique endpoints(claim_link_hash)":                                   cannotRefuse("a link's hash is of a random token made for one Endpoint (internal/endpoints) and no path moves it, so only that Endpoint ever holds it"),
	"unique endpoints(id)":                                                cannotRefuse("replay.sql inserts no Endpoint and writes no id"),
	"unique endpoints(resolver_id)":                                       cannotRefuse("a resolver id is random (shared/identity.NewResolverID, pg_temp.rand_resolver) and no path moves one between Endpoints"),
	"unique filter_preview_jobs(tenant_id) partial":                       cannotRefuse(whyEndsOnly),
	"unique free_dns_settings(singleton)":                                 cannotRefuse("section 10 of replay.sql updates the one row and never writes the column"),
	"unique geoip_versions(kind) partial":                                 handledBy("catalog_revisions_rejected"),
	"unique invites(token_hash)":                                          cannotRefuse("replay.sql writes used_at and revoked_at of an invite, or deletes it"),
	"exclude ip_claims(cidr)":                                             handledBy("claim_suspended_on_a_left_timeline"),
	"unique node_bundle_wants(node_id,kind)":                              handledBy("node_bundle_wants"),
	"unique node_enrollments(token_hash)":                                 cannotRefuse("section 14 of replay.sql only expires enrollments"),
	"unique node_location_configs(node_id,tag)":                           cannotRefuse("section 13 of replay.sql writes enabled and fragment only"),
	"unique node_resolver_rules(node_id,position)":                        handledBy("node_resolver_rules"),
	"unique node_spki_retired(spki_sha256)":                               handledBy("node_spki_retired"),
	"unique node_upstreams(node_id,group_name,position)":                  handledBy("node_upstreams"),
	"unique nodes(slot)":                                                  handledBy("nodes"),
	"unique nodes(spki_sha256)":                                           cannotRefuse("only the enrolment writes a node's key (store.qNodeInsert), no role may change it, and node_spki_retired keeps it from a second node, so a key stays with one id"),
	"unique notifications(tenant_id,kind,expr) partial":                   cannotRefuse("replay.sql writes its notices with params '{}', which the index does not hold"),
	"unique profile_download_tokens(token_hash)":                          cannotRefuse(whyRevokes),
	"unique public_settings(singleton)":                                   cannotRefuse("replay.sql updates the one row and never writes the column"),
	"unique refresh_tokens(token_hash)":                                   cannotRefuse(whyRevokes),
	"unique restore_phones(tenant_id,user_id,phone_e164)":                 handledBy("restore_phones"),
	"unique sessions(tenant_id,user_id,id)":                               cannotRefuse(whyRevokes),
	"unique sessions(token_hash)":                                         cannotRefuse(whyRevokes),
	"unique setup_share_tokens(token_hash)":                               cannotRefuse(whyRevokes),
	"unique sms_counters(day,scope,key)":                                  handledBy("sms_counters"),
	"unique sms_gateways(provider)":                                       handledBy("gateway_made_again"),
	"unique sms_gateways(role) partial":                                   handledBy("sms_gateways"),
	"unique sms_provider_templates(gateway_id,key,locale)":                handledBy("sms_provider_templates"),
	"unique system_settings(singleton)":                                   cannotRefuse("section 10 of replay.sql updates the one row and never writes the column"),
	"unique update_status(class)":                                         cannotRefuse("replay.sql writes enabled of a row that is there and inserts none"),
	"unique users(phone_e164)":                                            handledBy("number_held_by_an_account_the_facts_do_not_know"),
	"unique users(tenant_id) partial":                                     cannotRefuse("replay.sql inserts no user and writes no role"),
	"unique webauthn_config(singleton)":                                   handledBy("webauthn_config"),
	"unique webauthn_credentials(credential_id)":                          cannotRefuse("an authenticator makes a new credential id at each registration, and section 7 of replay.sql deletes an account's passkeys that the facts lack before it writes theirs"),

	// Row triggers and constraint triggers.
	"trigger account_erasures.account_erasure_waits":                   cannotRefuse("it passes a superuser session (is_superuser), which the replay is"),
	"trigger admin_jobs.admin_jobs_hub_kind":                           cannotRefuse("it limits the roles ctrlz_hub and ctrlz_worker only, and the replay is neither"),
	"trigger admin_users.credential_gen_bump":                          cannotRefuse("it only writes credential_gen and refuses nothing; section 16 sets the generation after it"),
	"trigger analytics_purges.account_purge_waits":                     cannotRefuse("it leaves a row out (RETURN NULL) and raises nothing: the purge of an account inside its grace waits, as it must"),
	"trigger analytics_read_floors.analytics_read_floors_keep_greater": handledBy("floor_raised_again"),
	"trigger api_tokens.revocation_stays":                              cannotRefuse("replay.sql writes revoked_at only WHERE revoked_at IS NULL"),
	"trigger free_dns_settings.free_dns_settings_version":              cannotRefuse("it only writes version and refuses nothing"),
	"trigger ip_claims.suspended_claim_stays":                          cannotRefuse("replay.sql deletes no claim: only the cascade of a tenant's deletion does, and the guard passes once the tenant is gone"),
	"trigger node_enrollments.node_enrollments_frozen":                 cannotRefuse("section 14 of replay.sql moves only issued and pending_approval to expired, which it allows"),
	"trigger node_location_configs.location_availability_sync":         cannotRefuse("it keeps location_availability in step and raises nothing"),
	"trigger node_location_configs.node_location_configs_limit":        cannotRefuse("section 13 changes no row count, and 64 fragments of 32 KiB (node_location_configs_fragment_size) are the whole 2 MiB it allows"),
	"trigger node_pairs.node_pairs_one_peer":                           handledBy("node_pairs"),
	"trigger node_upstreams.node_upstreams_no_loop":                    cannotRefuse("it is deferred, and at the commit the upstreams and addresses are those of the newest database (machines_all) or untouched"),
	"trigger nodes.node_spki_retire_on_delete":                         cannotRefuse("it inserts into node_spki_retired ON CONFLICT DO NOTHING"),
	"trigger nodes.node_spki_retire_on_revoke":                         cannotRefuse("it inserts into node_spki_retired ON CONFLICT DO NOTHING"),
	"trigger nodes.node_upstreams_no_loop":                             cannotRefuse("it is deferred, and at the commit the upstreams and addresses are those of the newest database (machines_all) or untouched"),
	"trigger nodes.nodes_address_claimed":                              cannotRefuse("section 4 of replay.sql leaves live only claims that the facts hold, and no node address of the newest database lies in one of those"),
	"trigger nodes.nodes_address_retire_on_delete":                     cannotRefuse("it only records the address given up, in node_addresses_retired"),
	"trigger nodes.nodes_address_retire_on_update":                     cannotRefuse("it only records the address given up, in node_addresses_retired"),
	"trigger nodes.nodes_address_role":                                 handledBy("address_role_of_a_left_timeline"),
	"trigger nodes.nodes_revoked_terminal":                             handledBy("nodes_of_a_left_timeline"),
	"trigger nodes.nodes_role_hold":                                    cannotRefuse("it only sets role_held and refuses nothing"),
	"trigger nodes.nodes_xray_rev_forward":                             handledBy("nodes_of_a_left_timeline"),
	"trigger otp_challenges.otp_challenges_deliverable":                cannotRefuse("section 15 of replay.sql writes consumed_at only, and the guard refuses a change of deliverable alone"),
	"trigger profiles.promote_profile2":                                cannotRefuse("it moves the clients of a deleted profile to their second one; only a tenant's deletion deletes a profile here, as ctrlz_fn.worker_purge_tenant does"),
	"trigger refresh_tokens.revocation_stays":                          cannotRefuse("replay.sql writes revoked_at only WHERE revoked_at IS NULL"),
	"trigger sessions.revocation_stays":                                cannotRefuse("replay.sql writes revoked_at only WHERE revoked_at IS NULL"),
	"trigger sms_counters.sms_counters_guard":                          handledBy("sms_counters"),
	"trigger tenants.tenants_deleting_stamp":                           cannotRefuse("it only stamps deleted_at, which section 2 of replay.sql sets again after it"),
	"trigger tenants.tenants_ends_phone_changes":                       cannotRefuse("it passes a superuser session (is_superuser), which the replay is"),
	"trigger tenants.tenants_status_moves":                             cannotRefuse("it passes a superuser session (is_superuser), which the replay is"),
	"trigger users.credential_gen_bump":                                cannotRefuse("it only writes credential_gen and refuses nothing; section 16 sets the generation after it"),

	// Foreign keys.
	"fk acme_accounts(accepted_by)->admin_users":                             handledBy("admin_the_restored_database_does_not_have"),
	"fk acme_orders(certificate_id)->certificates":                           cannotRefuse(whyNotWritten),
	"fk acme_orders(requested_by)->admin_users":                              cannotRefuse(whyNotWritten),
	"fk admin_jobs(created_by)->admin_users":                                 cannotRefuse("replay.sql queues its jobs without created_by"),
	"fk admin_phone_changes(tenant_id)->tenants":                             cannotRefuse(whyNotWritten),
	"fk admin_phone_changes(tenant_id,user_id)->users":                       cannotRefuse(whyNotWritten),
	"fk admin_sessions(admin_id)->admin_users":                               cannotRefuse(whyNotWritten),
	"fk analytics_read_floors(tenant_id)->tenants":                           cannotRefuse("the floor is written only for a tenant that the restored database has (pg_temp.put's condition)"),
	"fk api_tokens(tenant_id)->tenants":                                      cannotRefuse(whyNotWritten),
	"fk api_tokens(tenant_id,user_id)->users":                                cannotRefuse(whyNotWritten),
	"fk authorized_ips(tenant_id)->tenants":                                  cannotRefuse(whyNotWritten),
	"fk authorized_ips(tenant_id,ddns_host_id)->endpoint_ddns_hosts":         handledBy("address_follows_its_ddns_host"),
	"fk authorized_ips(tenant_id,endpoint_id)->endpoints":                    cannotRefuse(whyNotWritten),
	"fk batch_jobs(tenant_id)->tenants":                                      cannotRefuse(whyNotWritten),
	"fk batch_jobs(tenant_id,profile_id)->profiles":                          cannotRefuse(whyNotWritten),
	"fk block_pages(tenant_id,logo_asset_id)->tenant_assets":                 handledBy("purged_account"),
	"fk bundle_requests(created_by)->admin_users":                            cannotRefuse(whyNotWritten),
	"fk bundle_uploads(admin_id)->admin_users":                               cannotRefuse(whyNotWritten),
	"fk catalog_overrides(created_by)->admin_users":                          handledBy("admin_the_restored_database_does_not_have"),
	"fk catalog_requests(requested_by)->admin_users":                         cannotRefuse("replay.sql queues its rebuild without requested_by"),
	"fk catalog_revisions(decided_by)->admin_users":                          handledBy("admin_the_restored_database_does_not_have"),
	"fk catalog_revisions(source_id)->catalog_sources":                       cannotRefuse("the insert of section 12 of replay.sql is WHERE EXISTS the source"),
	"fk certificate_revocations(certificate_id)->certificates":               handledBy("certificate_revocations"),
	"fk certificate_revocations(requested_by)->admin_users":                  handledBy("admin_the_restored_database_does_not_have"),
	"fk clients(tenant_id)->tenants":                                         cannotRefuse(whyNotWritten),
	"fk clients(tenant_id,endpoint_id)->endpoints":                           cannotRefuse(whyNotWritten),
	"fk clients(tenant_id,profile2_id)->profiles":                            cannotRefuse(whyNotWritten),
	"fk clients(tenant_id,profile_id)->profiles":                             cannotRefuse(whyNotWritten),
	"fk domain_settings(applied_admin_cert_id)->certificates":                cannotRefuse("the facts carry every certificate (sources.go) and section 10 of replay.sql writes them before domain_settings"),
	"fk domain_settings(applied_claim_cert_id)->certificates":                cannotRefuse("the facts carry every certificate (sources.go) and section 10 of replay.sql writes them before domain_settings"),
	"fk domain_settings(applied_panel_cert_id)->certificates":                cannotRefuse("the facts carry every certificate (sources.go) and section 10 of replay.sql writes them before domain_settings"),
	"fk domain_settings(pinned_admin_cert_id)->certificates":                 cannotRefuse("the facts carry every certificate (sources.go) and section 10 of replay.sql writes them before domain_settings"),
	"fk domain_settings(pinned_panel_cert_id)->certificates":                 cannotRefuse("the facts carry every certificate (sources.go) and section 10 of replay.sql writes them before domain_settings"),
	"fk endpoint_ddns_hosts(tenant_id)->tenants":                             cannotRefuse(whyNotWritten),
	"fk endpoint_ddns_hosts(tenant_id,endpoint_id)->endpoints":               cannotRefuse(whyNotWritten),
	"fk endpoints(pair_override_node_a)->nodes":                              cannotRefuse("no role may write the column (it is always NULL in version 1, D30), so no node that goes is named by it"),
	"fk endpoints(pair_override_node_b)->nodes":                              cannotRefuse("no role may write the column (it is always NULL in version 1, D30), so no node that goes is named by it"),
	"fk endpoints(tenant_id)->tenants":                                       cannotRefuse(whyNotWritten),
	"fk endpoints(tenant_id,group_id)->endpoint_groups":                      cannotRefuse(whyNotWritten),
	"fk endpoints(tenant_id,profile2_id)->profiles":                          cannotRefuse(whyNotWritten),
	"fk endpoints(tenant_id,profile_id)->profiles":                           cannotRefuse(whyNotWritten),
	"fk endpoints(type)->endpoint_types":                                     cannotRefuse(whyNotWritten),
	"fk filter_preview_jobs(filter_id)->catalog_filter":                      cannotRefuse(whyNotWritten),
	"fk filter_preview_jobs(tenant_id)->tenants":                             cannotRefuse(whyNotWritten),
	"fk filter_preview_jobs(tenant_id,profile_id)->profiles":                 cannotRefuse(whyNotWritten),
	"fk geoip_versions(revision_id)->catalog_revisions":                      cannotRefuse(whyNotWritten),
	"fk invites(created_by)->admin_users":                                    cannotRefuse(whyNotWritten),
	"fk ip_claims(tenant_id)->tenants":                                       cannotRefuse(whyNotWritten),
	"fk ip_claims(tenant_id,endpoint_id)->endpoints":                         cannotRefuse(whyNotWritten),
	"fk job_outbox(tenant_id)->tenants":                                      cannotRefuse("section 14 of replay.sql only deletes the outbox"),
	"fk node_bundle_wants(created_by)->admin_users":                          handledBy("admin_the_restored_database_does_not_have"),
	"fk node_bundle_wants(node_id)->nodes":                                   handledBy("node_bundle_wants"),
	"fk node_dns_requests(node_id)->nodes":                                   cannotRefuse(whyNotWritten),
	"fk node_dns_requests(requested_by)->admin_users":                        cannotRefuse(whyNotWritten),
	"fk node_enrollments(approved_by)->admin_users":                          cannotRefuse(whyNotWritten),
	"fk node_enrollments(node_id)->nodes":                                    cannotRefuse(whyNotWritten),
	"fk node_location_configs(location_id)->locations":                       cannotRefuse(whyNotWritten),
	"fk node_location_configs(node_id)->nodes":                               cannotRefuse(whyNotWritten),
	"fk node_pairs(fallback_node_id)->nodes":                                 handledBy("nodes"),
	"fk node_pairs(primary_node_id)->nodes":                                  handledBy("nodes"),
	"fk node_resolver_rules(node_id)->nodes":                                 cannotRefuse("rules are written only with every node of the facts (machines_all), after section 9 wrote the nodes"),
	"fk node_upstreams(node_id)->nodes":                                      cannotRefuse("upstreams are written only with every node of the facts (machines_all), after section 9 wrote the nodes"),
	"fk node_upstreams(via_location_id)->locations":                          handledBy("node_upstreams"),
	"fk notifications(tenant_id)->tenants":                                   cannotRefuse("replay.sql notifies only the tenants of the changes of number it just ended, which are in the restored database"),
	"fk profile_download_tokens(tenant_id)->tenants":                         cannotRefuse(whyRevokes),
	"fk profile_download_tokens(tenant_id,endpoint_id)->endpoints":           cannotRefuse(whyRevokes),
	"fk profile_download_tokens(tenant_id,via_share_id)->setup_share_tokens": cannotRefuse(whyRevokes),
	"fk profiles(tenant_id)->tenants":                                        cannotRefuse(whyNotWritten),
	"fk profiles(tenant_id,locked_by)->users":                                cannotRefuse("a tenant's one user is made with the tenant and replay.sql changes no id of a user, so the locker of a restored tenant is there"),
	"fk public_settings(global_pair_id)->node_pairs":                         handledBy("nodes"),
	"fk recovery_codes(tenant_id)->tenants":                                  cannotRefuse(whyUsersThere),
	"fk recovery_codes(tenant_id,user_id)->users":                            cannotRefuse(whyUsersThere),
	"fk refresh_tokens(tenant_id)->tenants":                                  cannotRefuse(whyRevokes),
	"fk refresh_tokens(tenant_id,user_id)->users":                            cannotRefuse(whyRevokes),
	"fk refresh_tokens(tenant_id,user_id,session_id)->sessions":              cannotRefuse(whyRevokes),
	"fk restore_phones(tenant_id)->tenants":                                  cannotRefuse(whyUsersThere),
	"fk restore_phones(tenant_id,user_id)->users":                            cannotRefuse(whyUsersThere),
	"fk schedule_windows(tenant_id,profile_id)->profiles":                    handledBy("purged_account"),
	"fk schedule_windows(tenant_id,profile2_id)->profiles":                   handledBy("purged_account"),
	"fk sessions(tenant_id)->tenants":                                        cannotRefuse(whyRevokes),
	"fk sessions(tenant_id,user_id)->users":                                  cannotRefuse(whyRevokes),
	"fk setup_share_tokens(tenant_id)->tenants":                              cannotRefuse(whyRevokes),
	"fk setup_share_tokens(tenant_id,endpoint_id)->endpoints":                cannotRefuse(whyRevokes),
	"fk sms_deliveries(gateway_id)->sms_gateways":                            cannotRefuse("the delete of section 11 of replay.sql empties the column, which takes NULL, and the table has no key, check or trigger on it"),
	"fk sms_outbox(created_by)->admin_users":                                 cannotRefuse(whyNotWritten),
	"fk sms_outbox(gateway_id)->sms_gateways":                                cannotRefuse("replay.sql writes state and last_error of a message; a gateway that section 11 deletes takes its messages with it (ON DELETE CASCADE)"),
	"fk sms_provider_templates(gateway_id)->sms_gateways":                    cannotRefuse("a template is written only WHERE EXISTS its gateway (section 11 of replay.sql)"),
	"fk tenant_audit_log(tenant_id)->tenants":                                cannotRefuse("replay.sql writes a row only for the tenant of a change of number that it just ended"),
	"fk tenants(plan_id)->plans":                                             cannotRefuse(whyNotWritten),
	"fk user_resets(tenant_id)->tenants":                                     cannotRefuse(whyUsersThere),
	"fk user_resets(tenant_id,user_id)->users":                               cannotRefuse(whyUsersThere),
	"fk users(tenant_id)->tenants":                                           cannotRefuse(whyNotWritten),
	"fk webauthn_credentials(tenant_id)->tenants":                            cannotRefuse(whyUsersThere),
	"fk webauthn_credentials(tenant_id,user_id)->users":                      cannotRefuse(whyUsersThere),

	// Checks of more than one column: a replay that mixes a column of the restored row with one of the facts could break them.
	"check acme_orders(created_at,finished_at,state)":                             cannotRefuse("section 14 of replay.sql sets state and finished_at together, at a time after the order was made"),
	"check admin_phone_changes(apply_after,requested_at)":                         cannotRefuse(whyNotWritten),
	"check admin_phone_changes(ended_at,outcome)":                                 cannotRefuse("replay.sql sets ended_at and outcome together"),
	"check admin_sessions(step_up_hash,step_up_target,step_up_until)":             cannotRefuse(whyNotWritten),
	"check announcements(audience,plan_id)":                                       cannotRefuse(whyNotWritten),
	"check announcements(audience,tenant_id)":                                     cannotRefuse(whyNotWritten),
	"check announcements(ends_at,starts_at)":                                      cannotRefuse(whyNotWritten),
	"check auth_tickets(created_at,expires_at)":                                   cannotRefuse("section 15 of replay.sql only deletes the tickets"),
	"check bundle_requests(action,class,kind,version)":                            cannotRefuse(whyNotWritten),
	"check catalog_sources(enabled,id)":                                           cannotRefuse("every statement of replay.sql that turns a source off leaves out `base`"),
	"check catalog_sources(parsing,parsing_tries)":                                cannotRefuse(whyNotWritten),
	"check certificates(issue_slot,kind,source)":                                  cannotRefuse(whyWholeRow),
	"check certificates(not_after,not_before)":                                    cannotRefuse(whyWholeRow),
	"check clients(profile2_id,profile_id)":                                       cannotRefuse(whyNotWritten),
	"check endpoints(claim_link_at,claim_link_ct,claim_link_hash,claim_link_key)": cannotRefuse("sections 3b2 and 3b3 of replay.sql set the four together, from one row or to NULL"),
	"check endpoints(pair_override_node_a,pair_override_node_b)":                  cannotRefuse(whyNotWritten),
	"check endpoints(profile2_id,profile_id)":                                     cannotRefuse(whyNotWritten),
	"check ip_claims(cidr,proven_at,source,state)":                                cannotRefuse("state and proven_at come from one row of the facts, and a claim's cidr and source never change"),
	"check node_enrollments(dns_advertised_ip,dns_bind_ip,free_advertised_ip,free_bind_ip,proxy_advertised_ip,proxy_bind_ip)": cannotRefuse(whyNotWritten),
	"check node_enrollments(free_advertised_ip,free_bind_ip)":                                                                 cannotRefuse(whyNotWritten),
	"check node_enrollments(key_fingerprint,spki_sha256)":                                                                     cannotRefuse(whyNotWritten),
	"check node_enrollments(refused_at,refused_from)":                                                                         cannotRefuse(whyNotWritten),
	"check node_pairs(fallback_node_id,primary_node_id)":                                                                      cannotRefuse(whyWholeRow),
	"check node_resolver_rules(final_default,match_value)":                                                                    cannotRefuse(whyWholeRow),
	"check node_upstreams(address,bootstrap_ip,kind)":                                                                         cannotRefuse(whyWholeRow),
	"check node_upstreams(address,kind)":                                                                                      cannotRefuse(whyWholeRow),
	"check node_upstreams(bootstrap_ip,kind)":                                                                                 cannotRefuse(whyWholeRow),
	"check nodes(dns_advertised_ip,dns_bind_ip,free_advertised_ip,free_bind_ip,proxy_advertised_ip,proxy_bind_ip)":            cannotRefuse(whyWholeRow),
	"check nodes(free_advertised_ip,free_bind_ip)":                                                                            cannotRefuse(whyWholeRow),
	"check otp_challenges(purpose,tenant_id)":                                                                                 cannotRefuse(whyNotWritten),
	"check profiles(lock_password_hash,lock_state)":                                                                           cannotRefuse("section 3f of replay.sql sets the lock columns together from one row of the facts"),
	"check sessions(step_up_hash,step_up_target,step_up_until)":                                                               cannotRefuse(whyNotWritten),
	"check sms_gateways(credentials_pending_ct,pending_hint)":                                                                 cannotRefuse("a row is written whole from the facts, or the two are cleared together"),
	"check sms_gateways(held_code,held_ct_sum)":                                                                               cannotRefuse(whyWholeRow),
	"check sms_outbox(gateway_id,kind,params_ct,template_key)":                                                                cannotRefuse(whyNotWritten),
	"check users(must_reset,password_expires_at,password_hash)":                                                               cannotRefuse("section 6c of replay.sql takes the three from one row of the facts, or clears the hash and the expiry together"),

	// Identity columns: a restore gives the restored sequence's numbers again.
	"identity audit_log.id":              handledBy("audit_log"),
	"identity node_addresses_retired.id": cannotRefuse("only the retire triggers insert, with the next number of the restored sequence, and the facts carry no row of the table"),
}

var (
	fkLine        = regexp.MustCompile(`^(\w+)\([^)]*\) -> (\w+)\([^)]*\) (\w+)`)
	replayWritten = regexp.MustCompile(`(?:INSERT INTO|UPDATE|DELETE FROM|ALTER TABLE) ctrlz\.([a-z0-9_]+)|pg_temp\.put\('[a-z0-9_]+', '([a-z0-9_]+)'`)
	replayDeleted = regexp.MustCompile(`DELETE FROM ctrlz\.([a-z0-9_]+)`)
)

// replayTables are the tables that replay.sql writes and those it deletes from, read from its text so that a new statement is counted.
func replayTables(t *testing.T) (written, deleted []string) {
	t.Helper()
	script := facts.ReplaySQL()
	for _, m := range replayWritten.FindAllStringSubmatch(script, -1) {
		written = append(written, m[1]+m[2])
	}
	for _, m := range replayDeleted.FindAllStringSubmatch(script, -1) {
		deleted = append(deleted, m[1])
	}
	slices.Sort(written)
	slices.Sort(deleted)
	written, deleted = slices.Compact(written), slices.Compact(deleted)
	for _, want := range []string{"sms_counters", "analytics_read_floors", "nodes", "users"} {
		if !slices.Contains(written, want) {
			t.Fatalf("replay.sql is not read: %s is not among the written tables %v", want, written)
		}
	}
	return written, deleted
}

// ruleTable is the table of an id of reviewedRules.
func ruleTable(id string) string {
	_, rest, _ := strings.Cut(id, " ")
	if i := strings.IndexAny(rest, "(."); i >= 0 {
		return rest[:i]
	}
	return rest
}

// deleteReach reads foreign_keys.yaml, which check 07 holds to the catalog, for the tables that the deletes of replay.sql touch without naming
// them: those a cascade goes on to, and those one of whose keys points into them.
func deleteReach(t *testing.T, deleted []string) []string {
	t.Helper()
	fx, err := catalogtest.Load()
	if err != nil {
		t.Fatal(err)
	}
	type key struct{ child, parent, action string }
	var keys []key
	for _, line := range fx.ForeignKeys.ForeignKeys {
		m := fkLine.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("foreign_keys.yaml: a line that does not read: %s", line)
		}
		keys = append(keys, key{m[1], m[2], m[3]})
	}
	gone := slices.Clone(deleted)
	for i := 0; i < len(gone); i++ {
		for _, k := range keys {
			if k.parent == gone[i] && k.action == "cascade" && !slices.Contains(gone, k.child) {
				gone = append(gone, k.child)
			}
		}
	}
	reach := slices.Clone(gone)
	for _, k := range keys {
		if slices.Contains(gone, k.parent) && !slices.Contains(reach, k.child) {
			reach = append(reach, k.child)
		}
	}
	for _, want := range []string{"node_certs", "rules", "schedule_windows", "sms_deliveries"} {
		if !slices.Contains(reach, want) {
			t.Fatalf("the deletes of replay.sql are not followed: %s is not among %v", want, reach)
		}
	}
	return reach
}

// TestRestoreReplayReviewedListIsWhole needs no container: an entry has a case or a reason and not both, the case exists, and its table is one
// that replay.sql still writes or that one of its deletes still reaches. A case that is renamed or removed turns it red.
func TestRestoreReplayReviewedListIsWhole(t *testing.T) {
	written, deleted := replayTables(t)
	reach := deleteReach(t, deleted)
	for id, r := range reviewedRules {
		if (r.handled == "") == (r.cannot == "") {
			t.Errorf("%s: it names a replay case or says why it cannot refuse a row, one of the two", id)
		}
		if _, fact := factCases[r.handled]; r.handled != "" && !fact {
			if _, history := historyCases[r.handled]; !history {
				t.Errorf("%s: there is no replay case %q", id, r.handled)
			}
		}
		if table := ruleTable(id); !slices.Contains(written, table) && !slices.Contains(reach, table) {
			t.Errorf("%s: replay.sql writes no table %q and no delete of it reaches one", id, table)
		}
	}
}

// The queries of TestRestoreReplayKeysAreReviewed. $1 is the tables that replay.sql writes or rewrites; $2 is the tables it deletes from
// (qReplayCascade), and in the others the tables such a delete goes on to. A primary key of (id) or (tenant_id, id) is left out: the ids are
// random and no path gives an id to another row.
const (
	// A table and every table that a cascade goes on to from it, however many steps down.
	qReplayCascade = `
WITH RECURSIVE gone(oid) AS (
  SELECT c.oid FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace WHERE s.nspname = 'ctrlz' AND c.relname = ANY($1)
  UNION
  SELECT k.conrelid FROM pg_constraint k JOIN gone g ON k.confrelid = g.oid WHERE k.contype = 'f' AND k.confdeltype = 'c' AND k.conparentid = 0
)
SELECT c.relname::text FROM gone g JOIN pg_class c ON c.oid = g.oid`
	// The tables of which a delete from one of $1 rewrites rows.
	qReplayRewritten = `
SELECT DISTINCT c.relname::text
  FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace s ON s.oid = c.relnamespace JOIN pg_class p ON p.oid = k.confrelid
 WHERE k.contype = 'f' AND k.conparentid = 0 AND k.confdeltype IN ('n', 'd') AND s.nspname = 'ctrlz' AND p.relname = ANY($1)`
	qReplayKeys = `
SELECT c.relname::text, i.indisexclusion, i.indpred IS NOT NULL, i.indisprimary,
       ARRAY(SELECT coalesce(a.attname::text, 'expr') FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(n, ord)
               LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.n WHERE k.ord <= i.indnkeyatts ORDER BY k.ord)
  FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace s ON s.oid = c.relnamespace
 WHERE s.nspname = 'ctrlz' AND c.relname = ANY($1) AND (i.indisunique OR i.indisexclusion)`
	// 28 is the bits of INSERT, DELETE and UPDATE, and 8 that of DELETE alone.
	qReplayTriggers = `
SELECT c.relname::text || '.' || g.tgname::text
  FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_namespace s ON s.oid = c.relnamespace JOIN pg_proc p ON p.oid = g.tgfoid
 WHERE s.nspname = 'ctrlz' AND NOT g.tgisinternal AND g.tgparentid = 0 AND p.proname <> 'touch_updated_at'
   AND ((c.relname = ANY($1) AND (g.tgtype & 28) <> 0) OR (c.relname = ANY($2) AND (g.tgtype & 8) <> 0))`
	qReplayForeignKeys = `
SELECT c.relname::text,
       ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY AS u(n, ord)
               JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY u.ord),
       p.relname::text
  FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace s ON s.oid = c.relnamespace JOIN pg_class p ON p.oid = k.confrelid
 WHERE k.contype = 'f' AND k.conparentid = 0 AND s.nspname = 'ctrlz'
   AND (c.relname = ANY($1) OR (p.relname = ANY($2) AND k.confdeltype <> 'c'))`
	qReplayChecks = `
SELECT c.relname::text, ARRAY(SELECT a.attname::text FROM pg_attribute a WHERE a.attrelid = k.conrelid AND a.attnum = ANY(k.conkey))
  FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace s ON s.oid = c.relnamespace
 WHERE k.contype = 'c' AND s.nspname = 'ctrlz' AND c.relname = ANY($1) AND cardinality(k.conkey) > 1`
	qReplayIdentities = `
SELECT c.relname::text || '.' || a.attname::text
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace s ON s.oid = c.relnamespace
 WHERE s.nspname = 'ctrlz' AND c.relname = ANY($1) AND a.attnum > 0 AND NOT a.attisdropped
   AND (a.attidentity <> '' OR EXISTS (SELECT 1 FROM pg_attrdef d WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum
                                         AND pg_get_expr(d.adbin, d.adrelid) LIKE 'nextval(%'))`
)

// TestRestoreReplayKeysAreReviewed reads the catalog of a migrated database and compares it with reviewedRules, both ways. It catches the class
// of the two bugs the list was made after (the guard of sms_counters, the second key of analytics_read_floors): a key or a guard that a
// migration adds to a table of the replay, which then refuses a row of the facts and leaves a restore that cannot go on.
func TestRestoreReplayKeysAreReviewed(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := catalogConn(ctx, t, c.NewDB(ctx, t))
	written, deleted := replayTables(t)
	found := map[string]int{}
	each := func(sql string, scan func(pgx.Rows) error, args ...any) {
		t.Helper()
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				t.Fatal(err)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	names := func(sql string, tables []string) (out []string) {
		t.Helper()
		each(sql, func(r pgx.Rows) error {
			var name string
			if err := r.Scan(&name); err != nil {
				return err
			}
			out = append(out, name)
			return nil
		}, tables)
		return out
	}
	gone := names(qReplayCascade, deleted)
	for _, want := range []string{"node_certs", "rules", "schedule_windows"} {
		if !slices.Contains(gone, want) {
			t.Fatalf("the cascades are not followed: %s is not among %v", want, gone)
		}
	}
	touched := append(slices.Clone(written), names(qReplayRewritten, gone)...)
	slices.Sort(touched)
	touched = slices.Compact(touched)
	each(qReplayKeys, func(r pgx.Rows) error {
		var table string
		var exclusion, partial, primary bool
		var cols []string
		if err := r.Scan(&table, &exclusion, &partial, &primary, &cols); err != nil {
			return err
		}
		key := strings.Join(cols, ",")
		switch {
		case exclusion:
			found[fmt.Sprintf("exclude %s(%s)", table, key)]++
		case primary && (key == "id" || key == "tenant_id,id"):
		case partial:
			found[fmt.Sprintf("unique %s(%s) partial", table, key)]++
		default:
			found[fmt.Sprintf("unique %s(%s)", table, key)]++
		}
		return nil
	}, touched)
	one := func(kind string) func(pgx.Rows) error {
		return func(r pgx.Rows) error {
			var name string
			if err := r.Scan(&name); err != nil {
				return err
			}
			found[kind+" "+name]++
			return nil
		}
	}
	each(qReplayTriggers, one("trigger"), touched, gone)
	each(qReplayIdentities, one("identity"), touched)
	each(qReplayForeignKeys, func(r pgx.Rows) error {
		var table, parent string
		var cols []string
		if err := r.Scan(&table, &cols, &parent); err != nil {
			return err
		}
		found[fmt.Sprintf("fk %s(%s)->%s", table, strings.Join(cols, ","), parent)]++
		return nil
	}, touched, gone)
	each(qReplayChecks, func(r pgx.Rows) error {
		var table string
		var cols []string
		if err := r.Scan(&table, &cols); err != nil {
			return err
		}
		slices.Sort(cols)
		found[fmt.Sprintf("check %s(%s)", table, strings.Join(cols, ","))]++
		return nil
	}, touched)

	// Two of one id (the keys of the active and of the previous version of a bundle) are one id with its count, so that a third one is seen.
	ids := map[string]bool{}
	for id, n := range found {
		if n > 1 {
			id = fmt.Sprintf("%s x%d", id, n)
		}
		ids[id] = true
		if _, ok := reviewedRules[id]; !ok {
			t.Errorf("%q is not reviewed: say how replay.sql handles it, or why no row of the facts can be refused by it (reviewedRules)", id)
		}
	}
	for id := range reviewedRules {
		if !ids[id] {
			t.Errorf("%q is reviewed and the schema does not have it: remove or rename the entry", id)
		}
	}
}
