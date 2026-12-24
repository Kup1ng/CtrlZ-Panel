package lint_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/lockrank"
)

// The rows of one table (P1 auth review round 16, db-r16-19; rule lock-order, "inside a rank").
//
// The rank orders the tables a transaction locks, and TestLockOrderRule makes every statement readable
// by it. Inside one table the rows of a multi-row UPDATE or DELETE were locked in whatever order the
// statement scanned them: the worker's sweep of expired sessions (an IN-subselect, heap order) and a
// user's "log out all" (its own predicate, index order) lock the same two rows in opposite orders and
// one of them fails with a deadlock (40P01, a 503). Every round found one more pair. The rule is a
// shape, and the lint is a fail-closed allow list over every constant SQL text that reaches a database
// call:
//
//	a write that can touch several rows must hold, in its WHERE, a subquery that selects its rows
//	ORDER BY id and locks them FOR UPDATE (internal/store/locks.go, the constant orderedRows), so that
//	two such statements meet in the same order;
//	a write that names its row (id = $n) is one row and needs nothing;
//	a write that never waits (SKIP LOCKED) cannot be the waiting side of a cycle;
//	anything else is a finding, unless the table is on rowOrderExempt with the reason.
//
// Contract. It judges the statement texts of the store and of every package that sends SQL (the sinks of
// sqlSinks), by the value of the constant as go/types computes it, with the reading of lockrank.Writes.
// It does not judge the plpgsql bodies of definer functions (their own writes are read from the live
// catalog by catalogtest check 21's sibling TestDefinerWritesLockInKeyOrder), nor the rows a DELETE
// cascades to.

// stmtExempt is one reviewed statement that the rule cannot read as ordered, with the table it writes and the
// reason and the digest of its text. It is keyed by the NAME of the constant that holds the statement
// (db-r18-7): the first form excused a whole table, so a second, different statement of that table (an
// unordered UPDATE of the counters, an unsorted INSERT of many rows) passed on the strength of a reason
// written for the first. The name alone is not the statement (db-r18-14): a constant keeps its name when its
// text is edited into another shape, and a selector of another package can carry the same name, so the entry
// also pins the text the reviewer read (stmtDigest, white space collapsed), as sweep_pins.golden and
// reviewedRefund do. A statement that reaches a database call through anything but a named constant cannot
// be excused, and an edited statement is excused again only when a person reads it and sets the new digest.
type stmtExempt struct{ table, reason, digest string }

// stmtDigest is the digest of the text a reviewer read: white space collapsed, so a re-indented statement is
// the same one and an edited statement is not.
func stmtDigest(sql string) string {
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(sql), " ")))
	return hex.EncodeToString(sum[:])
}

// covers says whether the entry excuses this statement: the table it was reviewed for and the text it was
// reviewed as.
func (e stmtExempt) covers(table, text string) bool {
	return e.table == table && e.digest == stmtDigest(text)
}

// exemptFor looks the entry of a statement's constant up. The name finds the entry; covers decides.
func exemptFor(m map[string]stmtExempt, arg ast.Expr, table, text string) bool {
	e, ok := m[stmtName(arg)]
	return ok && e.covers(table, text)
}

// rowOrderExempt are the statements whose multi-row write needs no order, each with the reason. A statement
// that is not here and is not keyed, ordered or skipping fails the lint, and so does an entry whose statement
// no longer needs it.
var rowOrderExempt = map[string]stmtExempt{
	// P6 S2 (internal/store/catalog_content.go): the by-difference writes of the catalogue release. Their one writer is the worker's release transaction, which holds the release lock, so no other transaction takes row locks on these tables and there is no order to keep against one.
	"qCatalogServicesDeprecate":    {"catalog_service", "names its rows by slug, an array parameter, in the release transaction of the worker, the table's only writer, under the release lock", "88445f34175769132fb68c986b608a7acec965d22200eb737977509bec85a63c"},
	"qCatalogServiceDomainsRemove": {"catalog_service_domain", "names its rows by (slug, pattern), two array parameters, in the release transaction of the worker, the table's only writer, under the release lock", "69c34e88ccb7d49184ad72fe5a9692c381d3a45de3e346ef2fd57c53f023dc09"},
	"qCatalogAliasesRemove":        {"catalog_service_alias", "names its rows by alias, an array parameter, in the release transaction of the worker, the table's only writer, under the release lock", "c3f3b2bc08371d5d137ecdd065689a7d62483db1aaa94aa982ef4fb5337ce8b0"},
	"qCatalogProtectedRemove":      {"catalog_protected_domains", "names its rows by pattern, an array parameter, in the release transaction of the worker, the table's only writer, under the release lock", "b4da539c336f0a41ff744f9d4769e953faa9f103bca9320fd6d5afe7021f75d4"},
	"qCatalogDenylistRemove":       {"catalog_infra_denylist", "names its rows by pattern, an array parameter, in the release transaction of the worker, the table's only writer, under the release lock", "3441d13c83ad0fdc9cb7d9865f7420105c0d8c433134725ffe95296eec03152a"},
	"qCatalogNoRedirectRemove":     {"catalog_no_redirect_domain", "names its rows by pattern, an array parameter, in the release transaction of the worker, the table's only writer, under the release lock", "4372e12c371379aaa4ef271a62943c9dc9a98b95b73444ed0e3f2ade00a0d2c4"},
	"qCatalogFilterModeSet":        {"catalog_filter_mode", "names one row by (filter_id, mode), the table's primary key in place of id, in the release transaction of the worker, the table's only writer, under the release lock", "2754273f3b608f29118ef7bdfb3f32eeccebe3011cf15fef942f41b797372860"},
	// P6 0117 (internal/store/acme.go, bundles.go, certs_issued.go): tables whose primary key is not id.
	"qAcmeAccountWorkerSet":  {"acme_accounts", "names one row by ca, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "97fec38c7e599dda7c1cd534c94522bba6a83c2022a5eea95349d1cb77cf25ff"},
	"qAcmeAccountAccept":     {"acme_accounts", "names one row by ca, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "43659ffa554603ccd0e375c9d2822881467e539fb66eb5258caea7f797cc0c74"},
	"qAcmeAccountSetEAB":     {"acme_accounts", "names one row by ca, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "52a2da8ae3adf118cd4f00cfed3931c8b53cad11e9cfdc148e024e2071f109bd"},
	"qAcmeAccountDeactivate": {"acme_accounts", "names one row by ca, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "57fa92b80798c583d2de7d9565b5571231e576222173a2145ba8f638d54a3f71"},
	"qAcmeSettingsSet":       {"acme_settings", "names one row by the singleton (WHERE singleton), which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "f0cf911d824f61ea3f33813a666f3f61d59f23e680470e58a915595cb5b68559"},
	"qAcmeAckSeen":           {"acme_challenge_acks", "names one row by (challenge_id, node_id), which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "bf201658c25dce1d9ccc3df0659306a8a60723df6adbe9d0e6a11002fe1c0c61"},
	"qAcmeSightingsSet":      {"acme_settings", "names one row by the singleton (WHERE singleton), which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "83483369d065309d5b277d12b43aa58e1e3f6079cdf82aa66f1b49a5182fe6c5"},
	"qNodeBundleWantClear":   {"node_bundle_wants", "names one row by (node_id, kind), which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "8c4e868ff6255cb6e05ec0d256ff8000d571d8abcbdb5de328126be076ff7a32"},
	"qUpdateStatusSet":       {"update_status", "names one row by class, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "131c776eca08b38f94726499594ed1b4c26eb994eccc4774cc523b691987a289"},
	"qUpdateStatusEnable":    {"update_status", "names one row by class, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "8e35941aa7cbf550a62c637c68ea9f37682cc519332b260fa75d51ae8a2399ed"},
	"qRevocationOutcome":     {"certificate_revocations", "names one row by certificate_id, which this table has in place of id (P6 0117); the statement is a method of one role whose grants hold no row lock that could come first", "67e528b76c603398fe32571443713436e533ae749e750fa802ca3cd650098441"},
	// P4 J2 (internal/store/p4_periodic.go): tables with no id column, so the one shape the lint reads (id or ctid) cannot name their rows.
	"qConfigLogDelete":        {"config_log", "keyed by its primary key seq, which this table has in place of id, so the statement names one row; the worker holds S and D only, so no row lock can come first", "5dea886975ead195a3187594c9a42a3d5b7dbd38c55448810af5e8c9da24db67"},
	"qArtifactDelete":         {"policy_artifacts", "keyed by its primary key hash, which this table has in place of id, so the statement names one row; the worker holds S and D only, so no row lock can come first", "8f9125d8b7922a24d9eb8c8d8beea68259ee7d5f2b12ec67656e27e4e0e8eba4"},
	"qFreeCountersSweep":      {"free_dns_counters", "deletes only rows older than 30 days, which the hub never touches (it writes the rows of the last 25 hours); the worker can read only bucket_start of this table, so no keyed subselect is possible, and no second statement meets a row this old", "e4841665a0fd0e8050c15fd938fddcb2e61c1b9c9dd56f6e75e9129a97855e70"},
	"qFreeBatchesSweep":       {"free_dns_counter_batches", "deletes only rows older than 30 days, which the hub never touches (it inserts the batch of the moment and only reads it back); the worker can read only received_at of this table, so no keyed subselect is possible, and no second statement meets a row this old", "6c13ac3d9b41b29110ad40aef15ce14ff80cda988b86c87eba275958a1c654b8"},
	"qRegistrationSet":        {"system_settings", "one row by construction (a singleton table with a CHECK on its id)", "fc0f117409e94867d8df35b89f75aa33afd4bf008344e713566dbff76844c367"},
	"qRegistrationGraceSet":   {"system_settings", "one row by construction (a singleton table with a CHECK on its id)", "4a6b074bf6fcbdc83f1231d708f5775c9484ca044c3d12f1d1417f9f8ea8324c"},
	"qSMSLimitsSet":           {"system_settings", "one row by construction (a singleton table with a CHECK on its id)", "c4f7bd28e36a53b15dec7e61d331d1443d865f842898ecbef7818e47d4062a1e"},
	"qWebauthnConfigSet":      {"webauthn_config", "one row by construction (a singleton table with a CHECK on its id)", "c353620f4df3517df420cb2dbd20964c56079b36794f3b22bfd3410a93927786"},
	"qSMSTemplateSet":         {"sms_templates", "keyed by its whole primary key (key, locale), which names one row", "cb959f5e871e5a8e7cc1e5071342b2f82c97842544fec3d94e4a1f90a80e2258"},
	"qServiceDelete":          {"profile_services", "keyed by its whole primary key (tenant, profile, service_slug), which names one row", "d28330c71b280809f2eca548feaede93f4b50b8038b149c1b47db8baf09b3da1"},
	"qBlockPageSet":           {"block_pages", "keyed by its whole primary key (tenant, profile), which names one row; the table has no id column", "73221115602c0ea564d04b63ddfe1af9c3cb6a4e7e3794947c2733ac8b050971"},
	"qIdempotencyFinish":      {"idempotency_keys", "keyed by its whole primary key (tenant, key), which names one row", "3284fcd1c37012ca3c2bddf46f821f9e901d2cc6cf0023330e41042f75b4f6c6"},
	"qIdempotencyPurge":       {"idempotency_keys", "the purge of expired keys deletes a bounded batch by the whole key, which the worker cannot lock first (it holds no UPDATE on the table) and no other statement writes many rows of", "d4a554c2261bfa3225d6c9a61bddf7074cb52457e8a34ee474a415a534897cb4"},
	"qDomainApplyCommit":      {"domain_settings", "one row by construction (a singleton table with a CHECK on its key)", "3f4d43bc28aa38d667b71831d5961b1bf082fdc4591ec26e6f5f31e02ce5ad92"},
	"qDomainApplyCertsCommit": {"domain_settings", "one row by construction (a singleton table with a CHECK on its key)", "6c4f769fc7a0158fecd406cf651f2e5c66bd8c10da6163701df8d96dc124591a"},
	"qDomainPin":              {"domain_settings", "one row by construction (a singleton table with a CHECK on its key)", "e8893e103e6248df167705255c77b696b299faf2106fc58febd5e970001725c3"},
	"qDomainSet":              {"domain_settings", "one row by construction (a singleton table with a CHECK on its key)", "2cf1e4c0ecc9315dbd6032c1007e81a19af2bce1a5859ee5a37090f164d2552c"},
	"qFreeDNSSet":             {"free_dns_settings", "one row by construction (a singleton table with a CHECK on its key)", "83547031a7e81d5bcfcfbeaddeb9f693abb1ddf54204932fda1f61a4467d4714"},
	"qGlobalPairSet":          {"public_settings", "one row by construction (a singleton table with a CHECK on its id)", "b28421178d4a2bcd29fedfbf2c15237316313dfa5889e9c5c59558899386456b"},
	"qHubEnroll":              {"node_enrollments", "keyed by token_hash, a UNIQUE column, which names one row (and the statement moves it out of the state it selects by, so a second call matches nothing)", "eb7915d10cadeec47ee91fe912d8b3fa7d4467613a92951cdf2c07b020e4ad77"},
	"qHubEnrollRefused":       {"node_enrollments", "keyed by token_hash, a UNIQUE column, which names one row", "d0dedf7579058151d77c7cd718e13bf4d3d5fad418cef3af500970adaa5abf3f"},
	"qJobOutboxTake":          {"job_outbox", "the drain takes a bounded batch with one DELETE, which the worker cannot lock first (it holds S and D only); every other writer inserts one row of a tenant at a time (JobQueue)", "880e784ef0b5fbbb28ef009c61a65b48bdb4217950280686c7a631af2a47f1fd"},
	// P6 M1 (internal/store/catalog_release.go, catalog_fixture.go): catalog_versions is keyed by version and has no id column.
	"qCatalogVersionStampFailed": {"catalog_versions", "keyed by its whole primary key (version), which names one row; the table has no id column", "8f73359097f7df8d6002eda53427c8d396012dff4a936502bb0c95a27ed02f57"},
	"qCatalogStagedDrop":         {"catalog_versions", "keyed by its whole primary key (version), which names one row; the table has no id column", "4b1413d3c077ada9c9db05189d27a45cd167aeb164b23e5b51d2e8d52ca6a6f2"},
	"qCatalogReregistered":       {"catalog_domain_check", "the hits of one release, at most MaxCatalogBatch, picked and locked once by the ARRAY subselect in pattern order, the whole primary key (the table has no id column); every other writer of a row that exists writes one row a transaction, so none holds one of these rows while it waits for another", "d249c18487f92852d6e5b1f30cfdfbfa62249ba9148e17c06a1153484939b4b7"},
	"qCatalogPurgeTables":        {"catalog_filter_table", "deletes the rows of one retired or failed version, which no other statement writes (the importer inserts rows of a staged version only, and one lease holder runs the hourly step); the worker holds I and U on the table too, but one transaction deletes one version, so there is no second deleter to order against", "263767286515a796348aeb06ad9d6c92f2831b9406304e855efb6de3db18d8ea"},
	"qCatalogPurgeFiles":         {"catalog_file", "deletes the rows of one retired or failed version, which no other statement writes (the importer inserts rows of a staged version only, and one lease holder runs the hourly step); the worker holds I and U on the table too, but one transaction deletes one version, so there is no second deleter to order against", "dbf86b48ea259051d083a0cc6dd018c96fd85723487ec94634b7682e2e36a34d"},
	"qCatalogPurgeRewrite":       {"catalog_rewrites", "deletes the rows of one retired or failed version, which no other statement writes (the importer inserts rows of a staged version only, and one lease holder runs the hourly step); the worker holds I and U on the table too, but one transaction deletes one version, so there is no second deleter to order against", "616f92ee3cf033839cf9808f4776c10913d4f8cb0895c417ef6a2c7ab4d72ecd"},
	"qCatalogPurgeCommon":        {"catalog_common_domains", "deletes the rows of one retired or failed version, which no other statement writes (the importer inserts rows of a staged version only, and one lease holder runs the hourly step); the worker holds I and U on the table too, but one transaction deletes one version, so there is no second deleter to order against", "35827d7459c28b3e7016ce8f82f8ed6897b3f7c392e3aac98772be92445f4f62"},
	"qCatalogVersionDrop":        {"catalog_versions", "keyed by its whole primary key (version), which names one row; the table has no id column", "462da4f53ee077ff0ee7b858f9be2ad8a26881d56df4015d48dd858d29358635"},
	"qCompilerCatalogMove":       {"catalog_versions", "keyed by its whole primary key (version), which names one row; the table has no id column; the compiler holds U(state) only, so no row lock can come first", "ae6da78a451023479786cf3eddad23d52e95863af67c6a1ecde66aec6111a810"},
	"qCatalogVersionBuilt":       {"catalog_versions", "keyed by its whole primary key (version), which names one row; the table has no id column", "b7cdf485c84f915675cac6ffdac71276c839c657faea944a82cffe6c39bc9572"},
	"qCatalogVersionMove":        {"catalog_versions", "keyed by its whole primary key (version), which names one row; the table has no id column", "2a4a496b3ce451a73e2768a8a9759efe620ca9e075af065626814e84af19134e"},
	"qCompilerSnapshotDelete":    {"config_snapshot", "keyed by its whole primary key (seq), which names one row; the table has no id column", "a8d09c9a08573c07300bc41a32752deda609a5e36f1131ffa0631326abd2a93f"},
	"qCompilerArtifactGC":        {"policy_artifacts", "keyed by its whole primary key (hash), which names one row; the table has no id column, and a collection mark is written by the compiler alone, one hash at a time", "3be5d52025f1e3de1f5042a194c1d2d4674e6cfb87c3f9f83761691537000a89"},
	"qCompilerOutboxDelete":      {"policy_outbox", "the compiler deletes the rows its entry stands for with one DELETE by id, sorted by the caller; it holds S and D only, so the ordered locking subselect (SELECT ... FOR UPDATE needs UPDATE) is closed to it, and the compiler is the only deleter of these rows besides the cascade of a tenant purge", "e90a67a76d7a5d23be7c4f80b29cf115bb3935af56dbfe234d241128e8900cf2"},
	"qHubBlockRootSet":           {"block_roots", "keyed by its whole primary key (tenant_id), which names one row; the table has no id column, and the hub writes a root through this statement alone, one account at a time", "178d2cbd83c0c83626ab3658bad91044c8786a1977533c983b0225497850c700"},
	"qProxySettingsSet":          {"proxy_settings", "one row by construction (a singleton table with a CHECK on its key), and the route holds its row (ProxySettingsLock) before it writes", "430a0b9491b1e584d77da2d77662a3e3ae7c840ed525e6c79914da9abace3560"},
	"qHubFailWrite":              {"pair_event_state", "one row by construction (a singleton table with a CHECK on its key), and the hub-decider lease makes this loop its only writer", "c1794fc04ce430c1a67d11d64bebad082874931ef3e34fac273425d460be790d"},
	"qUnblockSweep":              {"unblock_requests", "the daily sweep deletes rows older than 90 days, which no other statement touches (the tenant may only change the status of a newer row), and the worker holds D and S(created_at) only, so no row lock can come first", "2e004ec0fb05e7421c54a6694975478d3ff0cf9c11dbecd00e45ec5411e8f951"},
	"qFeedbackSweep":             {"feedback_items", "the daily sweep deletes the tenant's answered or closed items a year after their last change, which no other statement touches (a reply or a move makes updated_at current, so a row that old is not written); the worker holds D and S(updated_at) only and has no UPDATE, so no row lock can come first", "9fa8e71179a0a817a03731c5ddbd81a5fb0f9c716ac11d5238fd68241f130dc8"},
	"qOpsRunsSweep":              {"ops_runs", "the daily sweep deletes host-run records older than 400 days, bounded by primary key and keeping the newest row and the newest ok row of each kind; no other statement writes a row that old (the admin container updates only its own running row, minutes old), and the worker holds SELECT and DELETE only, so no row lock can come first", "4232cc749a3fa313ae11022585ba0595e7989399abafd006c75552278733531d"},
	"qCompilerRestartClear":      {"restore_state", "one row by construction (a singleton table with a CHECK on its key); the restart holds the row (RestoreStateLock) and the log lock before it clears the flag", "115d7811272790858a979f4046f6ad9af41179427d4e4b8657dfa5616382c128"},
	"qMaintenanceSet":            {"maintenance_settings", "the table holds one row, whose primary key is the constant singleton, so there is no second row to order against; MaintenanceLock holds the row first in the same transaction", "c7e30c5096de2fbb0814a9886ff6c50ef2e3c7e36e8b8d07446c24d8feac1f3a"},
	"qAssetSweep":                {"tenant_assets", "the daily sweep deletes logos older than a day that no block page names, in id order; the sweep is one DELETE and no other statement deletes an asset", "0f46f44d24647322862e47635423aab9d91f93e299203e51a90b300150bcf332"},
	"qLocFlagDefault":            {"profile_options", "keyed by its whole primary key (tenant, profile), which names one row", "9b48b4555b2dd5f1ab8699c6b8e6978d9a1ea2fee0a6135d4893eccc7d25bb6d"},
	"qLocFlagService":            {"profile_services", "keyed by its whole primary key (tenant, profile, service_slug), which names one row", "38bd278c9c0644c5de0f8c1e6b71fcf8a1953569389aeaec747141e12e25bad8"},
	"qProfileProblemDelete":      {"profile_compile_problems", "keyed by its whole primary key (tenant, profile), which names one row", "212b79bcb2dea53e544e6635583f3c279e55550c37f35b150c900d647b606219"},
	"qLocFlagOutboxDelete":       {"job_outbox", "the worker deletes the location_flags rows a pass has worked with one DELETE by id, sorted by LocFlagOutboxDelete; it holds S and D only, so the ordered locking subselect (SELECT ... FOR UPDATE needs UPDATE) is closed to it, and no other statement deletes these rows besides the cascade of a tenant purge", "13d87051f338b419fb1ebff8aa458583a1cb6cc125ab93f1ce4b8ccd987e501b"},
	// P5 C3 (7.2, 7.4, 7.6). The tenant and the worker hold S and D (the worker S, I and D) on these tables, so the ordered locking subselect
	// (SELECT ... FOR UPDATE needs UPDATE) is closed to them.
	"qPreviewResultsDelete": {"filter_preview_results", "the tenant's own stored results, all of them (a Clear, a decrease and the end of the account drop them): at most the results of the last hour, bounded by the jobs the tenant may run; the tenant holds S and D only, and the one other writer deletes one row at a time in its own transaction after the age of an hour, which a row of the tenant's calls has not reached", "48aeba2be8bab7ecb2eec9e77b9769c53c75348a1e6650c3b093373519cb7715"},
	"qSweepPreviewResult":   {"filter_preview_results", "a bounded batch by the whole primary key (tenant_id, job_id) of one tenant's results older than an hour; the worker holds S, I and D only, so no row lock can come first, and the only other deleter is the tenant's own statement above, which takes every row at once", "749a38b1d22db78b940857b5ff8476e71e4a3418058156049d09aec9bdb1f1de"},
	"qCoverageSweep":        {"activity_coverage", "a bounded batch by the physical address (the key is one column that is not id) of rows older than 400 days, which the hub never writes (it writes the last hours); the worker holds S and D only, so no row lock can come first", "ecf0062a5a5a9473f290170fd72dc4cf178becfcd447951e4a95074b4ce6f22a"},
	// P5 5.6 (internal/store/hubingest.go).
	"qHubCutsSweep":     {"analytics_log_cuts", "a bounded batch by the whole primary key (tenant_id, day, reason) of marks older than 90 days; the hub holds S, I and D only, so no row lock can come first, and its one other write of the table inserts the marks of the day", "c0c9d27bb61ed75bb5244b5420f8a16b3f1d65b11ad2d307bda88eff0d7994b2"},
	"qGapsSweep":        {"analytics_gaps", "a bounded batch by the whole primary key (node_id, bucket) of rows older than 400 days, which the hub never writes (it writes the last hours); the worker holds S and D only, so no row lock can come first", "31e093e7a6aedbff00e5b81b981d08fd7dcb8cefd0ce382a6972b9057cb6bae4"},
	"qRevokedGapsSweep": {"analytics_gaps", "a bounded batch by the whole primary key (node_id, bucket) of the rows of revoked nodes; the hub only inserts here (ON CONFLICT DO NOTHING) and the worker holds S and D only, so no row lock can come first", "ead05200f2c872897c2483acd955941d42499f07a6f1ba4cd2ce22274765efa7"},
	"qNodeGapsDelete":   {"analytics_gaps", "a bounded batch by the whole primary key (node_id, bucket) of the rows of revoked nodes; the hub only inserts here (ON CONFLICT DO NOTHING) and the worker holds S and D only, so no row lock can come first", "52b5c9a331a2c7dc596dff3bd9f8510809c64458388b228c11b444d9e305337d"},
}

// insertOrderExempt are the statements whose INSERT ... SELECT adds exactly one row, each with the reason. The
// rule cannot tell a one-row SELECT from a many-row one (that is semantics, not shape), so each is read by a
// person, and one that no longer matches a statement fails.
var insertOrderExempt = map[string]stmtExempt{
	"qTenantAuditAdd":      {"tenant_audit_log", "one row at most for each of its two INSERTs: the first reads day, a one-row aggregate (no GROUP BY), filtered by a WHERE on the bounds of the day; the second is a SELECT of values with a WHERE and no FROM; two transactions cannot meet on one row, since every id is new (uuidv7)", "43b133baefd8587cf52c25983b80adf188e60a7f76fb2cf5f2929f18ce771910"},
	"qHubGap":              {"analytics_gaps", "one row of constants: the SELECT has no FROM and its WHERE EXISTS only lets the one row through or not", "7b4f3b2863a721efaebc202fac36830628e4a6a209d420a132defc57d0f63ace"},
	"qCatalogVersionStage": {"catalog_versions", "one row by construction: the INSERT reads an aggregate (greatest of max(version) + 1 and the clock), which is a single row, and the primary key refuses a second importer that stages at the same time", "418ca595a8cbab47adae2ccce9db08a906d2cdbfbb8a783ce36cd502a730a324"},
	"qCertIssuedInsert":    {"certificates", "one row: the source is the one-row aggregate min() over generate_series(1, 32) (no GROUP BY), filtered by a WHERE on a free slot", "90fab2e104b4e0c6e8233d2e1271056cab589093065a96e7c868beaa1d8d87ad"},
	"qHubUnblockInsert":    {"unblock_requests", "one row: the source is a SELECT of the parameters with a WHERE on the duplicate and the cap of 1000 new rows, no FROM", "445767122a930d12ab8698493dd2a82dc4783c137e0f296d73f29391732c76aa"},
	"qPasskeyAdd":          {"webauthn_credentials", "one row: the source is the one-row aggregate count(*) (no GROUP BY) of the user's credentials (PasskeyAdd)", "89ea5b25e13ffb72181076efdc50e7c8ef3f4bf3d1a27c55983c9f8a440b8ec0"},
	"qAnnouncementCreate":  {"announcements", "one row: the source is a SELECT of the parameters with no FROM, filtered by a WHERE on the live count staying under the cap, so it yields no row or one", "3b59b730008749e7a0c75f312d1245779e3c8860ed7275d230e0050df26551a7"},
	"qOutboxFirstGate":     {"sms_counters", "one row: the source is a CTE over the singleton system_settings table, filtered by a WHERE", "b7fb77ebfc7657d71ffed74affaf3274be892ff5743d68d8bd7a4601bb7f880e"},
	"qBlockRootRedirects":  {"block_roots", "one row: the source is a SELECT of the tenant id with no FROM of its own; its WHERE, EXISTS tests of that tenant's rows, only lets the one row through or not", "db3c5799146f5470c9db91abab9e58236fbc8ce49d9fc7e5fbd234d6dfa17627"},
	"qFolderInsert":        {"rule_folders", "one row: the source is a SELECT of the parameters with a WHERE on the folder cap, no FROM", "cb801ae1930a9371f0ebc690e66c6b3bb86c2aae25cc1e2d92ac17dcae924d18"},
	"qClientInsert":        {"clients", "one row: the source is a SELECT of the parameters with a WHERE on max_clients_per_endpoint, no FROM; the WITH only supplies the tenant's one row of limits (none: the cap reads 0)", "b7454b801e5da267470643a8ecc06887cec45facf541a7e6a22574a52b03cb2f"},
	"qDDNSHostInsert":      {"endpoint_ddns_hosts", "one row: the source is a SELECT of the parameters with a WHERE on the host cap of the Endpoint, no FROM", "a79bf6e1c3a3e9f0fceb56ae130fb90cbc79debaebcf7fd312b10cfe76c7d4f7"},
	"qAssetInsert":         {"tenant_assets", "one row: the source is a SELECT of the parameters with a WHERE on the asset cap, no FROM", "9d365e5828c2aaa7ed04dfa3b941678c37a51c89f6f44d6acd01d6384d797050"},
	"qDomainTestCreate":    {"domain_tests", "one row: the source is a SELECT of the parameters with a WHERE on the count of the tenant's running tests against the cap of two, no FROM", "862c0b42d9a8c8e2aa02b2795c1ad32deeb3346a245c18d2b687ea85e72b0f46"},
	"qGroupInsert":         {"endpoint_groups", "one row: the source is a SELECT of the parameters with a WHERE on the group cap, no FROM", "50082951cc9a7ad465cd81a78b41337592588f925a69cf2b310364e93a9e9080"},
	"qProfileCreate":       {"profiles", "one row: the source is a SELECT of the parameters with a WHERE on max_profiles, no FROM; the WITH only supplies the tenant's one row of limits (none: the cap reads 0)", "017e323d70e5916c5d6c553b8c575b9c0b408cdd616c598a05ad01de772184ee"},
	"qPlanInsert":          {"plans", "one row: the source is a SELECT of the parameters with a WHERE on the count of plans against the plan cap, no FROM; every plan row was locked in id order by the statement before it (qPlansLockAll), so no insert can run beside another", "581f75a11a3766ed0c3dea5b56b6eb9cf4e12b126c03913a07946fedd0b29ce6"},
	"qShareLinkInsert":     {"setup_share_tokens", "one row: the source is a SELECT of the parameters with a WHERE on the live count of the Endpoint's links against the cap, no FROM", "add6ee23824409a091240755288fae6516eb3c9ed137df8ff17c9bfa58f6b13c"},
	"qAPITokenInsert":      {"api_tokens", "one row: the source is a SELECT of the parameters with a WHERE on the tenant's count of tokens against max_api_tokens, no FROM; the WITH only supplies the tenant's one row of limits (none: the cap reads 0)", "525bfda99a793c0a3356446960db53a135866733253deb7c76a6960ad0662ce6"},
	"qDownloadLinkInsert":  {"profile_download_tokens", "one row: the source is a SELECT of the parameters with a WHERE on the live count of the tenant's own links against the cap, no FROM", "9c6d02aad24b7bdcb22ea9734eba993f309459d9aca45b7f48ffcf23e622909f"},
	"qAccountPurgeOpen":    {"analytics_purges", "one row: the source is a SELECT of the parameters with a WHERE on the tenant being deleting and having no purge of this ending yet, no FROM, so it yields no row or one", "4f9afa439c06dd389dc7bc04b099918742cedbd500d1e9ed8ef29ede74fbe259"},
}

// stmtName is the name of the constant a statement is passed as ("" for a literal or any other expression),
// the key of the two exemption tables.
func stmtName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.ParenExpr:
		return stmtName(x.X)
	}
	return ""
}

func rowOrderProblems(fset *token.FileSet, files []file) []string {
	info, ok := typeInfo(fset, files)
	if !ok {
		return []string{"type information unavailable"}
	}
	var out []string
	for _, f := range files {
		if f.test || sqlExempt(f.path) {
			continue
		}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			idx, isSink := sqlSinks()[calleeName(call.Fun)]
			if !isSink || idx < 0 || len(call.Args) <= idx {
				return true
			}
			tv, known := info.Types[call.Args[idx]]
			if !known || tv.Value == nil || tv.Value.Kind() != constant.String {
				return true // the sql-const rule reports it
			}
			ws, err := lockrank.Writes(constant.StringVal(tv.Value))
			if err != nil {
				return true // the lock-order rule reports it
			}
			// The INSERT half of the class (db-r17-17): a statement that can add several rows waits for another
			// transaction's uncommitted row of the same key in the order its plan produces them, so it is sorted
			// or listed with the reason it adds one row.
			if is, err := lockrank.Inserts(constant.StringVal(tv.Value)); err == nil {
				for _, in := range is {
					problem := lockrank.InsertOrderProblem(in)
					if problem == "" {
						continue
					}
					if exemptFor(insertOrderExempt, call.Args[idx], in.Table, constant.StringVal(tv.Value)) {
						continue
					}
					out = append(out, fmt.Sprintf("%s:%d: %s (statement %q, digest %s): sort by ORDER BY, or list the statement's constant in insertOrderExempt with the reason it adds one row and this digest",
						f.path, fset.Position(call.Pos()).Line, problem, stmtName(call.Args[idx]), stmtDigest(constant.StringVal(tv.Value))))
				}
			}
			// The shape of every locking subselect, whatever the write skips or orders by (sms-r17-4).
			if nested, lerr := lockingSubselectsOutsideArray(constant.StringVal(tv.Value)); lerr != nil {
				out = append(out, fmt.Sprintf("%s:%d: the lock shape of this statement cannot be read (%v); the check fails closed", f.path, fset.Position(call.Pos()).Line, lerr))
			} else if len(ws) > 0 && nested > 0 {
				out = append(out, fmt.Sprintf("%s:%d: a write has a row-locking subselect that is not the body of ARRAY(...): pick the rows once with id = ANY (ARRAY(SELECT id FROM ... FOR UPDATE ...)) (internal/store/locks.go), because an IN over a locking, limited subselect may be rescanned and then picks more rows",
					f.path, fset.Position(call.Pos()).Line))
			}
			for _, w := range ws {
				if w.Keyed || w.Ordered || w.NoWait {
					continue
				}
				if exemptFor(rowOrderExempt, call.Args[idx], w.Table, constant.StringVal(tv.Value)) {
					continue
				}
				out = append(out, fmt.Sprintf("%s:%d: a %s of ctrlz.%s (statement %q, digest %s) that can touch several rows does not lock them in key order: take them through the ordered locking subselect of internal/store/locks.go (id = ANY (ARRAY(SELECT id FROM ... ORDER BY id FOR UPDATE))), name the row (id = $n), or list the statement's constant in rowOrderExempt with the reason and this digest",
					f.path, fset.Position(call.Pos()).Line, w.Kind, w.Table, stmtName(call.Args[idx]), stmtDigest(constant.StringVal(tv.Value))))
			}
			return true
		})
	}
	sort.Strings(out)
	return out
}

func TestMultiRowWritesLockInKeyOrder(t *testing.T) {
	fset, files := parseRepo(t)
	for _, p := range rowOrderProblems(fset, files) {
		t.Error(p)
	}
	// Every exemption is still needed: a table that no multi-row statement writes has no business here.
	used, usedInsert := map[string]bool{}, map[string]bool{}
	info, _ := typeInfo(fset, files)
	for _, f := range files {
		if f.test || sqlExempt(f.path) {
			continue
		}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if idx, isSink := sqlSinks()[calleeName(call.Fun)]; isSink && idx >= 0 && len(call.Args) > idx {
					if tv, known := info.Types[call.Args[idx]]; known && tv.Value != nil && tv.Value.Kind() == constant.String {
						if is, err := lockrank.Inserts(constant.StringVal(tv.Value)); err == nil {
							for _, in := range is {
								if lockrank.InsertOrderProblem(in) != "" {
									markNeeded(insertOrderExempt, stmtName(call.Args[idx]), in.Table, constant.StringVal(tv.Value), usedInsert)
								}
							}
						}
						if ws, err := lockrank.Writes(constant.StringVal(tv.Value)); err == nil {
							for _, w := range ws {
								if !w.Keyed && !w.Ordered && !w.NoWait {
									markNeeded(rowOrderExempt, stmtName(call.Args[idx]), w.Table, constant.StringVal(tv.Value), used)
								}
							}
						}
					}
				}
			}
			return true
		})
	}
	for name := range rowOrderExempt {
		if !used[name] {
			t.Errorf("rowOrderExempt names %s, which no unordered multi-row write needs: remove the entry", name)
		}
	}
	for name := range insertOrderExempt {
		if !usedInsert[name] {
			t.Errorf("insertOrderExempt names %s, which no unsorted multi-row INSERT needs: remove the entry", name)
		}
	}
}

// markNeeded records that the entry of name is still needed: a statement that carries its name, is unordered for
// its table and has the text that was reviewed. An entry whose digest no statement has any more is stale as well
// (db-r18-14).
func markNeeded(m map[string]stmtExempt, name, table, text string, into map[string]bool) {
	if e, ok := m[name]; ok && e.covers(table, text) {
		into[name] = true
	}
}

// TestMultiRowWriteLintCanFail plants each shape and requires the verdict.
func TestMultiRowWriteLintCanFail(t *testing.T) {
	cases := []struct {
		name, sql string
		want      int
	}{
		{"a user's sessions in scan order", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2`, 1},
		{"the sweep in heap order", `DELETE FROM ctrlz.sessions WHERE tenant_id = $1 AND id IN (SELECT id FROM ctrlz.sessions WHERE tenant_id = $1 LIMIT $2)`, 1},
		{"the same, ordered and locked, as an IN (rescannable)", `DELETE FROM ctrlz.sessions WHERE tenant_id = $1 AND id IN (SELECT id FROM ctrlz.sessions WHERE tenant_id = $1 ORDER BY id LIMIT $2 FOR UPDATE)`, 1},
		{"the same, ordered and locked, as an array", `DELETE FROM ctrlz.sessions WHERE tenant_id = $1 AND id = ANY (ARRAY(SELECT id FROM ctrlz.sessions WHERE tenant_id = $1 ORDER BY id LIMIT $2 FOR UPDATE))`, 0},
		{"a claim that skips locked rows, as an IN (rescannable)", `UPDATE ctrlz.sms_outbox o SET claimed_until = now() WHERE o.id IN (SELECT id FROM ctrlz.sms_outbox LIMIT 1 FOR UPDATE SKIP LOCKED)`, 1},
		{"a claim that skips locked rows, as an array", `UPDATE ctrlz.sms_outbox o SET claimed_until = now() WHERE o.id = ANY (ARRAY(SELECT id FROM ctrlz.sms_outbox LIMIT 1 FOR UPDATE SKIP LOCKED))`, 0},
		{"a CTE body that locks and skips", `WITH x AS (SELECT id FROM ctrlz.sms_outbox LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE ctrlz.sms_outbox SET claimed_until = now() WHERE id IN (SELECT id FROM x)`, 2},
		{"a lock word inside a string is not a lock", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND note = '(FOR UPDATE'`, 0},
		{"one row", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1 AND id = $2`, 0},
		{"a singleton table is excused by its statement's name, never as a literal (db-r18-7)", `UPDATE ctrlz.system_settings SET registration_mode = $1`, 1},
		{"a closing parenthesis with no opening one", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1 AND id = $2)`, 1},
		{"a table nobody listed, no where", `UPDATE ctrlz.api_tokens SET revoked_at = now()`, 1},
		{"an ORDER BY with no lock", `DELETE FROM ctrlz.sessions WHERE id IN (SELECT id FROM ctrlz.sessions ORDER BY id LIMIT 5)`, 1},
		{"a read is not judged", `SELECT id FROM ctrlz.sessions WHERE user_id = $1`, 0},
		{"an id and an OR branch (db-r17-2)", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 OR revoked_at IS NULL`, 1},
		{"the id of a joined table (db-r17-10)", `UPDATE ctrlz.refresh_tokens r SET revoked_at = now() FROM ctrlz.sessions s WHERE s.id = $2 AND r.session_id = s.id AND r.tenant_id = $1`, 1},
		{"the ordered subselect, descending (db-r17-3)", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1 AND id = ANY (ARRAY(SELECT id FROM ctrlz.sessions WHERE user_id = $2 ORDER BY id DESC FOR NO KEY UPDATE))`, 1},
		{"the ordered subselect, by a cast", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.sessions WHERE user_id = $2 ORDER BY id::text FOR NO KEY UPDATE))`, 1},
		{"the ordered subselect, USING", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.sessions WHERE user_id = $2 ORDER BY id USING > FOR NO KEY UPDATE))`, 1},
		{"the ordered subselect, ascending", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.sessions WHERE user_id = $2 ORDER BY id ASC FOR NO KEY UPDATE))`, 0},
		// db-r17-17: the INSERT half of the class.
		{"an insert of rows from a select, unsorted", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.id, $1 FROM ctrlz.tenants t ON CONFLICT DO NOTHING`, 1},
		{"the same, sorted", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.id, $1 FROM ctrlz.tenants t ORDER BY t.id ON CONFLICT DO NOTHING`, 0},
		{"several tuples, unsorted", `INSERT INTO ctrlz.notifications (tenant_id, kind) VALUES ($1, 'a'), ($1, 'b')`, 1},
		{"one tuple", `INSERT INTO ctrlz.notifications (tenant_id, kind) VALUES ($1, 'a')`, 0},
		{"an insert through a CTE", `WITH x AS (INSERT INTO ctrlz.notifications (tenant_id, kind) SELECT id, 'a' FROM ctrlz.tenants RETURNING 1) SELECT count(*) FROM x`, 1},
		// db-r18-6: the order of an insert is the table's one order, read to the columns the sort feeds.
		{"an insert sorted descending", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.id, $1 FROM ctrlz.tenants t ORDER BY t.id DESC ON CONFLICT DO NOTHING`, 1},
		{"an insert sorted by a random order", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.id, $1 FROM ctrlz.tenants t ORDER BY random() ON CONFLICT DO NOTHING`, 1},
		{"an insert sorted by an expression", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.id, $1 FROM ctrlz.tenants t ORDER BY t.id::text ON CONFLICT DO NOTHING`, 1},
		{"an insert sorted by a column that feeds another target column", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.org AS o, $1 FROM ctrlz.tenants t ORDER BY o ON CONFLICT DO NOTHING`, 1},
		{"an insert sorted by a position", `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT t.id, 'x', t.id, $1 FROM ctrlz.tenants t ORDER BY 1 ON CONFLICT DO NOTHING`, 1},
		{"the recovery codes, sorted by the hash", `INSERT INTO ctrlz.recovery_codes (tenant_id, user_id, code_hash) SELECT $1, $2, h FROM unnest($3::bytea[]) AS h ORDER BY h`, 0},
		{"the recovery codes, sorted by the hash descending", `INSERT INTO ctrlz.recovery_codes (tenant_id, user_id, code_hash) SELECT $1, $2, h FROM unnest($3::bytea[]) AS h ORDER BY h DESC`, 1},
		{"a table with no declared insert order, sorted", `INSERT INTO ctrlz.notifications (tenant_id) SELECT id FROM ctrlz.tenants ORDER BY id`, 1},
		{"another statement of a table that has an exempt one", `UPDATE ctrlz.webauthn_config SET rp_id = $1`, 1},
		{"a throttle batch by ctid that skips locked rows", `DELETE FROM ctrlz.auth_throttle t WHERE t.ctid = ANY (ARRAY(SELECT s.ctid FROM ctrlz.auth_throttle s WHERE s.window_start < $2 LIMIT $1 FOR UPDATE SKIP LOCKED)) AND t.window_start < $2`, 0},
	}
	for _, c := range cases {
		fs := token.NewFileSet()
		src := "package p\nfunc f() { db.Exec(ctx, `" + c.sql + "`) }\n"
		af, err := parser.ParseFile(fs, "internal/store/x.go", src, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := rowOrderProblems(fs, []file{{path: "internal/store/x.go", ast: af}})
		if len(got) != c.want {
			t.Errorf("%s: %d problems %v, want %d", c.name, len(got), strings.Join(got, "; "), c.want)
		}
	}
}

// TestAStatementExemptionBelongsToTheStatement is db-r18-7 and db-r18-14: the exemption names the constant
// that holds the reviewed statement, the table it writes and the text that was read. The same text under
// another name, an edited text under the reviewed name,
// a different statement of the same table, and a text that reaches the call as a literal are all judged on
// their own.
func TestAStatementExemptionBelongsToTheStatement(t *testing.T) {
	run := func(lines ...string) []string {
		t.Helper()
		fs := token.NewFileSet()
		af, err := parser.ParseFile(fs, "internal/store/x.go", strings.Join(lines, "\n")+"\n", 0)
		if err != nil {
			t.Fatal(err)
		}
		return rowOrderProblems(fs, []file{{path: "internal/store/x.go", ast: af}})
	}
	// The text of the reviewed statement as internal/store/admin_auth.go writes it.
	reviewed := "UPDATE ctrlz.webauthn_config SET rp_id = $1, allowed_origins = $2, enabled = $3"
	if got := run("package p", "const qWebauthnConfigSet = `"+reviewed+"`", "func f() { db.Exec(ctx, qWebauthnConfigSet) }"); len(got) != 0 {
		t.Errorf("the reviewed statement under its own name: %v", got)
	}
	reindented := "UPDATE  ctrlz.webauthn_config\n\tSET rp_id = $1, allowed_origins = $2, enabled = $3"
	if got := run("package p", "const qWebauthnConfigSet = `"+reindented+"`", "func f() { db.Exec(ctx, qWebauthnConfigSet) }"); len(got) != 0 {
		t.Errorf("the reviewed statement, re-indented: %v", got)
	}
	if got := run("package p", "const qSomethingElse = `"+reviewed+"`", "func f() { db.Exec(ctx, qSomethingElse) }"); len(got) != 1 {
		t.Errorf("the same text under another name must be judged on its own: %v", got)
	}
	if got := run("package p", "const qWebauthnConfigSet = `UPDATE ctrlz.webauthn_config SET enabled = $1`", "func f() { db.Exec(ctx, qWebauthnConfigSet) }"); len(got) != 1 {
		t.Errorf("an edited statement under the reviewed name must be judged again: %v", got)
	}
	if got := run("package p", "const qWebauthnConfigSet = `UPDATE ctrlz.webauthn_config SET enabled = $1`", "type s struct{}", "func (s) f() { db.Exec(ctx, qWebauthnConfigSet) }"); len(got) != 1 {
		t.Errorf("an edited statement called from a method must be judged again: %v", got)
	}
	if got := run("package p", "func f() { db.Exec(ctx, `"+reviewed+"`) }"); len(got) != 1 {
		t.Errorf("a literal has no name and cannot be excused: %v", got)
	}
}

// TestAnExemptionCoversOneTableAndOneText judges the entry itself, each clause apart: a statement that writes
// two tables is excused for the table it was reviewed for only, and an edited text is not the reviewed one.
func TestAnExemptionCoversOneTableAndOneText(t *testing.T) {
	e := stmtExempt{table: "sessions", reason: "test", digest: stmtDigest("UPDATE ctrlz.sessions SET a = 1")}
	if !e.covers("sessions", "UPDATE  ctrlz.sessions\n SET a = 1") {
		t.Error("the reviewed text, re-indented, is not covered")
	}
	if e.covers("refresh_tokens", "UPDATE ctrlz.sessions SET a = 1") {
		t.Error("another table of the same statement is covered")
	}
	if e.covers("sessions", "UPDATE ctrlz.sessions SET a = 2") {
		t.Error("an edited text is covered")
	}
}

// TestAnEntryWhoseTextIsGoneIsStale is the stale check of the two tables, judged on planted statements.
func TestAnEntryWhoseTextIsGoneIsStale(t *testing.T) {
	m := map[string]stmtExempt{"qX": {table: "sessions", reason: "test", digest: stmtDigest("UPDATE ctrlz.sessions SET a = 1")}}
	used := map[string]bool{}
	markNeeded(m, "qX", "sessions", "UPDATE ctrlz.sessions SET a = 2", used)
	if used["qX"] {
		t.Error("a statement with another text than the reviewed one keeps the entry alive")
	}
	markNeeded(m, "qOther", "sessions", "UPDATE ctrlz.sessions SET a = 1", used)
	if used["qX"] || used["qOther"] {
		t.Error("a statement under another name keeps the entry alive")
	}
	markNeeded(m, "qX", "sessions", "UPDATE ctrlz.sessions SET a = 1", used)
	if !used["qX"] {
		t.Error("the reviewed statement does not keep its entry alive")
	}
}
