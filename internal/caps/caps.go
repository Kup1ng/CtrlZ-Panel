// Package caps is the one registry of every cap, single use and row ending of P1
// (P1 auth review, round 5, rule caps-and-endings; spec 9.5, 9.6, 14.2, 18.3).
//
// The rule. A cap, a single use or the end of a row is decided by ONE conditional
// SQL statement, and the row it returns is the only permission to act (send, refund,
// charge, create, run). Go never counts and then writes. The answer of such a
// statement is a store.Won, which must reach a condition. Every cap is compared by
// one shared expression, ctrlz.cap_reached (migration 0023).
//
// Why a registry. Five of the fifteen findings behind the rule were a cap that nobody
// had raced, and every new cap would be the next one. This package lists them with the
// store methods that decide them. Three tests read it:
//
//   - internal/lint TestCapsAndEndingsRule: every method named here exists in
//     internal/store and returns store.Won, every store method that returns a
//     Won is named here, every Go constant named max* is a cap here or a bound with a
//     reason, and no SQL constant of the module reads a limit outside ctrlz.cap_reached
//     unless it is a LimitStatement, and no Go statement over a limit table reads a whole row
//     (WholeRowOfLimitTable: every select and RETURNING list is plain columns, literals and
//     parameters, and any other item fails, so a spelling nobody listed fails too).
//   - internal/store TestCapsRaceHarness: every entry has a driver that runs N spenders
//     on a barrier against the real database and checks the cap and at most one refund
//     or charge per row. An entry with no driver, or a driver with no entry, fails.
//   - internal/store/catalogtest CheckCaps (check 26): the limits are found by what the
//     database says, with no spelling in it. Every numeric column of the tables of
//     LimitTables (system_settings, plans and tenant_entitlements) is a Settings or
//     Entitlements column of an entry, a PendingLimit or a NotLimit with the reason it limits
//     nothing, and every function of ctrlz and ctrlz_fn that names a limit column outside a call of
//     ctrlz.cap_reached is a LimitFunction.
//
// The package imports only the standard library (crypto/sha256, encoding/hex, regexp, strings, unicode), so
// the store, the api and the tests can all read it.
package caps

// Kind says what an entry limits.
type Kind string

// The kinds.
const (
	// Cap is a count or an amount that may not pass a limit.
	Cap Kind = "cap"
	// SingleUse is something that may be taken once: a code, a ticket, a step, a claim.
	SingleUse Kind = "single-use"
	// Ending is the end of a row that several actors may try to finish (send, expire,
	// sweep): only the one that ends it may refund or charge.
	Ending Kind = "ending"
	// Step is a counter that moves one step per round, not one per racer.
	Step Kind = "step"
	// Invariant is a rule across two tables that several writers can each break by writing one of
	// them: it is checked by one store method that takes a row lock every such writer takes first,
	// so the second writer reads the first's commit (Read Committed shows each only its own write).
	Invariant Kind = "invariant"
)

// MaxPasskeys is how many credentials one user holds. It is a cap and not an input
// bound: Tx.PasskeyAdd compares it inside the INSERT, under the user's row lock.
const MaxPasskeys = 20

// MaxFoldersPerProfile is how many rule folders one profile holds (D31, spec 3.4). It is the maxItems of the
// folders list of the profile document too, and a Bounds check compares them. A cap and not an input bound:
// Tx.FolderInsert compares it inside the INSERT, under the guard's row lock.
const MaxFoldersPerProfile = 500

// MaxSessions is how many live sessions one account holds (tenant-r18-2, D64 session-cap). A login past it ends the
// oldest ones in the same transaction (store.Tx.SessionsTrim), under the user row lock. Without it every login left a
// live row for ever, and the session list and the pool paid for a loop of logins.
const MaxSessions = 50

// MaxNoticeSMS is how many SMS of ONE kind of security notice one account may queue in 24 hours (question 19, D31 numbers are
// provisional). It is a cap and not an input bound: ctrlz_fn.tenant_notice_sms compares it with ctrlz.cap_reached over
// the audit rows of the action of that notice and of that user, so a thief cannot spend the messages of one kind to silence the other
// (review dec-c-r1-6) and one member of a tenant cannot spend another member's messages (dec-c-r2-5), under the user row lock the two routes already hold, so two changes at once cannot
// both take the last message. The notice is still written past it; only the SMS is not queued.
const MaxNoticeSMS = 3

// MaxAuditRows is how many rows of one action the audit log of one tenant takes in 24 hours (p1-auth 13.2, DOS-5). It bounds the row and
// never the request: what the row records goes on, so a thief who fills a day cannot use it to keep the owner from signing in, proving
// himself or shutting the thief out. Honest use of one action stays far below it. The number is provisional (D31).
const MaxAuditRows = 500

// MaxAuditRowsNewAddress is the same bound for a row from an address whose network (netkey.Net) has none of that action in the day: past
// MaxAuditRows the first row of each new network is still written, up to this, so that a flood from one place does not hide a later
// sign-in from another. A flood from as many networks as the two bounds are apart does fill it.
const MaxAuditRowsNewAddress = 600

// MaxPlans is how many plans exist at most (D31, p7-admin-ops 7.1). It is a cap and not an input bound: GlobalTx.PlanInsert compares it inside
// the INSERT, after every plan row has been locked, so two creators at once cannot both take the last place.
const MaxPlans = 50

// Entry is one cap, single use or ending.
type Entry struct {
	// Name is the stable id of the entry; the race harness keys its drivers on it.
	Name string
	Kind Kind
	// Settings are the numeric columns of system_settings that set the limit, whatever they are
	// called (otp_cooldown_s is one); the catalog check finds them by column type, not by name.
	Settings []string
	// Entitlements are the columns of plans and tenant_entitlements that set a per-tenant
	// limit this entry enforces today (sms-r16-28).
	Entitlements []string
	// Consts are the Go constants named max* that set the limit.
	Consts []string
	// Wins are the store methods ("Type.Method") that return a store.Won: the
	// conditional statement is the method, and the caller acts only on a win.
	Wins []string
	// Rows are the store methods ("Type.Method") whose statement returns the rows it
	// won (a claim, an ending of a batch). The rows are the permission.
	Rows []string
	// SQL names the SQL function that decides it, when no Go method does.
	SQL string
	// Slack, when set, says why the limit is not exact and what bounds the excess.
	Slack string
}

// Bound is a Go constant named max* that is not a cap: it limits the size of one
// input or one page, or is a lifetime, and shares no state between actors. The reason
// says why no race can make it wrong.
type Bound struct {
	Const  string
	Reason string
}

// Entries lists every cap, single use and ending.
func Entries() []Entry {
	return []Entry{
		{Name: "otp.phone", Kind: Cap, Settings: []string{"otp_cap_phone"}, SQL: "ctrlz_fn.auth_otp_issue"},
		{Name: "otp.phone_net", Kind: Cap, Settings: []string{"otp_cap_phone_net"}, SQL: "ctrlz_fn.auth_otp_issue"},
		{Name: "otp.phone_trusted", Kind: Cap, Settings: []string{"otp_cap_phone_trusted"}, SQL: "ctrlz_fn.auth_otp_issue"},
		{Name: "otp.ip", Kind: Cap, Settings: []string{"otp_cap_ip"}, SQL: "ctrlz_fn.auth_otp_issue"},
		{Name: "otp.net24", Kind: Cap, Settings: []string{"otp_cap_net24"}, SQL: "ctrlz_fn.auth_otp_issue"},
		{Name: "otp.net48", Kind: Cap, Settings: []string{"otp_cap_net48"}, SQL: "ctrlz_fn.auth_otp_issue"},
		{
			Name: "otp.global", Kind: Cap, Settings: []string{"otp_cap_global"}, SQL: "ctrlz_fn.auth_otp_issue",
			// The count is sixteen shard rows, one of them chosen at random by every request, so that a flood of decoys
			// does not queue every real request behind one row lock (db-r18-2, D64 otp-global-row-serialisation). The
			// sum is read without a lock.
			Slack: "the count the cap and the soft cap compare with is the sum of sixteen shard rows read without a lock, so requests that all read the sum below the cap before the first commits each add one: at most the requests in flight over, which the connection limit of the caller (ctrlz_tenant, 60) bounds; the per-key caps stay exact",
		},
		// The cooldown is a limit of one code per phone and purpose per window that racing issue calls can
		// spend, so it has a driver like the counters beside it (sms-r16-28); it used to be declared as a
		// window that only compares a timestamp, and nothing but the locking of auth_otp_issue held it.
		{Name: "otp.cooldown", Kind: Cap, Settings: []string{"otp_cooldown_s"}, SQL: "ctrlz_fn.auth_otp_issue"},
		// The per-tenant claim quota is compared by hand in ctrlz_fn.ip_claim_link, as a count of rows under
		// the tenant's advisory lock; it is registered so that it has a driver that races it (sms-r16-28).
		{Name: "ip_claims.per_tenant", Kind: Cap, Entitlements: []string{"max_ip_claims"}, SQL: "ctrlz_fn.ip_claim_link"},
		{Name: "outbox.daily", Kind: Cap, Settings: []string{"sms_outbox_cap_daily"}, Wins: []string{"GlobalTx.OutboxFirstGate"}},
		{
			Name: "cost.daily", Kind: Cap, Settings: []string{"sms_cost_cap_daily"},
			Wins: []string{"GlobalTx.OutboxFirstGate", "GlobalTx.OutboxRetryGate"}, SQL: "ctrlz_fn.auth_otp_issue",
			// The claim of a queued OTP is a gate of this cap too (sms-r16-9): without it a burst of real
			// requests that all passed the issue before the first price landed was sent and billed in full. It is
			// named here so that the registry check asks of its statement what it asks of the other gates.
			Rows:  []string{"GlobalTx.OTPClaim"},
			Slack: "the price is added when the provider accepts, after the gate (the outbox gates and the claim of a queued OTP), so the messages in flight when the cap is reached still add theirs: at most Concurrency prices over",
		},
		{
			Name: "cost.needs_price", Kind: Invariant, Settings: []string{"sms_cost_cap_daily"},
			SQL: "GlobalTx.SMSPriceMissingUnderCap (under GlobalTx.SMSSettingsLock)",
		},
		{Name: "passkeys.per_user", Kind: Cap, Consts: []string{"MaxPasskeys"}, Wins: []string{"Tx.PasskeyAdd"}},
		{Name: "sessions.per_user", Kind: Cap, Consts: []string{"MaxSessions"}, Rows: []string{"Tx.SessionsTrim"}},
		{
			Name: "notice.sms", Kind: Cap, Consts: []string{"MaxNoticeSMS"}, SQL: "ctrlz_fn.tenant_notice_sms",
			// The count is of the audit rows of the user the message is for (migration 0064), and the lock that makes it
			// exact is that user's row lock, which both routes hold, so the cap is exact: no other account's change can
			// spend it or race it.
		},
		{
			Name: "audit.rows_per_action", Kind: Cap, Consts: []string{"MaxAuditRows", "MaxAuditRowsNewAddress"}, Rows: []string{"Tx.AuditAdd"},
			// The count takes no lock of its own: a lock for it would make every audited request of a tenant queue behind one row.
			Slack: "the rows are counted without a lock of the statement's own, so transactions in flight that all read the day below the bound each add one, at most the connections of ctrlz_tenant (60) over, and the row that says rows are left out can be doubled the same way; both are exact for the routes that hold the user's row lock (sign-in, reauth) where the tenant has one user",
		},
		{Name: "totp.step.user", Kind: SingleUse, Wins: []string{"Tx.TOTPStepAccept"}},
		{Name: "totp.step.admin", Kind: SingleUse, Wins: []string{"GlobalTx.AdminTOTPStepAccept"}},
		{Name: "recovery.code", Kind: SingleUse, Wins: []string{"Tx.RecoveryCodeUse"}},
		{Name: "ticket.take", Kind: SingleUse, Wins: []string{"AuthLookups.TicketTake", "Tx.TicketTake"}},
		{Name: "ticket.spend", Kind: SingleUse, Wins: []string{"AuthLookups.TicketSpend"}},
		{Name: "otp.consume", Kind: SingleUse, SQL: "ctrlz_fn.auth_otp_consume"},
		{Name: "otp.claim", Kind: SingleUse, Rows: []string{"GlobalTx.OTPClaim"}},
		{Name: "outbox.claim", Kind: SingleUse, Consts: []string{"OutboxMaxAttempts"}, Rows: []string{"GlobalTx.OutboxClaim"}},
		{
			Name: "otp.ending", Kind: Ending, Wins: []string{"GlobalTx.OTPDeliveryClear"},
			Rows: []string{"GlobalTx.OTPExpireUndeliveredBatch", "GlobalTx.OTPEndExhausted"},
		},
		{Name: "outbox.ending", Kind: Ending, Wins: []string{"GlobalTx.OutboxFinish"}, Rows: []string{"GlobalTx.OutboxFailStaleBatch"}},
		{Name: "breaker.step", Kind: Step, Wins: []string{"GlobalTx.GatewayFailed"}},
		// The hold of a refused login (sms-r12-3): of the calls in flight that all met the refusal one puts the
		// hold, and of the workers that all saw an accepted test send one lifts it.
		{Name: "gateway.hold", Kind: SingleUse, Wins: []string{"GlobalTx.GatewayHold", "GlobalTx.GatewayRelease"}},
		// The worker's judgement that no sender can be built (sms-r15-1, sms-r15-4): of the workers that all
		// judged the same credentials one writes it, and of those that all built them one takes it back.
		{Name: "gateway.unusable", Kind: SingleUse, Wins: []string{"GlobalTx.GatewayUnusable", "GlobalTx.GatewayUsable"}},
		{Name: "admin_job.run", Kind: Ending, Wins: []string{"GlobalTx.AdminJobStart", "GlobalTx.AdminJobFinish"}},

		// P2, the profile write path (docs/specs/p2-profiles.md 3.1, 3.4, 3.5). The per-profile caps are compared inside
		// the statement that adds the row, under the guard's row lock; max_profiles under the tenant's creation lock
		// (ctrlz_fn.profile_tenant_lock).
		{Name: "max_profiles", Kind: Cap, Entitlements: []string{"max_profiles"}, Wins: []string{"Tx.ProfileCreate"}},
		{Name: "max_rules_per_profile", Kind: Cap, Entitlements: []string{"max_rules_per_profile"}, Wins: []string{"Tx.RulesInsert"}},
		{Name: "max_wildcards_per_profile", Kind: Cap, Entitlements: []string{"max_wildcards_per_profile"}, Wins: []string{"Tx.RuleUpdate"},
			Slack: "RulesInsert decides the wildcard cap of a batch in its own statement beside the rule cap; RuleUpdate is the one that moves a rule into the wildcard kinds"},
		// P7 B4: the number of plans. The table has no tenant to lock, so the statement locks every plan row (in id order) and counts after.
		{Name: "plans.count", Kind: Cap, Consts: []string{"MaxPlans"}, Wins: []string{"GlobalTx.PlanInsert"}},
		{Name: "max_folders_per_profile", Kind: Cap, Consts: []string{"MaxFoldersPerProfile"}, Wins: []string{"Tx.FolderInsert"}},
		// The wildcard rules of one suffix are bounded by the profile blob (blob.MaxBucket). The count is asked after the writes of a
		// request, under the guard's row lock, which makes it exact; the method answers with the rows that are over.
		{Name: "max_wildcards_per_suffix", Kind: Cap, Rows: []string{"Tx.WildcardSuffixOver"}},
		// The guard steps the profile's version once per writer, and its row lock is what orders them.
		{Name: "profile.guard", Kind: Step, Wins: []string{"Tx.ProfileGuard"}},
		{Name: "profile.delete", Kind: Ending, Wins: []string{"Tx.ProfileDelete"}},
		// A lock needs an unlocked profile and one statement decides it; the unlock clears the five columns only where the hash that
		// was verified is still the lock, so a relock between the read and the clear clears nothing (spec 7.1, 7.2).
		{Name: "profile.lock", Kind: SingleUse, Wins: []string{"Tx.ProfileLock"}},
		{Name: "profile.unlock", Kind: Ending, Wins: []string{"Tx.ProfileUnlock"}},
		{Name: "batch_job.claim", Kind: Ending, Wins: []string{"Tx.JobClaim"}},
		{Name: "batch_job.finish", Kind: Ending, Wins: []string{"Tx.JobFinish", "Tx.JobFail"}},
		{Name: "preview.claim", Kind: Ending, Wins: []string{"Tx.PreviewClaim"}},
		{Name: "preview.end", Kind: Ending, Wins: []string{"Tx.PreviewFinish", "Tx.PreviewEnd"}},
		{Name: "idempotency.key", Kind: SingleUse, Wins: []string{"Tx.IdempotencyBegin"}},

		// P3, the Endpoint write path (docs/specs/p3-endpoints.md 3.5, 3.6). max_endpoints is decided by the statement that adds all
		// the Endpoints of a request, under the tenant quota lock; max_clients_per_endpoint by the statement that adds a manual
		// client, under the Endpoint's row; the group cap under the quota lock. A delete is one statement and the Endpoints it
		// returns are the ones that went (an Endpoint a hold pins is not returned).
		{Name: "max_endpoints", Kind: Cap, Entitlements: []string{"max_endpoints"}, Wins: []string{"Tx.EndpointsInsert"}},
		{Name: "max_clients_per_endpoint", Kind: Cap, Entitlements: []string{"max_clients_per_endpoint"}, Wins: []string{"Tx.ClientInsert"}},
		{Name: "endpoint_group.create", Kind: Cap, Consts: []string{"MaxGroupsPerTenant"}, Wins: []string{"Tx.GroupInsert"}},
		// P4b, the logos of the block pages (docs/specs/p4b-proxy.md 10.5): one statement, under the tenant quota lock.
		{Name: "tenant_asset.create", Kind: Cap, Consts: []string{"MaxAssetsPerTenant"}, Wins: []string{"Tx.AssetInsert"}},
		// P5 10.2 step 1: a tenant has at most two Domain Tests running; the statement counts under the tenant quota lock.
		{Name: "domain_test.running", Kind: Cap, Consts: []string{"MaxRunningDomainTests"}, Wins: []string{"Tx.DomainTestCreate"}},
		// An answer to an unblock request (10.5): the status moves by one conditional UPDATE, so of two answers that race (Allow and
		// Dismiss, or two Allows) one moves it and the other reads unblock_state. Allow writes its Bypass rule first, under the profile
		// guard, and the loser's error rolls the whole transaction back with it; the status UPDATE must stay after the guard (lock order).
		{Name: "unblock.answer", Kind: Ending, Wins: []string{"Tx.UnblockSetStatus"}},
		{Name: "endpoint.delete", Kind: Ending, Wins: []string{"Tx.EndpointsDelete"}},
		// The access list (spec 3.5, 5). max_authorized_ips counts the tenant's manual rows under the quota lock; a DDNS host is
		// counted under its Endpoint's row; the last row of an Endpoint that requires authorized IPs is one statement that ends
		// with the rows it was given or none, whoever deletes.
		{Name: "max_authorized_ips", Kind: Cap, Entitlements: []string{"max_authorized_ips"}, Wins: []string{"Tx.AuthorizedInsert"}},
		{Name: "ddns_host.create", Kind: Cap, Consts: []string{"MaxDDNSHostsPerEndpoint"}, Wins: []string{"Tx.DDNSHostInsert"}},
		{Name: "authorized_ip.last", Kind: Ending, Wins: []string{"Tx.AuthorizedDelete"}},

		// P3, the links without a session (docs/specs/p3-endpoints.md 3.5, 7.1). The caps count live rows only and are decided by the statement
		// that adds the row, under the Endpoint's row (share links) or the tenant quota lock (download links); a use is spent by one
		// statement that also holds the limit, the expiry and the revocation, so two requests cannot both have the last one.
		{Name: "share_link.create", Kind: Cap, Consts: []string{"MaxShareLinksPerEndpoint"}, Wins: []string{"Tx.ShareLinkInsert"}},
		{Name: "download_link.create", Kind: Cap, Consts: []string{"MaxDownloadLinksPerTenant"}, Wins: []string{"Tx.DownloadLinkInsert"}},
		// API tokens (6.4): the tenant's count of tokens is decided by the INSERT, under the tenant quota lock.
		{Name: "max_api_tokens", Kind: Cap, Entitlements: []string{"max_api_tokens"}, Wins: []string{"Tx.APITokenInsert"}},
		{Name: "share_link.use", Kind: SingleUse, Wins: []string{"Tx.ShareLinkConsume"}},
		{Name: "download_link.use", Kind: SingleUse, Wins: []string{"Tx.DownloadLinkConsume"}},
	}
}

// Bounds lists every constant named max* that is not a cap.
func Bounds() []Bound {
	return []Bound{
		{"maxLimit", "page size of a list route; reads only"},
		{"AdminDropMaxAge", "age at which the host tool removes a one-time password file of the drop directory (p7-admin-ops 10.10.2): a lifetime judged on one file at a time under the host lock; nothing is counted or spent"},
		{"maxNameBytes", "length of the first admin's username line at install (internal/hostcli installname.go), judged on the bytes in hand before step 1; one operator's terminal, nothing shared that racing actors could spend"},
		{"maxDiscardBytes", "how much of an over-long username line the install reads and throws away (internal/hostcli installname.go): a bound on one read of standard input, nothing shared that racing actors could spend"},
		{"maxCSVBytes", "size of one Activity Log CSV file, counted on the bytes in hand while the file is written (internal/api analytics_csv.go); a read of ClickHouse, nothing shared that racing actors could spend"},
		{"streamRowsMax", "rows of one Real-Time event, counted in the poll in hand; the rest goes in the next poll"},
		{"streamBytesMax", "bytes of one Real-Time event, counted on the rows in hand; the rest goes in the next poll"},
		{"MaxLogoBytes", "size of one uploaded logo, judged on the bytes in hand by assets.Normalize before anything is stored"},
		{"MaxLogoSide", "width and height a logo header may name, judged on the bytes in hand by assets.Normalize before a pixel is decoded"},
		{"MaxJPEGScans", "start-of-scan markers a logo JPEG may hold, counted on the bytes in hand by assets.Normalize before the decode"},
		{"MaxNodeConfig", "size of one NodeConfig message the hub builds for one node, checked on the bytes in hand before the message is sent (hubctl.ConfigBuilder.Build); nothing shared that racing actors could spend"},
		{"MaxNewUnblock", "most unread unblock requests one account holds (D31), the size of a list and not an amount that is owed or charged: the count and the INSERT are one statement but run under Read Committed with no lock (the hub role cannot take the quota lock), so requests in flight at the same moment can each pass the count; the excess is at most the requests the hub handles at once, which its per-Endpoint limit and the 90-day sweep keep small, and nobody is refused below the bound"},
		{"maxProofMembers", "how many top-level members of one request body the proof reader looks at: in process, one request, nothing shared that racing actors could spend"},
		{"MaxOTPUnitsFA", "length of one OTP template body in billed units, checked on the value in hand (sms.CheckBodyLength)"},
		{"MaxOTPUnitsEN", "length of one OTP template body in billed units, checked on the value in hand (sms.CheckBodyLength)"},
		{"maxInviteHours", "range of one request field"},
		{"MaxItems", "most changed names one preview result lists, counted in the one worker that builds the result (internal/worker/preview); the result is one row of one job, so nothing is shared that racing actors could spend"},
		{"MaxItemBytes", "most bytes of JSON the list of one preview result may take, counted in the worker that builds it; nothing shared that racing actors could spend"},
		{"maxResultBytes", "size of one preview result, checked on the bytes in hand before the row is written, under the 1 MiB CHECK of the table; nothing shared that racing actors could spend"},
		{"MaxCatalogBytes", "table bytes one preview job maps, summed from the sizes of the open files before any is mapped (internal/worker/preview); the pages are reclaimable page cache and the worker runs one preview at a time"},
		{"previewWindowMax", "longest window one preview may ask for, a range of one request field (the raw retention may make it shorter)"},
		{"maxBootstrapRetries", "retry count of a single command-line process"},
		{"cursorMaxMicro", "range of a decoded cursor value"},
		{"maxHomeCountries", "length of one request field, written whole under the user's own row"},
		{"maxLiveAnnouncements", "announcements that may be live or scheduled at once (D31, 20): the count and the INSERT are one statement (qAnnouncementCreate) and GlobalTx.AnnouncementCreate runs it under the row of maintenance_settings, which it locks first, so two creates are ordered and the second counts the first's row; a change or a cancel never raises the count; the admin's own write, with no tenant request and no Won to return (TestAnnouncementCreatesAreOrdered)"},
		{"maintenanceMaxAhead", "longest a maintenance banner may run (D31, 7 days), judged on the value in hand of one request (maintenanceShape) before the one row is written, and a banner saved with no end gets exactly this; the row is written under its own lock (MaintenanceLock), so nothing is shared that racing actors could spend"},
		{"maxNotices", "trim of one column, read and written under the admin row locks (qAdminNoticeRows)"},
		{"labEntryMax", "size of one JSON entry read out of one image archive, counted on the bytes in hand by internal/release while it builds an image set (labimage.go); a local read of files the build owns, nothing shared that racing actors could spend"},
		{"labTotalMax", "bytes kept in memory for one image archive, summed in the one build process that reads it (internal/release labimage.go); nothing shared that racing actors could spend"},
		{"labDepthMax", "how deep one OCI index may nest indexes, counted in the walk in hand (internal/release labimage.go); in process, nothing shared that racing actors could spend"},
		{"maxTransports", "length of one request field"},
		{"MaxSafeInteger", "largest counter the API shows (2^53-1), compared with a number in hand (hubdomtest drops a result whose config_seq or catalog_version is beyond it); nothing shared that racing actors could spend"},
		{"maxSafeInt", "largest count the Overview shows for a node's spool (2^53-1, the schema's maximum), compared with a number in hand that the hub wrote into the Heartbeat summary (internal/adminapi parseVersionInfo); a read, nothing shared that racing actors could spend"},
		{"MaxJitter", "random delay bound"},
		{"MaxLength", "length of one request field"},
		{"MaxBytes", "length of one request field"},
		{"maxRawBytes", "length of one request field"},
		{"maxGeoipVersionsListed", "rows one read of geoip_versions returns (the hub and the importer read the table back whole); a read, nothing shared that racing actors could spend"},
		{"maxGzip", "decompressed size of one DB-IP file the importer stages, counted on the bytes as they stream into the importer's own temporary file; the import runs in the one worker that holds the source, so nothing shared that racing actors could spend"},
		{"maxSpans", "length of the list of Iranian address spans of one Country file, counted in the walk in hand (internal/geoip); in process, nothing shared that racing actors could spend"},
		{"maxStoredMemKiB", "ceiling on a stored Argon2 parameter, read once per hash"},
		{"maxStoredTime", "ceiling on a stored Argon2 parameter, read once per hash"},
		{"maxStoredThread", "ceiling on a stored Argon2 parameter, read once per hash"},
		{"maxInput", "length of one request field"},
		{"ruleCountCacheMax", "size of one process's memory cache of rule counts (internal/api rulecount_cache.go): a full cache is emptied and costs a recount, nothing in the database that racing actors could spend"},
		{"MaxTypedBytes", "length of one typed code before the fold, checked on the value in hand (digits.Typed callers)"},
		{"nearMaxChanged", "scoring threshold of one password"},
		{"maxScore", "scale of one password score"},
		{"DeviceMaxAge", "cookie lifetime"},
		{"AdminDeviceMaxAge", "cookie lifetime"},
		{"maxPlain", "length of one plaintext"},
		{"maxEntries", "size of the book of one request (internal/reqledger): in memory, one request, nothing shared that racing actors could spend"},
		{"maxKept", "size of the noop driver's in-memory log in a test double"},
		{"maxLocationsJudged", "Heartbeat.locations the hub walks in one beat (internal/hub/hubtel p4b.go): the cost of one look under the telemetry lock, cut on the value in hand; nothing is spent and nothing is shared that racing actors could spend"},
		{"MaxProviderField", "length of one provider field"},
		{"MaxBody", "length of one provider response"},
		{"maxValue", "length of one provider parameter"},
		{"maxUserAgent", "length of one stored header"},
		{"maxSessionData", "length of the WebAuthn session data one sealed ceremony ticket carries; checked on the value in hand"},
		{"maxReportedAhead", "clamp on the node_config_version a node reports, applied to the value in hand when the hub numbers a NodeConfig (internal/hub/hubctl sendConfig): in process, one node's own number, nothing shared that racing actors could spend"},
		{"MaxUpstreams", "upstreams in one node resolver document (D31): the items of one PUT, checked on the value in hand before the rows are replaced; the replace runs under the node row lock and the upstream advisory lock, so no count of stored rows is spent by racing actors"},
		{"MaxGroups", "groups in one node resolver document (D31): the items of one PUT, checked on the value in hand before the rows are replaced; the replace runs under the node row lock and the upstream advisory lock, so no count of stored rows is spent by racing actors"},
		{"MaxRules", "rules in one node resolver document (D31): the items of one PUT, checked on the value in hand before the rows are replaced; the replace runs under the node row lock and the upstream advisory lock, so no count of stored rows is spent by racing actors"},
		{"MaxTimeoutMS", "range of one upstream timeout field of a resolver document, checked on the value in hand"},
		{"MaxHealthSec", "range of one upstream health interval field of a resolver document, checked on the value in hand"},
		{"maxSealedText", "length of a sealed ceremony ticket the api is willing to decode; checked on the value in hand"},
		{"scriptMaxSlots", "slots of one limiter call, as the Valkey scripts bound them (admin-r14-4); a size of one request, not an amount that racing actors spend"},
		{"scriptMaxCap", "largest capacity of a limiter bucket, as the Valkey scripts bound it (admin-r14-4); a range of one request field"},
		{"scriptMaxPerMs", "longest refill period of a limiter bucket, as the Valkey scripts bound it (admin-r14-4); a range of one request field"},
		{"sweepMaxBatches", "batches one admin session sweep pass may run (rule bounded-sweeps); a work limit, not an amount that racing actors spend"},
		{"maxContext", "length of one sealed-value context (keyring.RowContext): built in memory from the ids and parts in hand, nothing shared that racing actors could spend"},
		{"persianMaxWord", "longest piece of a password looked up in the Persian word list (pwstrength): the work of one scan of one value in hand, nothing shared"},
		{"finglishMaxCluster", "longest run of consonants in a Finglish spelling (pwstrength): a shape test on one piece of one password in hand, nothing shared that racing actors could spend"},
		{"MaxIP", "how many distinct client addresses the test helper boundary.IP gives out (internal/authtest/boundary): a range of the case number in hand, which panics when passed; test support, nothing in the database or any store that racing actors could spend"},
		{"maxFrames", "frames kept in the log line of one panic (logattr.Stack); built in memory per call, nothing shared that racing actors could spend"},
		{"maxNameRunes", "length of one value shown on a device, checked on the value in hand (internal/mobileconfig); a size of one request, nothing shared that racing actors could spend"},
		{"maxHostLen", "longest hostname DNS allows, checked on the one value in hand (internal/setup); a format limit, nothing shared that racing actors could spend"},
		{"MaxNamesPerCreate", "names in one Endpoint create (D31): the items of one request, checked on the value in hand; nothing is shared between requests that racing actors could spend (max_endpoints is the cap)"},
		{"maxBundleReports", "items of one Heartbeat.bundles the hub keeps (internal/hub/hubtel bundles.go), the same number the validator holds a message to: counted on the message in hand while it is read, nothing shared that racing actors could spend"},
		{"maxRefusedAlertsPerDay", "cert_row_refused alerts one hub process raises in a day (internal/hub/hubctl wildcards.go, p6-ops 5.5): a rate limit on a log line, counted in the process under the struct's own mutex before the statement; no amount is owed or charged, and a row left over is raised the next day"},
		{"maxTXTAnswers", "records one TXT answer is read for (internal/hub/hubprobe txt.go): counted on the answer in hand while it is parsed, nothing shared that racing actors could spend"},
		{"MaxIDsPerBatch", "ids in one batch operation (D31): the items of one request, checked on the value in hand"},
		{"MaxWindowsPerEndpoint", "windows in one schedule PUT (the grid holds one byte per cell): the items of one request; the PUT replaces the whole set under the Endpoint's row, so nothing accumulates"},
		{"MaxLockPasswords", "lock passwords in one request (D31): the items of one request, checked before any charge"},
		{"MaxPrefixesPerAdd", "prefixes in one authorized-IP add (D31): the items of one request, checked on the value in hand; max_authorized_ips is the cap"},
		{"MaxHostnameBytes", "longest DDNS hostname DNS allows, checked on the one value in hand; a format limit, nothing shared that racing actors could spend"},
		{"MaxShareHours", "range of one request field (ttl_hours of a share link, 1 to 168): checked on the value in hand; nothing is shared between requests that racing actors could spend (the live links of an Endpoint are capped by MaxShareLinksPerEndpoint)"},
		{"MaxAllowed", "addresses in one token's allowed list (D31, 32): the items of one request, checked on the value in hand; nothing is shared that racing actors could spend (the number of tokens is capped by max_api_tokens)"},
		{"MaxAPITokenListed", "rows one list of a user's tokens returns; reads only, and far above any plan's max_api_tokens"},
		{"MaxConnsPerNode", "connections one node holds open, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxHandshakes", "TLS handshakes in progress hub-wide, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxNoCertConns", "connections that carry no node certificate, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxOpenPerSource", "connections one source holds open before TLS, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxOpenRPCs", "RPCs one node holds open, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxTransfers", "transfer RPCs one node holds open (SC 12), counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxRequestsPerConn", "requests that are not a node's call in progress on one connection, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxUnreadBytes", "bytes of one request body read and not yet taken by a handler, counted in the hub's process, decided under the limiter's own mutex before any database read (p4-nodes 5.1, 5.7); no statement of a transaction decides it, so no racing actors overspend it"},
		{"MaxHandshakeBytes", "bytes one peer may send before its TLS handshake is done, counted on that one connection by its own read loop (p4-nodes 5.1); a bound of one connection, nothing shared that racing actors could spend"},
		{"maxPeerCerts", "certificates read from one client's handshake, checked on the value in hand in the listener (p4-nodes 5.1); a format limit, nothing shared that racing actors could spend"},
		{"MaxCSR", "length of one CSR in a request, checked on the value in hand (hubnodes)"},
		{"MaxHostname", "length of one hostname field of an enrolment, checked on the value in hand (hubenroll)"},
		{"MaxFreeText", "length of one free text field of an enrolment, checked on the value in hand (hubenroll)"},
		{"BundleMaxTime", "longest time one bundle download may take; a time bound of one response, nothing shared that racing actors could spend"},
		{"StaticMaxTime", "longest time one static install file may take; a time bound of one response, nothing shared that racing actors could spend"},
		{"maxCached", "bundles the install handler keeps in memory, one process, a cache bound and not an amount racing actors spend"},
		{"maxCandidates", "version directories the install handler and the admin's install command try, highest first (hubinstall, nodeadmin; O2b-r2-1): a bound on the work of one request over a listing in hand, nothing in a database that racing actors could spend"},
		{"maxBad", "failed manifests the install handler remembers (hubinstall; O2b-r2-1): one process, a memory bound that is cleared when full, and nothing racing actors spend"},
		{"maxChecks", "manifests the install handler reads and verifies at once (hubinstall; O2b-r4-2): the places of one in-process semaphore that bound the parallel cost of a rewriting worker. Racing legitimate requests spend these places too, so a request waits a short while for one and, finding none, is answered busy (ErrBusy, 503 or Unavailable) and never as a manifest that failed a check (O2b-r1-2.1); nothing in a database that racing actors could spend"},
		{"MaxDirEntries", "names one directory listing through a bundleroot Tree returns (O2b-r2-1): a bound on one listing in hand, nothing in a database that racing actors could spend"},
		{"maxEnvelope", "length of one manifest envelope the install handler reads, checked on the value in hand"},
		{"maxRoot", "length of root.json the install handler reads, checked on the value in hand"},
		{"PressMaxAge", "how long a press ticket of a claim link stays usable (claimlink): a MAC checked on the value in hand against the time it names, stored nowhere, so nothing shared that racing actors could spend"},
		{"maxKeys", "keys of one limiter table in the hub's process; a full table drops its oldest key (hublimit), so it bounds memory and decides nothing a racing actor could win"},
		{"maxSeen", "node addresses the hub remembers (hub.addrSet): one per node, a guard on memory in one process"},
		{"MaxFixture", "size of the one fixture file the lab command reads (ctrlz catalog load-fixture): checked on the file in hand; nothing is shared between requests that racing actors could spend"},
		{"MaxChainItem", "size of one root_chain item a node takes (p6-ops 7.4), checked on the bytes of one rotation file in hand (internal/trust); nothing shared that racing actors could spend"},
		{"MaxChainItems", "versions of root.json history one NodeConfig carries (p6-ops 4.2 step 3), a cut of the list the hub reads from the trust directory; nothing shared that racing actors could spend"},
		{"maxRootFile", "size of one root.json read from the trust directory (internal/trust), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"maxKeyFile", "size of one key file read by the host tool (internal/trust), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"maxSafeRootVersion", "largest root_version a node report may name (2^53-1, the last whole number a JSON reader holds exactly), compared with the number in hand when trust.ReportedRootVersion reads one node's version_info; a read of one value, nothing shared that racing actors could spend"},
		{"maxEnvelopeFile", "size of one rotation envelope file the host tool reads (internal/trust), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"maxHolder", "length of the command name the host lock file records (internal/hostlock), cut on the value in hand; the lock itself is a flock, so nothing here is a count that racing actors spend"},
		{"maxStateFile", "size of restore.json and adopt.json the host tool reads (internal/hostlock), checked on the file in hand; a file over it counts as an open restore or adopt run, and nothing is shared that racing actors could spend"},
		{"MaxAdoptBytes", "maxStateFile by the name of adopt.json: its one writer (internal/hostops AdoptStore) refuses to write a longer record, judged on the value in hand; one file of one run of this host, nothing shared that racing actors could spend"},
		{"AdoptClosedMax", "longest time the panel may be closed in the window of `ctrlz adopt`, printed to the operator before they confirm, of the one run the host lock allows (internal/hostops, p7-panel-convert 6): a time bound, nothing shared that racing actors could spend"},
		{"adoptStep8Max", "longest limit of the migration step of the window, taken from the rehearsal, of the one run the host lock allows (internal/hostops, p7-panel-convert 6): a time bound, nothing shared that racing actors could spend"},
		{"adoptStartChecksMax", "longest time the checks of `adopt start` may take before it refuses, of the one run the host lock allows (internal/hostops, p7-panel-convert 6): a time bound, nothing shared that racing actors could spend"},
		{"adoptCallMax", "longest time of one call of a program in the window, of the one run the host lock allows (internal/hostops, p7-panel-convert 6): a time bound, nothing shared that racing actors could spend"},
		{"adoptStatusWaitMax", "how long `adopt status --wait` looks at the record before it gives up, a wait of one terminal; nothing shared that racing actors could spend"},
		{"maxRecord", "size of one keys-<domain>.json the key commands read (internal/hostops/keyops), checked on the file in hand; written by the one run the host lock allows, nothing shared that racing actors could spend"},
		{"MaxQueue", "WAL segments waiting in the archive queue before archive.sh drops one and writes `.gap` (internal/hostops/backup, p7-admin-ops 9.2): a count of files in one volume of this host, read by the one process that archives them; nothing a racing actor could spend"},
		{"MaxRecipients", "recipients one backup recipients file may name (internal/hostops/seal), judged on the file in hand before anything is encrypted; nothing shared that racing actors could spend"},
		{"maxAck", "size of the ack file the pull account writes (internal/hostops/backup), checked on the file in hand; a file over it counts for nothing, and nothing is shared that racing actors could spend"},
		{"maxTotalSize", "bytes of one base the restore extracts (internal/hostops/restore), counted on the stream in hand while it is written into the new data directory; nothing shared that racing actors could spend"},
		{"maxWAL", "size of one decrypted WAL file the restore feeder writes (internal/hostops/restore), checked while it is written to the tmpfs of the restore; nothing shared that racing actors could spend"},
		{"maxCatalogFile", "size of one monthly catalog file the off-site pull fetches (internal/hostops/pull, p7-admin-ops 9.5), checked on the file in hand before it is held in memory; nothing shared that racing actors could spend"},
		{"MaxNameParts", "numbers one release name may hold (internal/release ValidName, the grammar of the audit log's ReleaseName): a shape check of the one name in hand, in the builder and the host tool; nothing shared that racing actors could spend"},
		{"MaxNameDigits", "digits of one number of a release name (internal/release ValidName): a shape check of the one name in hand; nothing shared that racing actors could spend"},
		{"maxKeptManifest", "size of manifest.json of one kept release the host tool reads (internal/hostops releasetree.go), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"maxPendingRuns", "records of upgrade and rollback runs that wait on this host while the admin container is down (internal/hostops/backup recorder.go), counted in the one directory in hand, oldest dropped; written by the one run the host lock allows, nothing shared that racing actors could spend"},
		{"maxVersionsFile", "size of versions.json the admin reads from the trust mount for GET /ops/upgrade (internal/adminapi), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"nodeStepMax", "longest time one node may take to restart and hold its new version after the raise (internal/hostops upgradenodes.go, p7-admin-ops 10.4): a time bound of one step of the one run the host lock allows; nothing shared that racing actors could spend"},
		{"MaxEntries", "entries one FetchEntries call returns (hubxfer, p4-nodes 5.2): the size of one read of the log; nothing is spent and nothing is shared that racing actors could spend"},
		{"maxDebMember", "size of one ar member of a .deb, checked on the header of the file in hand (internal/release, the builder on the build machine); one file, nothing shared that racing actors could spend"},
		{"maxTarScan", "bytes of one decompressed package archive the builder scans for one file, counted on the stream in hand (internal/release); nothing shared that racing actors could spend"},
		{"maxSmallFile", "size of one small file read out of a package (control, root.ds), checked on the entry in hand (internal/release); nothing shared that racing actors could spend"},
		{"maxBuildRootFile", "size of root.json the builder reads, checked on the file in hand (internal/release); nothing shared that racing actors could spend"},
		{"maxSourcesFile", "size of sources.yaml the builder reads, checked on the file in hand (internal/release); nothing shared that racing actors could spend"},
		{"MaxInputSize", "size of one outside input a release names, checked on the pin and on the bytes in hand (internal/release, the builder on the build machine); nothing shared that racing actors could spend"},
		{"MaxFetchBytes", "payload bytes one FetchEntries call chooses (hubxfer): the size of one read of the log; the hub-wide memory is counted by FetchBudget in the hub's process under a semaphore, which decides nothing in a transaction"},
		{"MaxBlobBytes", "largest file FetchBlob serves (hubxfer): checked on the file in hand, before any byte is read"},
		{"MaxSnapshotBytes", "largest snapshot file GetSnapshot serves (hubxfer): checked on the file in hand, before any byte is read"},
		{"VerifiedMax", "files the hub remembers as hashed against their name (hubxfer, p4-nodes 5.2): a memo in one process, held to the bound under the service's own mutex (the oldest entry goes first), so it bounds memory and decides nothing in a transaction that racing actors could win; a full memo only costs a re-hash"},
		{"MaxLearnedPerEndpoint", "secure_dns rows one Endpoint holds (D31): counted and decided inside HubLearnIP under the Endpoint's own row lock (the row lock qHubLearnEndpoint takes), so learners of one Endpoint are ordered and none overspends it; the hub's own write, with no tenant request and no Won to return"},
		{"maxBody", "bytes of one probe response the hub's prober reads (hubprobe): a bound of one response in hand, nothing shared that racing actors could spend"},
		{"maxCarriers", "pair tables the hub's view keeps in memory (hubview): one process, a guard on memory against a runaway log, nothing in the database that racing actors could spend"},
		{"maxHealthItems", "health items of one Heartbeat kept in version_info (hubtel): the items of one message in hand, nothing shared that racing actors could spend"},
		{"MaxClientsPerSelector", "clients one selector write resolves (spec 9.3): the write applies to the rows it locked and says whether more remain, so the caller repeats; a size of one request, not an amount racing actors spend"},
		{"ddnsMaxAddrs", "public addresses one DDNS host may resolve to (D31), checked on the one answer in hand; a pass writes under the Endpoint's row, and the rows of an Endpoint are bounded by this times the five hosts of MaxDDNSHostsPerEndpoint"},
		{"maxDoHBody", "length of one DoH response the DDNS job reads, checked on the value in hand"},
		{"maxDomainPasses", "restarts of one domain_change run, a work limit of one job in hand; nothing shared that racing actors could spend"},
		{"maxKeptListed", "rows listed in the progress of one node_revoked job (the count is exact); a size of one job's own record, nothing shared that racing actors could spend"},
		{"maxFreeQPS", "ceiling of the free DNS rate an admin may set (adminapi, T-374): a range of one request field, checked on the value in hand; the setting is one row the admin writes, nothing is spent from it that racing actors could win"},
		{"cleanupMaxGap", "longest run of uncovered hours the daily cleanup walk accepts (D31, periodic/cleanup.go): a bound on one walk over the coverage rows already read into memory; nothing is spent from it and nothing is shared that racing actors could win (the rows a run may remove are capped by cleanupPerEndpoint and cleanupPerTenant, which a tally of the worker holds, not by this)"},
		{"MaxRevokedNodeIDs", "node ids in the params of one node_revoked job (nodeadmin.RevokedJobParams): the list of the job row being built from the revocation and the superseded jobs read in the same transaction, checked on the value in hand; past it the carried list is cut and logged, never the revocation; at most four slots exist (D25), so nothing accumulates that racing actors could spend"},
		{"MaxServedHost", "longest host the apply step can serve (nodeadmin, a Caddy file name holds 255 bytes): a format limit checked on the one value in hand; nothing shared that racing actors could spend"},
		{"counterMaxPage", "page size of the free DNS counters list; reads only"},
		{"maxCursorSec", "range of a decoded cursor value of the counters list (the last second of the year 9999); checked on the value in hand"},
		{"maxChain", "certificates read from one PEM (certcheck): checked on the value in hand; nothing shared that racing actors could spend"},
		{"maxNodeConfigs", "exits one node holds (p4b-proxy 3.2 item 2, 64): every writer of a config takes the node's row first (lockedNode, NodeFormLock) and counts under it, and the trigger node_location_configs_limit counts again under the same lock when the row is written, so two racing writers are ordered and neither passes the limit on a stale count; the admin's own write, with no tenant request and no Won to return"},
		{"maxNodeBytes", "fragment bytes one node holds (p4b-proxy 3.2 item 2, 2 MiB): counted under the node's row like maxNodeConfigs and again by the trigger node_location_configs_limit under the same lock, so racing writers are ordered; the admin's own write, with no tenant request and no Won to return"},
		{"maxFile", "length of one install file the installer reads (nodeadmin), checked on the file in hand; nothing shared that racing actors could spend"},
		{"maxUpload", "size of one bundle upload the admin takes (p6-ops 10.1, 256 MiB): checked on the size_bytes field of one request in hand before a row exists; the one-open-upload rule is a unique index of the table and the chunk counter moves by one conditional UPDATE, so nothing here is an amount that racing actors spend"},
		// P5 B2: limits of the hub's analytics ingest (p5-analytics 5). Each is checked on bytes, a record or a map in hand, in the hub's
		// own process, by one reader or one writer goroutine; nothing in a database is spent that racing actors could win.
		{"MaxBatch", "bytes of one WAL record's batch (hubwal): checked on the record in hand when it is appended and when it is read back; nothing shared that racing actors could spend"},
		{"MaxOpening", "starts that may die in the opening of one record before it is skipped (hubingest, p5-analytics 5.4): counted from the file `opening` and the checkpoint of one process, one writer goroutine; a node's quota is spent in the WAL, not here"},
		{"maxBlockBytes", "bytes one decompressed piece block may take (hubingest codec): a memory bound on the value in hand, checked while it is decoded"},
		{"maxLossy", "Endpoints the hub's coverage tracker holds waiting to be marked (hubtel): a memory bound of one process, held under the tracker's own mutex; a full table drops the newest and decides nothing a racing actor could win"},
		{"maxWalkDepth", "recursion depth of the hub's protobuf walk (hubnet codec): a bound on the message in hand, checked while it is walked"},
		// P6 S1: the limits of p6-catalog.md 14 that the catalogue packages read. Each is checked on a body, a registry or a bundle in
		// hand, by one import or one build (a single staged catalog_versions row at a time), before anything is written, so no
		// transaction decides them and nothing is spent that racing actors could win.
		{"MaxSourcesJSON", "size of one sources.json manifest the fetch reads (p6-catalog 6.1, 14): checked on the file in hand"},
		{"MaxServices", "services of one base bundle (p6-catalog 14): counted by the importer on the bundle in hand; past it the import keeps rows by 8.2 item 5, and no tenant request spends it"},
		{"MaxServiceDomains", "effective domains of one service (p6-catalog 14): counted on the service in hand by the importer"},
		{"MaxServiceDomainsTotal", "effective domains of all services of one bundle (p6-catalog 14): counted on the bundle in hand by the importer"},
		{"MaxSentinels", "rows of sentinels.yaml (p6-catalog 14): a file of the base read whole by one build, counted on the value in hand"},
		{"maxHeaderFields", "header keys one list parse remembers (internal/catalog/parse): the leading comment lines of one body in hand"},
		{"maxPatterns", "allow rules with a wildcard one adblock list is held to (internal/catalog/parse), counted on the body in hand, because each is asked of every blocking rule; nothing shared that racing actors could spend"},
		{"maxUnreadExceptions", "allow rules of one adblock list that may be left out unread before the list is refused (internal/catalog/parse), counted on the body in hand; nothing shared that racing actors could spend"},
		{"maxShapes", "distinct shapes of one list the real data run counts (internal/catalog/realrun), over the body in hand in the release tool; nothing shared that racing actors could spend"},
		{"maxWrongIR", "known Iranian addresses one Country file may answer otherwise (internal/geoip), counted on the file in hand; nothing shared that racing actors could spend"},
		{"maxWrongOther", "the other known addresses one Country file may answer otherwise (internal/geoip), counted on the file in hand; nothing shared that racing actors could spend"},
		{"maxHeaderKey", "length of one header key one list parse reads: one line of one body in hand"},
		{"maxHeaderValue", "length of one header value one list parse reads: one line of one body in hand"},
		{"MaxLine", "longest line a list parser reads (p6-catalog 6.2): a longer one is counted and never buffered; one line of one body in hand"},
		{"MaxBytesCeiling", "largest max_bytes a registry entry may ask for (p6-catalog 14): checked when the embedded registry loads, on the value in hand"},
		{"MaxBytesNRD", "largest max_bytes of the New Domains source (p6-catalog 14): checked when the embedded registry loads, on the value in hand"},
		{"maxPartsCeiling", "largest max_parts a registry entry may ask for, the files of one split list: checked when the embedded registry loads, on the value in hand; nothing shared that racing actors could spend"},
		{"MaxRawBytes", "raw files of the catalogue on disk (p6-catalog 14): measured by the one fetch in its own process before a file is kept, a disk bound that no transaction decides"},
		{"MaxNoRedirect", "rows of the never-proxied list (p6-catalog 14): counted on the base bundle in hand by the importer"},
		{"MaxNoRedirectLabels", "labels of one never-proxied row (p6-catalog 9.1): checked on the row in hand"},
		{"MaxProtected", "rows of the protected list (p6-catalog 14): counted on the base bundle in hand by the importer"},
		{"MaxDenylist", "rows of the denylist (p6-catalog 14): counted on the base bundle in hand by the importer"},
		{"MaxAliases", "rows of the aliases file (p6-catalog 14): counted on the base bundle in hand by the importer"},
		{"MaxRewrites", "rows of the rewrites file (p6-catalog 14): counted on the base bundle in hand by the importer"},
		{"MaxLicenceText", "size of one licence text (p6-catalog 3.2 item 2): checked on the bytes in hand"},
		{"MaxSamples", "names one gate Result keeps as samples (p6-catalog 6.4): a size of one report in memory, nothing shared"},
		{"DefaultMaxAge", "default of max_age for a registry entry that names none (p6-catalog 5.2): a duration read when the registry loads; no counter, nothing shared"},
		{"maxFeedbackContextBytes", "size of the context of one feedback report (POST /feedback, P5 8.2), checked on the value in hand before the insert; nothing is shared between requests that racing actors could spend (the reports of a day are bounded by the feedback rate class)"},
		{"MaxNameBytes", "size of the network names file the importer writes and api loads (p6-catalog 10.2), checked on the file in hand; nothing shared that racing actors could spend"},
		{"MaxNameLines", "lines of the network names file (p6-catalog 10.2), counted on the file in hand; nothing shared that racing actors could spend"},
		{"maxActiveSize", "size of active.json of the GeoIP directory (p6-catalog 3.3), checked by fstat on the file in hand"},
		{"maxDataOffset", "largest data offset the record walk of a GeoIP file remembers (geoip.Check): the work of one check on one file in hand, a bitset in memory"},
		{"maxDecodedName", "longest name or key the GeoIP reader accepts (D31, 10.3), checked on the decoded value in hand"},
		{"maxFileSize", "size of one GeoIP mmdb file, checked by fstat on the descriptor that is then mapped (D31, 10.1); a bound of one file in hand"},
		{"maxRecordDepth", "nesting of one GeoIP record (10.1), checked on the decoded value in hand"},
		{"maxRecordValues", "values in one GeoIP record (10.1), counted on the decoded value in hand; nothing shared that racing actors could spend"},
		{"maxShownName", "longest name the GeoIP reader hands a page (10.3): a name is cut at it, checked on the decoded value in hand; nothing shared that racing actors could spend"},
		{"maxTotalValues", "values the record walk of one GeoIP file may count over all its distinct records (geoip.Check, 10.1), counted in one check on one file in hand; nothing shared that racing actors could spend"},
		// P5 B3: the limits of the analytics reader (p5-analytics.md 6.1, 6.2, 8.2, 9.2). Each is checked on the request or the
		// answer in hand, in one process, before or while one request reads; ClickHouse and Postgres hold nothing a transaction
		// decides here, and the shared bounds of tenants are the admission point's.
		{"maxStatements", "statements one analytics request may send (p5-analytics 6.1): counted on the request in hand by the reader; the quota sizes of 6.2 assume it"},
		{"maxRange", "longest range one analytics request may name (p5-analytics 6.4): checked on the value in hand"},
		{"maxNames", "keys of one kind one name lookup sends to Postgres (p5-analytics 6.2): the size of one statement, a larger query is cut into several"},
		{"maxFilterValues", "values one log filter takes (p5-analytics 8.2): the items of one request, checked on the value in hand"},
		{"maxTail", "rows one Real-Time poll returns (p5-analytics 8.3): the size of one read; reads only"},
		{"MaxExportRows", "rows one CSV export reads (p5-analytics 8.4): the size of one read of the log, counted in the request; reads only, and the exports a tenant may run are limited by the heavy place and the analytics-export rate class"},
		{"PreviewMaxNames", "groups one filter-mode preview reads (p5-analytics 9.2): the size of one read by the worker; reads only"},
		{"PreviewMaxBytes", "bytes of names one filter-mode preview holds (p5-analytics 9.2): counted on the rows in hand while they stream; nothing shared that racing actors could spend"},
		{"MaxClockSkew", "how far a data class's Date header may lie from the panel's clock (internal/fetch, p6-ops 6.5), judged on the one response in hand; nothing shared that racing actors could spend"},
		{"MaxRedirects", "redirects one fetch follows (internal/fetch, p6-ops 6.5), counted on the one request in hand; nothing shared that racing actors could spend"},
		{"maxHeldReasonBytes", "longest held reason of an importer Result (internal/updates), cut on the value in hand; a size of one status row field, nothing shared that racing actors could spend"},
		{"MaxActiveIssued", "active issued rows per kind (p6-ops 12), looked at by the issuer before the CA is asked so that an order that cannot be stored is not issued; a look and not the decision, which the insert of the row makes (acme Orders.FinishOrder, ErrSlotsFull)"},
		{"MaxErrorDetail", "length of acme_orders.error_detail, cut on the CA's text in hand before it is stored; nothing shared that racing actors could spend"},
		{"maxSnippet", "size above which a file in a snippet's place is not one of ours (internal/domainapply), judged on the file in hand; nothing shared that racing actors could spend"},
		{"maxHintBytes", "size of index.json or the Xray release answer the mirror fetch reads (internal/updates, p6-ops 6.5): the fetch client's own byte cap on the one response in hand; nothing shared that racing actors could spend"},
		{"maxInboxEntries", "names one pass reads of the inbox directory (internal/updates, p6-ops 6.2): one worker holds the lease and reads one directory; nothing shared that racing actors could spend"},
		{"maxPublishFiles", "files Publish reads from the directory of one version (internal/updates, p6-ops 6.4): a size of the one directory in hand under the lease; nothing shared that racing actors could spend"},
		{"maxRequestsPerTick", "operator requests one pass answers (internal/updates, p6-ops 6.2 item 5): one worker holds the lease and takes the rows one at a time, so this is a pace and not a share"},
		// p6-catalog S2b: the catalogue importer runs in one worker under the updates lease, and its limits are sizes of what it holds in hand.
		{"MaxCatalogBatch", "rows one statement of the catalogue release carries (internal/store catalog_content.go, p6-catalog 6.5): a size of the batch in hand, split by the caller; nothing is spent and nothing is shared that racing actors could spend"},
		{"maxParseTries", "starts the importer makes on one body before it refuses it (internal/catalog/importer, p6-catalog 6.2): the count is written by the one statement that takes the try, by the one worker that holds the updates lease, and the limit decides only whether that worker parses again"},
		{"sampleMax", "names of the sample kept with a revision (internal/catalog/importer, p6-catalog 6.3): cut on the list in hand before it is stored; nothing shared that racing actors could spend"},
		{"SampleMax", "sampleMax exported for the admin route, so that the route's cut cannot drift from the importer's (p6-catalog 6.8 item 6); the same list in hand, nothing shared that racing actors could spend"},
		{"sampleListMax", "length at which GET /catalog/revisions/{id} reads a stored sample list as \"at least this many\" and not as a count (internal/adminapi routes_catalog_sources.go); compared with the list of one row in hand, a read, nothing shared that racing actors could spend"},
		{"maxRequestsPerStep", "admin requests one pass of the catalogue stepper answers (internal/catalog/importer, p6-catalog 6.1): one worker holds the lease and takes the rows one at a time, so this is a pace and not a share"},
		{"maxPairFile", "size above which a file in the place of a certificate or key of the Caddy directory is not one of ours (internal/domainapply), judged on the file in hand; nothing shared that racing actors could spend"},
		// O10: the host tool (p6-ops 9.3 to 9.5). Each is checked on the one file, listing or output in hand, in the one root process that
		// holds /run/ctrlz-firewall.lock or /run/ctrlz-host.lock; nothing is stored or shared that racing actors could spend.
		{"MaxAddrs", "addresses one set of the node file may hold (internal/hostfw, p6-ops 9.5), counted on the one file in hand by the reader; a refused file is a failure of the run, nothing shared that racing actors could spend"},
		{"MaxAge", "how old written_at of the node file may be before the file is stale and does not become the last loaded one (internal/hostfw, p6-ops 9.5): compared with the host's clock on the file in hand; stored nowhere"},
		{"MaxAhead", "how far in front of the host's clock written_at of the node file may be (internal/hostfw, p6-ops 9.5): compared on the file in hand; stored nowhere"},
		{"MaxResolvers", "pinned resolvers the host file holds (internal/hostops, p6-ops 9.5), counted on the one file in hand; a root file only an operator edits"},
		{"maxIPJSON", "bytes of the output of one ip -j the firewall run reads (internal/hostops), cut on the output in hand; nothing shared that racing actors could spend"},
		{"maxOut", "bytes of standard output the host tool keeps of one program it starts (internal/hostexec), cut on the output in hand; nothing shared that racing actors could spend"},
		{"maxWalk", "entries of the release's configuration tree doctor looks at (internal/hostops, p6-ops 9.4), counted in one walk in hand so a directory a service filled cannot make it run long; nothing shared that racing actors could spend"},
		{"MaxApiTokens", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxAuthorizedIps", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxClientsPerEndpoint", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxEndpoints", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxLogRowsPerDay", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxPendingCuts", "marks of cut days that wait in the hub's memory to be written (p5-analytics 5.6): counted on the set in hand by its one owner; past it a mark is dropped and the next refused row makes it again"},
		// The name shares are one table of all accounts, so an account can spend places of it; what keeps that from the others is
		// AccountEndpointShares and the shared key, not a transaction (finding S4-1 of LOGCAP).
		{"MaxEndpointShares", "keys past which no Endpoint gets a name share of its own (hubingest, p5-analytics 5.6): counted on the table in the hub's memory by its one log writer, so no two writers race for a place; one account takes at most AccountEndpointShares for a node and a day, and past the bound its Endpoints share one key"},
		{"MaxSharedShares", "the further places of the same table that only shared keys take (hubingest, p5-analytics 5.6): the same one writer and no race; with none left a long-name row is refused and not let through uncounted"},
		{"MaxIpClaims", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxProfiles", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxPublishesPerHour", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxRealtimeSessions", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxRulesPerProfile", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxRulesPerRequest", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		{"MaxWildcardsPerProfile", "a value of the generated PlanLimitKey enum (internal/api/gen and internal/adminapi/gen, from the OpenAPI documents): the name of one row of GET /account/plan and of one limit a plan sets, a string constant that holds no number; the limit itself is the cap of its own entry (the entitlement of the same name), and nothing here is shared that racing actors could spend"},
		// The ops record path of package B6 (p7-admin-ops 9.1, 9.13): input sizes of the host tool's own commands, checked on the bytes in hand.
		{"MaxExportLines", "lines of the heads and restore lines `ctrlz-admin audit-verify` reads from standard input (internal/auth/auditcheck), counted on the stream in hand; a read of one pipe, nothing shared that racing actors could spend"},
		{"MaxRecord", "bytes of one record `ctrlz-admin ops-record` reads (internal/opsrec), checked on the stream in hand before it is decoded; a bound of one pipe, nothing shared that racing actors could spend"},
		{"MaxSecretFile", "size of one file of the secrets set the host tool archives (internal/hostops/backup), checked on the file in hand; a set that is too big is reported and never written, and nothing in a database is spent"},
		{"MaxSecretFiles", "files in the secrets set the host tool archives (internal/hostops/backup), counted in the one walk in hand; nothing shared that racing actors could spend"},
		{"MaxSecretsPlain", "bytes of the plain tar of one secrets set the restore opens (internal/hostops/backup secretsopen.go, p7-admin-ops 9.13 item 17), counted on the stream in hand while it is written to memory; the backup refuses a bigger set too, and nothing shared that racing actors could spend"},
		{"RestartOnceMax", "longest time the one-off log restart of the rehearsal's check 9 may take (internal/compiler restartonce.go): a time bound of the one process in hand, which holds the lease, so nothing is spent that racing actors could take"},
		{"maxComposeFile", "size of the release's docker-compose.yml the restore reads for its list of secret names (internal/hostops/restore composesecrets.go), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"maxReleaseYML", "size of the staged release's release.yml that ServiceImage reads for the image of a service (internal/release compose.go, J4-D1), checked on the file in hand; a size of one read, nothing shared that racing actors could spend"},
		{"maxZipEntries", "entries of a ClickHouse backup zip that ZipCounts reads (internal/hostops/backup chzip.go), counted on the one file in hand under the host lock; nothing shared that racing actors could spend"},
		{"maxZipParts", "distinct part directories of a ClickHouse backup zip that ZipCounts remembers (internal/hostops/backup chzip.go), counted on the one file in hand under the host lock; nothing shared that racing actors could spend"},
		{"maxSecretDepth", "directory depth the secrets walk descends (internal/hostops/backup), a bound on the one walk in hand"},
		{"maxAuditExport", "bytes of standard input `ctrlz-admin audit-verify` reads (internal/admincli opsrecord.go), checked on the stream in hand; a bound of one pipe, nothing shared that racing actors could spend"},
		{"maxStatusJSON", "bytes of one status record kept below the CHECK of ops_status.detail (internal/admincli opsrecord.go), checked on the value in hand; the row is one the host tool writes, nothing shared that racing actors could spend"},
		{"maxAuditExportLines", "lines the host tool sends to `ctrlz-admin audit-verify` (internal/hostops/backup auditverify.go), cut on the list in hand, newest kept; nothing shared that racing actors could spend"},
		// Package C1, the restore (p7-admin-ops 9.6 to 9.10): sizes and counts of the host tool's own commands, checked on the bytes or the list in hand.
		{"MaxFile", "bytes of the pinned facts file a restore reads back (internal/hostops/restore/facts), cut on the stream in hand before it is decoded; the file is the host tool's own, root-only, and nothing shared that racing actors could spend"},
		{"StageMaxAge", "age at which the nightly run removes a plain staging dump or ClickHouse copy that a killed restore left (internal/hostops/restore cleanup.go), compared with the host's clock on the file in hand; a time, nothing that racing actors could spend"},
		{"maxDataFile", "size of a history file or postgresql.auto.conf that a restore reads in the recovered data directory (internal/hostops/restore host.go), checked on the file in hand because the database containers write there; nothing shared that racing actors could spend"},
		{"maxManifest", "size of the backup_manifest of one base backup that the backup run reads (internal/hostops/backup base.go), checked on the file in hand under the host lock; nothing shared that racing actors could spend"},
		{"maxQueued", "size of one file of the archive queue that the backup run reads (internal/hostops/backup wal.go): the size of a WAL segment, checked on the file in hand under the host lock; how many files wait is MaxQueue"},
		{"maxArgs", "arguments of one Postgres function call (FUNC_MAX_ARGS) that the digest of the isolation tests stays under (internal/authtest/isolation tenants.go): the shape of one statement; test support, nothing any actor could spend"},
		{"maxConfBytes", "size of one configuration file of the release that a restore copies into the recovered data directory (internal/hostops/restore host.go), checked on the file in hand"},
		{"maxRotateArgs", "Endpoint ids on one command line of `ctrlz rotate-endpoint` that the host tool sends (internal/hostops/restore host_audit.go), cut on the list in hand so the line stays short; nothing shared that racing actors could spend"},
		{"maxRotate", "Endpoint ids one `ctrlz rotate-endpoint` call accepts (internal/admincli rotateendpoint.go), checked on the arguments in hand; nothing shared that racing actors could spend"},
		{"maxHeads", "newest head lines of the catalog that check 5 of a rehearsal lists in one scratch statement (internal/hostops/restore/rehearse rig.go), cut on the list in hand; a read of a scratch database, nothing shared that racing actors could spend"},
		{"maxPage", "size of the page the lab's client tool reads from a node to look for the block page's title (internal/vmlab/faulttool through.go), a test tool in no release"},
		{"maxPlan", "size of the plan the lab's client tool reads from its own standard input (internal/vmlab/faulttool main.go), a test tool in no release"},
		{"maxNameText", "characters of one name in a filter or a search of the statistics and the log (internal/analytics filters.go), checked on the value in hand; nothing shared that racing actors could spend"},
		{"maxRestartFirst", "the highest first sequence a restarted log may start at (internal/compiler restart.go), a bound on the head floor in hand so the log has room above it; a number checked on one restart pass, nothing shared that racing actors could spend"},
	}
}
