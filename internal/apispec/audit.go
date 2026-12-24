package apispec

// AuditExemption says why an operation of the admin document that is not a read declares no x-ctrlz-audit (p7-admin-ops 13.2 X1), and which
// actions its flow may write instead. The extension names ONE event the flow writes exactly once, so an operation that writes none, writes
// one row for each item it carries, or is not admin-fresh (apispec.Parse refuses the extension there) cannot declare it. Each such
// operation is listed here with the reason, so a mutation is never silent: it either declares its event or is named in this table, and the
// test that walks the document (TestEveryAdminMutationDeclaresItsAuditEvent) fails for an operation that is in neither or in both.
//
// Writes is every action the flow may leave in audit_log, which the flow test of X1 holds the real rows to: a row of any other action
// fails it, so an exemption cannot hide a flow that writes the wrong thing.
type AuditExemption struct {
	Writes []string
	Reason string
	// PerItem marks an operation whose success case writes one row for each item it changes, so a call that changed at least one item leaves
	// at least one row. The flow test of X1 holds it to that: without it an exemption would weaken "one row for each mutation" to "at most
	// the listed actions", and a handler that stopped auditing would pass.
	PerItem bool
}

// AuditExempt is a fresh copy each call (no package-level mutable state), keyed by operationId of the admin document.
func AuditExempt() map[string]AuditExemption {
	return map[string]AuditExemption{
		// The calls that are not admin-fresh by construction (p1-auth 10.5: the account is in setup, or the call proves the code). The extension
		// is refused on them, so the event of each is named here.
		"adminLogin":          {Writes: []string{"admin.login", "admin.login_failed"}, Reason: "no session yet: it writes admin.login on a success and admin.login_failed for an account that exists, never both"},
		"adminLogout":         {Writes: []string{"admin.logout"}, Reason: "a call of the setup class, which writes its own row and is not admin-fresh"},
		"adminTotpFresh":      {Writes: []string{"admin.totp_fresh"}, Reason: "the call that proves a code and opens the window, so it cannot ask for one"},
		"ackAdminNotices":     {Writes: []string{"admin.notices_ack"}, Reason: "a call of the setup class: the banner of the account itself"},
		"changeAdminPassword": {Writes: []string{"admin.password_change"}, Reason: "a call of the setup class: the first password may be set while the account is in setup"},
		"adminTotpSetup":      {Writes: nil, Reason: "starts the enrolment of the authenticator and writes nothing until the code is confirmed (adminTotpConfirm)"},
		"adminTotpConfirm":    {Writes: []string{"admin.totp_enroll"}, Reason: "a call of the setup class: the enrolment completes while the account is in setup"},

		// Operations that write no row because they change nothing the audit is for.
		"parseXrayText":      {Writes: nil, Reason: "reads a pasted text and answers what it holds; nothing is stored"},
		"startBundleUpload":  {Writes: nil, Reason: "opens a staging area for a bundle; the bundle.upload row is written when the upload is finished and its signature is checked"},
		"putBundleChunk":     {Writes: nil, Reason: "one chunk of an upload in progress, at most thousands of calls for one bundle; the bundle.upload row of finishBundleUpload is the event"},
		"deleteBundleUpload": {Writes: nil, Reason: "removes the staging area of an upload that was never finished, which no node and no tenant ever saw; the finished one is audited as bundle.upload"},

		// Operations that write one row for each item of the request. The count is the count of items, so no single event can be exactly once.
		"createXrayConfigs":         {Writes: []string{"xray_config.create"}, Reason: "one xray_config.create row for each configuration of the request (a paste of several)", PerItem: true},
		"copyXrayConfigs":           {Writes: []string{"xray_config.copy"}, Reason: "one xray_config.copy row for each configuration copied (ids holds 1 to 64)", PerItem: true},
		"suspendIpClaims":           {Writes: []string{"claim.suspend"}, Reason: "one claim.suspend row for each claim of the batch, written in the transaction of that claim (1 to 200 items)", PerItem: true},
		"createCatalogService":      {Writes: []string{"catalog.override_add"}, Reason: "one catalog.override_add row for the service and one for each domain it starts with", PerItem: true},
		"patchCatalogService":       {Writes: []string{"catalog.override_add", "catalog.override_delete"}, Reason: "replaces the merged override of the service: a catalog.override_delete row for the old one and a catalog.override_add row for the new", PerItem: true},
		"editCatalogServiceDomains": {Writes: []string{"catalog.override_add", "catalog.override_delete"}, Reason: "one row for each domain added or taken back; a domain that is already in the asked state writes none", PerItem: true},
		"editCatalogList":           {Writes: []string{"catalog.override_add", "catalog.override_delete"}, Reason: "one row for each pattern added or taken back; a pattern that is already in the asked state writes none", PerItem: true},
	}
}

// AuditShared are the events that more than one operation declares, with the operations. An event is otherwise declared once, so the audit
// page can name the operation from the row; a shared one is a row whose kind says what changed and not which route changed it. A new
// duplicate fails the test of the document until it is added here with its operations.
func AuditShared() map[string][]string {
	return map[string][]string{
		"catalog.request":     {"acceptCatalogRevision", "checkCatalogServices", "rebuildCatalog", "rejectCatalogRevision", "reopenCatalogRevision", "restoreCatalog"},
		"update.class":        {"fetchUpdate", "setUpdateEnabled"},
		"sms.template_change": {"putSmsProviderTemplate", "putSmsTemplate"},
	}
}

// AuditHostSide are the admin events no route of the console writes: the host command ctrlz-admin does (internal/admincli), with the
// reason. The test of the document holds every typed admin event to a route, to an exemption above or to this table, so an event whose
// writer was removed does not stay in the registry unnoticed.
func AuditHostSide() map[string]string {
	return map[string]string{
		"admin.bootstrap":          "ctrlz-admin create-admin",
		"admin.password_reset_cli": "ctrlz-admin reset-admin-password",
		"admin.totp_reset_cli":     "ctrlz-admin reset-admin-totp",
		"admin.unlock_cli":         "ctrlz-admin unlock-admin",
		"user.unlock":              "ctrlz unlock-user (p7-admin-ops 5.8)",
		"key.rotated":              "ctrlz-admin key rotation (p1-auth 18)",
		"key.declared_lost":        "ctrlz-admin key declare-lost",
		"key.rekeyed":              "ctrlz-admin key rekey",
		"key.policy_rotated":       "ctrlz-admin policy-key rotation (p7-admin-ops 10.6)",
		"key.backup_rotated":       "ctrlz-admin backup-signing key rotation (p7-admin-ops 9.3)",
		"key.hub_identity_rotated": "ctrlz rotate hub-identity (p7-admin-ops 9.4)",
		"backup.recipients":        "ctrlz backup recipients (p7-admin-ops 9.3)",
		"node.target":              "ctrlz-admin nodes target (p7-admin-ops 10.3)",
		// The three restore events are noted by `ctrlz-host restore` through `ctrlz-admin audit-note` (internal/admincli/restorenote.go), in
		// a one-off admin container: a restore stops the running panel, so no route could write them.
		"system.restore":     "ctrlz-host restore full, step 10 (p7-admin-ops 9.6, 9.7 Audit)",
		"tenant.restore":     "ctrlz-host restore tenant (p7-admin-ops 9.9)",
		"user.phone_settled": "ctrlz-host restore phone (p7-admin-ops 9.7)",
		// The upgrade notes are written by `ctrlz upgrade`, `ctrlz rollback` and `ctrlz os upgrade` (hostops/upgrade.go), which stop the running
		// panel for a while, so no route could write them either.
		"release.upgraded":    "ctrlz upgrade, once step 6 passed or after an automatic rollback (p7-admin-ops 10.9 item 9)",
		"release.rolled_back": "ctrlz rollback, or step 7 of ctrlz upgrade (p7-admin-ops 10.9 item 9)",
		"os.upgraded":         "ctrlz os upgrade (p7-admin-ops 10.9 item 10)",
	}
}
