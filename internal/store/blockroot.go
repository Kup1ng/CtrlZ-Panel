package store

// When an account needs its block root (docs/specs/p4b-proxy.md 6.5, the Panel half): a Redirect to a location, to Auto or to
// Random ends on the temporary page while its location is down, and the page is shown over HTTPS only under the account's
// certificate. So every writer of such a Redirect makes the empty block_roots row the hub fills, as the writers of a Branded
// block page do (10.5). The call sits here, under the statements that store a destination, and not in the services above them:
// rules, folders, services, the Default Rule, an import, a copy between profiles and the API all pass through these.

// throughLocation says a destination sends the client through a location. An address or a host name of the user's own does not:
// the panel's page is never served for it.
func (k Target) throughLocation() bool {
	switch k.Kind {
	case "location", "auto", "random":
		return true
	}
	return false
}

// rootForRedirect makes the account's empty block root when the destination just stored calls for it. The row is made whether or
// not the Redirect is switched on or its location is up today: the certificate is to be installed before the page is needed.
func (t Tx) rootForRedirect(k Target) error {
	if !k.throughLocation() {
		return nil
	}
	return t.BlockRootEnsure()
}

// qBlockRootRedirects is rootForRedirect for what was stored before the writers called it: the account's empty row, when any
// of its profiles holds a Redirect through a location. One row of one tenant, so it is a no-op the second time.
const qBlockRootRedirects = `INSERT INTO ctrlz.block_roots (tenant_id)
SELECT $1::uuid
WHERE NOT EXISTS (SELECT 1 FROM ctrlz.block_roots WHERE tenant_id = $1)
  AND (EXISTS (SELECT 1 FROM ctrlz.rules WHERE tenant_id = $1 AND target_kind IN ('location', 'auto', 'random'))
    OR EXISTS (SELECT 1 FROM ctrlz.rule_folders WHERE tenant_id = $1 AND target_kind IN ('location', 'auto', 'random'))
    OR EXISTS (SELECT 1 FROM ctrlz.profile_services WHERE tenant_id = $1 AND target_kind IN ('location', 'auto', 'random'))
    OR EXISTS (SELECT 1 FROM ctrlz.profile_options WHERE tenant_id = $1 AND default_target_kind IN ('location', 'auto', 'random')))
ON CONFLICT DO NOTHING`

// BlockRootForRedirects adds the account's empty block_roots row if it holds a Redirect through a location and has no row yet,
// and reports whether it added one. The worker's job runs it once for each account.
func (t Tx) BlockRootForRedirects() (bool, error) {
	tag, err := t.tx.Exec(t.ctx, qBlockRootRedirects, t.tenant)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}
