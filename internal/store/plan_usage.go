package store

// What the tenant reads on its Plan and usage section (p7-admin-ops 7.4, T-564): the plan's name and description, the limit in force with
// whether it is the account's own, and what is used. Both statements run under the tenant's own row level security; no id of the request
// is in them but the tenant of the transaction.

// AccountPlanFacts is the plan and the limits as the tenant sees them.
type AccountPlanFacts struct {
	Name        string
	Description string
	Limits      Limits
	// Custom says for each limit whether the tenant has a value of its own (an override in tenant_entitlements).
	Custom LimitCustom
}

// LimitCustom is one flag per limit.
type LimitCustom struct {
	MaxProfiles, MaxEndpoints, MaxClientsPerEndpoint, MaxAuthorizedIPs, MaxAPITokens, MaxRulesPerRequest bool
	MaxRulesPerProfile, MaxWildcardsPerProfile, MaxRealtimeSessions, MaxPublishesPerHour, MaxIPClaims    bool
	MaxLogRowsPerDay                                                                                     bool
}

// qAccountPlan reads the plan and the effective limits through ctrlz_fn.tenant_plan(), the one way the tenant role reads a plan, and the
// tenant's own row of overrides for the flags. It compares nothing: the numbers are shown beside what is used.
const qAccountPlan = `SELECT lim.name, lim.description, lim.max_profiles, lim.max_endpoints, lim.max_clients_per_endpoint, lim.max_authorized_ips,
  lim.max_api_tokens, lim.max_rules_per_request, lim.max_rules_per_profile, lim.max_wildcards_per_profile, lim.max_realtime_sessions,
  lim.max_publishes_per_hour, lim.max_ip_claims, lim.max_log_rows_per_day,
  te.max_profiles IS NOT NULL, te.max_endpoints IS NOT NULL, te.max_clients_per_endpoint IS NOT NULL, te.max_authorized_ips IS NOT NULL,
  te.max_api_tokens IS NOT NULL, te.max_rules_per_request IS NOT NULL, te.max_rules_per_profile IS NOT NULL,
  te.max_wildcards_per_profile IS NOT NULL, te.max_realtime_sessions IS NOT NULL, te.max_publishes_per_hour IS NOT NULL,
  te.max_ip_claims IS NOT NULL, te.max_log_rows_per_day IS NOT NULL
FROM ctrlz_fn.tenant_plan() lim
LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = $1`

// AccountPlan reads the tenant's plan and limits. found is false when the tenant has no plan row (it cannot happen for a live account).
func (t Tx) AccountPlan() (AccountPlanFacts, bool, error) {
	var f AccountPlanFacts
	c := &f.Custom
	dest := append([]any{&f.Name, &f.Description}, limitDests(&f.Limits)...)
	dest = append(dest, &c.MaxProfiles, &c.MaxEndpoints, &c.MaxClientsPerEndpoint, &c.MaxAuthorizedIPs, &c.MaxAPITokens, &c.MaxRulesPerRequest,
		&c.MaxRulesPerProfile, &c.MaxWildcardsPerProfile, &c.MaxRealtimeSessions, &c.MaxPublishesPerHour, &c.MaxIPClaims, &c.MaxLogRowsPerDay)
	err := t.tx.QueryRow(t.ctx, qAccountPlan, t.tenant).Scan(dest...)
	ok, err := notFound(err)
	return f, ok, sanitize(err)
}

// UsageRow is what is used of one limit. Per names the parent that holds the most, for a limit that holds per parent.
type UsageRow struct {
	Key  string
	Used int
	Per  string
}

// qAccountUsage counts what each limit counts, in the same terms as the statement that enforces it (the token cap counts every row of the
// tenant, the claim cap every claim that is not released, the address cap the manual addresses, the client cap the manual clients of one
// Endpoint, the rule caps the rules of one profile and its wildcards). A used number that differs from what the cap compares would say
// "above your limit" for an account that is allowed to add, or the reverse.
//
// The limit names appear as labels of the rows, so it is a LimitStatement (internal/caps/compare.go): it compares nothing.
const qAccountUsage = `SELECT 'max_profiles', count(*)::int, '' FROM ctrlz.profiles p WHERE p.tenant_id = $1
UNION ALL
SELECT 'max_endpoints', count(*)::int, '' FROM ctrlz.endpoints e WHERE e.tenant_id = $1
UNION ALL
SELECT 'max_ip_claims', count(*)::int, '' FROM ctrlz.ip_claims c WHERE c.tenant_id = $1 AND c.state <> 'released'
UNION ALL
SELECT 'max_authorized_ips', count(*)::int, '' FROM ctrlz.authorized_ips a WHERE a.tenant_id = $1 AND a.source = 'manual'
UNION ALL
SELECT 'max_api_tokens', count(*)::int, '' FROM ctrlz.api_tokens k WHERE k.tenant_id = $1
UNION ALL
(SELECT 'max_clients_per_endpoint', count(*)::int, e.name FROM ctrlz.clients c
   JOIN ctrlz.endpoints e ON e.tenant_id = c.tenant_id AND e.id = c.endpoint_id
  WHERE c.tenant_id = $1 AND c.source = 'manual'
  GROUP BY e.tenant_id, e.id, e.name ORDER BY count(*) DESC, e.id LIMIT 1)
UNION ALL
(SELECT 'max_rules_per_profile', count(*)::int, p.name FROM ctrlz.rules r
   JOIN ctrlz.profiles p ON p.tenant_id = r.tenant_id AND p.id = r.profile_id
  WHERE r.tenant_id = $1
  GROUP BY p.tenant_id, p.id, p.name ORDER BY count(*) DESC, p.id LIMIT 1)
UNION ALL
(SELECT 'max_wildcards_per_profile', count(*)::int, p.name FROM ctrlz.rules r
   JOIN ctrlz.profiles p ON p.tenant_id = r.tenant_id AND p.id = r.profile_id
  WHERE r.tenant_id = $1 AND r.match_kind IN ('subdomains', 'glob')
  GROUP BY p.tenant_id, p.id, p.name ORDER BY count(*) DESC, p.id LIMIT 1)`

// AccountUsage counts what the tenant uses of each limit that has a count. A limit with no row (no Endpoint holds a client yet) is used 0
// and has no parent, and the caller reads that as zero. max_realtime_sessions is the process's streams and is the caller's; max_rules_per_request
// has no count; max_publishes_per_hour has none yet because nothing enforces it.
func (t Tx) AccountUsage() (map[string]UsageRow, error) {
	rows, err := t.tx.Query(t.ctx, qAccountUsage, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[string]UsageRow{}
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.Key, &r.Used, &r.Per); err != nil {
			return nil, sanitize(err)
		}
		out[r.Key] = r
	}
	return out, sanitize(rows.Err())
}
