package acme

// The alert kinds the issuer raises (6.6). The key of each is the `params.key` of the one open row of that kind.
const (
	AlertRenewFailed   = "cert_renew_failed"
	AlertExpiring      = "cert_expiring"
	AlertCritical      = "cert_critical"
	AlertRevokePending = "cert_revoke_pending"
	AlertApplyLate     = "cert_apply_late"
	AlertCAAMissing    = "caa_missing"
	AlertWaitingNode   = "acme_waiting_node"
	AlertTermsChanged  = "acme_terms_changed"
)

// keyWildcardPrev is the alert key of a live zone that is not the current one (6.6). The other keys of a name set are the
// kinds of certcheck.
const keyWildcardPrev = "wildcard_prev"
