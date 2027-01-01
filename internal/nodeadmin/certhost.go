package nodeadmin

import "strings"

// The host whose certificate counts for the panel or the admin service (p4-nodes 3.2 item 6, AUTH 7.2). The admin's cards
// and the certificate issuer of the worker both ask here (p6-ops 5.10 item 4): two copies would let a card say "valid" for a
// host the issuer does not order.

// ServedHost is the host a service answers on while no requested one is applied: the applied host, else the one the process
// was configured with, which the caller passes without a port. "" when neither is known.
func ServedHost(applied, configured string) string {
	if applied != "" {
		return strings.ToLower(applied)
	}
	return strings.ToLower(configured)
}

// ChoiceHost is the host a certificate must cover: the requested host, else ServedHost.
func ChoiceHost(requested, applied, configured string) string {
	if requested != "" {
		return strings.ToLower(requested)
	}
	return ServedHost(applied, configured)
}
