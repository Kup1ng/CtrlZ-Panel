package certcheck

import (
	"strings"
	"time"
)

// ClaimHost is the claim link's name (D82, owner answer 68): verify.<domain>. The panel host is panel.<domain> by the runbook,
// so a leading "panel" label is dropped (panel.example.ir gives verify.example.ir, and the default panel.localhost gives the
// default verify.localhost); any other panel host is kept whole (verify.example.ir for example.ir, verify.cp.example.ir for
// cp.example.ir), which is still a name the operator gives an A record and no AAAA (runbook). A suffix rule over the registry
// (co.ir) is not needed: nothing here guesses where the domain begins.
//
// It lives beside the choice rule because both sides ask it: `ctrlz domain-apply` installs a certificate of the panel kind
// for this host, and the admin has to judge the same host to say that the certificate is out of date.
func ClaimHost(panelHost string) string {
	return "verify." + strings.TrimPrefix(panelHost, "panel.")
}

// VerifyOrigin is the value of CTRLZ_VERIFY_ORIGIN (p4-nodes 10.3): the origins the panel's pages may open a connection to for
// the verify probe, one for each live zone that an active wildcard of rows covers by Choose, comma separated, in the order of
// zones. Without a cover the nodes serve a zone on the zone CA, which no browser trusts, so it has no origin; with none covered
// the value is empty, which the panel reads as "no probe" (FE 15.3).
//
// `ctrlz domain-apply`, which writes the value, and the admin, which asks whether the written one is still right, both call this.
// Two readings of "covered" would keep apply_pending up for good. A row in revocation still covers its zone when no other does,
// which is also what the hub serves it with.
func VerifyOrigin(rows []Row, zones []string, now time.Time, o Options) string {
	var out []string
	for _, z := range zones {
		if _, _, ok := Choose(rows, Wildcard, Scope{Zones: []string{z}}, now, o); ok {
			out = append(out, "https://*.verify."+z)
		}
	}
	return strings.Join(out, ",")
}
