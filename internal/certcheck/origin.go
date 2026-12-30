package certcheck

import (
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// ClaimHost is the claim link's name (D82, owner answer 68): verify.<domain>. The panel host is panel.<domain> by the runbook,
// so a leading "panel" label is dropped (panel.example.ir gives verify.example.ir, and the default panel.localhost gives the
// default verify.localhost); any other panel host is kept whole (verify.example.ir for example.ir, verify.cp.example.ir for
// cp.example.ir), which is still a name the operator gives an A record and no AAAA (runbook). A panel host that is "panel." and a public
// suffix is kept whole too (panel.ir gives verify.panel.ir): there the domain is the panel host itself, and verify.ir would be a sibling
// that anyone can register, who would then receive the claim links and could get a certificate of that name (J46-trust2-4).
//
// It lives beside the choice rule because both sides ask it: `ctrlz domain-apply` installs a certificate of the panel kind
// for this host, and the admin has to judge the same host to say that the certificate is out of date.
func ClaimHost(panelHost string) string {
	if rest, ok := strings.CutPrefix(panelHost, "panel."); ok && !IsPublicSuffix(rest) {
		return "verify." + rest
	}
	return "verify." + panelHost
}

// IsPublicSuffix says name is one under which anybody can register, by the list built into golang.org/x/net/publicsuffix. A last label the
// list does not know comes back as its own suffix too and is told apart by having no dot: "localhost" is no registry, and the default
// panel.localhost keeps giving verify.localhost.
func IsPublicSuffix(name string) bool {
	suffix, icann := publicsuffix.PublicSuffix(name)
	return suffix == name && (icann || strings.Contains(name, "."))
}

// HostNames are the names the certificate of a web host carries (p6-ops 5.1, 5.11 item 1). A certificate of the panel kind serves two sites, the
// panel's and the claim page's, so one that names the panel host alone leaves every claim link with no public certificate once `ctrlz domain-apply`
// has installed it. The admin's is its own host alone, so that the panel's certificate does not publish the admin's name. It is the one function of
// a set's names: the planner's name sets, the check of an order's names and of what the CA answered, both sighting subjects and the route that queues
// an order all ask here, so no two of them can differ and the open-order index of the database sees one spelling. Empty while the host is unknown,
// and for a kind that is no web host.
func HostNames(kind Kind, host string) []string {
	switch {
	case host == "":
		return nil
	case kind == Panel:
		return []string{host, ClaimHost(host)}
	case kind == Admin:
		return []string{host}
	}
	return nil
}

// CAASubject is what a CAA sighting of a web host was made for (p6-ops 5.6): the names that were asked and the Let's Encrypt account the two records
// name. The worker stores it beside the time and the time counts only while it equals this for the present host and account (Counts), because a
// record seen for other names, or bound to another account, limits nothing about these. Empty when the host or the account is missing.
func CAASubject(kind Kind, host, kidURL string) string {
	names := HostNames(kind, host)
	if names == nil || kidURL == "" {
		return ""
	}
	return strings.Join(append(names, kidURL), " ")
}

// CNAMESubject is what a look at the CNAMEs of a web host was made for (p6-ops 5.11 item 2): the names that were asked and the zone their challenge
// names have to point into. It is not CAASubject's: a CAA record names no zone and stays across a change of it, and a CNAME is looked up also while
// there is no account. Empty when the host is unknown.
func CNAMESubject(kind Kind, host, zone string) string {
	names := HostNames(kind, host)
	if names == nil {
		return ""
	}
	return strings.Join(append(names, zone), " ")
}

// Counts says a sighting stored with madeFor beside it still says something about want, the subject of now: only when the two are the same and name
// something. It is the one rule that voids a sighting, asked by the worker and by the admin at each read, because a host changes in the admin's own
// transaction, ahead of the worker's next look.
func Counts(madeFor, want string) bool { return want != "" && madeFor == want }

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
