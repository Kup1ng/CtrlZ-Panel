package endpoints

import (
	"encoding/pem"
	"errors"
	"slices"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// zoneTrust is the private zone CA in the form the Linux setup code carries it (p6-ops 9.9): the PEM of the active zone_ca certificate, and the
// other zone it permits during a domain transition. It gives nothing, and no error, for a root the script could not use, because these values
// are extras of the view: a broken or outdated CA row must not take the Resolvers page, a share link or a profile download down.
//
// The script's --trust-ca takes a CA only when it permits exactly the zone of the code and prev_zone, so both come from the one row: a CA that
// does not name the current zone (the hub reissues on its next pass after a domain change) is left out rather than sent to be refused.
func zoneTrust(tx store.Tx, zone string) (caPEM, prevZone string, err error) {
	ca, ok, err := tx.ZoneCA()
	if errors.Is(err, store.ErrAppleTrustRow) {
		return "", "", nil
	}
	if err != nil || !ok {
		return "", "", err
	}
	zones := slices.Clone(ca.Zones)
	slices.Sort(zones)
	zones = slices.Compact(zones)
	i, found := slices.BinarySearch(zones, zone)
	if !found || len(zones) > 2 {
		return "", "", nil
	}
	if len(zones) == 2 {
		prevZone = zones[1-i]
		if !scriptZone(prevZone) {
			return "", "", nil
		}
	}
	// Re-encoded from the parsed certificate, so the text is one clean PEM block whatever the row's text had around it.
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.RootDER})), prevZone, nil
}

// scriptZone is the shape the script accepts for prev_zone: a canonical lower-case name under "dns." with at least three labels (P4 9.4). A code
// with any other value is refused whole, so a row that holds one gives no CA at all.
func scriptZone(z string) bool {
	n, err := names.ParseUser(z)
	return err == nil && n.String() == z && strings.HasPrefix(z, "dns.") && strings.Count(z, ".") >= 2
}
