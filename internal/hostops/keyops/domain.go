// Package keyops is what the panel host does with the key encryption keys of AUTH 8: it says where each domain stands
// (`ctrlz keys status`), gives up a lost key (`ctrlz keys declare-lost`) and rotates one (`ctrlz rekey`), p7-admin-ops 10.10.9.
//
// The package decides and orders; it starts no program of its own. Everything it reads or changes on the host is one method of
// World, so a test can stop a run after any change and run it again. Host is the real World.
//
// It never prints a key and never opens a stored value: it reads key numbers from the key files and from the headers of the
// stored values, and counts. The values themselves are opened by the containers that hold the keys (rekey, declare-lost).
package keyops

import (
	"errors"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// Rewrap says who re-encrypts the stored values of a domain under a new key.
type Rewrap int

const (
	// RewrapNone: nothing is stored that a rotation re-encrypts. The values expire, live in browsers, or (doh_token) have no tool.
	RewrapNone Rewrap = iota
	// RewrapAdmin is `ctrlz-admin rekey DOMAIN` in the admin container.
	RewrapAdmin
	// RewrapKeytool is `ctrlz rekey user_totp` in the one-shot tools container, the only place the key tool's database role meets the key.
	RewrapKeytool
)

// Lost says how a lost key of a domain is given up.
type Lost int

const (
	// LostNote records the loss in the audit chain and changes nothing else: nothing stored under the domain can be repaired by a tool.
	LostNote Lost = iota + 1
	// LostKeytool clears the second factor of the users whose seed does not open (user_totp).
	LostKeytool
	// LostAdmin proves what does not open and discards the stranded pending credentials (sms_cred).
	LostAdmin
	// LostRefused: the domain has its own way back and no declaration (admin_totp, cert_wrap).
	LostRefused
)

// Profile is what a key command has to know about one domain.
type Profile struct {
	Domain string
	// Services are the long-running containers that read the domain's key, in the order they are recreated. A test holds the
	// list to the secrets of docker-compose.yml.
	//
	// The order is one rule: a service that opens or verifies what another one seals or signs comes first. A recreated
	// service uses the new number at once, and a reader that was not recreated does not have it: it ends a queued code for
	// good (AUTH 10, a delivery_ct the worker cannot open) or refuses a link. A reader that goes first still reads what the
	// old writer makes, since a rotation only adds a line.
	Services []string
	Rewrap   Rewrap
	Lost     Lost
	// Stored is true when rows of the database name a key number of this domain (a sealed column, or the claim links of auth_mac).
	Stored bool
	// Wait is how long values that no table counts (tags on cookies, sessions, links, codes) stay in use under a key after the
	// next one took over; the old line must stay that long. Zero when every value is a row.
	Wait time.Duration
}

// ErrReserved is the refusal for cert_wrap, which is defined and mounted nowhere (AUTH 8.1).
var ErrReserved = errors.New("this key domain is reserved: nothing reads it yet")

// ProfileOf is the profile of a domain. It is a switch and not a table so that no package-level state exists to be changed.
func ProfileOf(domain string) (Profile, bool) {
	p := Profile{Domain: domain, Wait: waitOf(domain)}
	switch domain {
	case keyring.DomainUserTOTP:
		p.Services, p.Rewrap, p.Lost, p.Stored = []string{"api"}, RewrapKeytool, LostKeytool, true
	case keyring.DomainAdminTOTP:
		p.Services, p.Rewrap, p.Lost, p.Stored = []string{"admin"}, RewrapAdmin, LostRefused, true
	case keyring.DomainSMSCred:
		// The admin seals what the worker sends.
		p.Services, p.Rewrap, p.Lost, p.Stored = []string{"worker", "admin"}, RewrapAdmin, LostAdmin, true
	case keyring.DomainOTPDelivery:
		// The api seals the codes and the worker opens them.
		p.Services, p.Lost, p.Stored = []string{"worker", "api"}, LostNote, true
	case keyring.DomainAuthMAC:
		p.Services, p.Lost, p.Stored = []string{"api"}, LostNote, true
	case keyring.DomainAdminMAC:
		p.Services, p.Lost = []string{"admin"}, LostNote
	case keyring.DomainInviteSign:
		// The admin signs and the api verifies (AUTH 8.4).
		p.Services, p.Lost = []string{"api", "admin"}, LostNote
	case keyring.DomainDOHToken:
		p.Services, p.Lost, p.Stored = []string{"api"}, LostNote, true
	case keyring.DomainCertWrap:
		p.Lost = LostRefused
	default:
		return Profile{}, false
	}
	return p, true
}

// waitOf is the longest life of a use of the domain that no row counts. The claim link is left out: it has no expiry and is
// counted by the rows of endpoints.claim_link_key, which hold the line for as long as a link is under it.
func waitOf(domain string) time.Duration {
	var d time.Duration
	for _, u := range keyring.UsesOf(domain) {
		if u.Label == keyring.LabelClaimLink {
			continue
		}
		d = max(d, u.Life)
	}
	return d
}

// HasPublic reports whether the domain has a public key file beside its key file.
func (p Profile) HasPublic() bool { return slices.Contains(keyring.PublicDomains(), p.Domain) }
