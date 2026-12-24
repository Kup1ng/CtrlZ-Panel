package audit

import "github.com/google/uuid"

// The admin events that the host writes through `ctrlz-admin audit-note` for package B6 (p7-admin-ops 5.8, 9.3): a change of the backup
// recipients and the clearing of a locked-out account's throttle keys. They are written by the console on the host with no admin session, so
// like the key events they carry no admin id.

// RecipientPrint is the short form of a backup recipient fingerprint that an audit row keeps: the first eight lower-case hex characters of the
// 64-character recipient hash. The host shows the longer fingerprint of sixteen characters, but a row may hold at most nine digits in all (the
// rule every closed text of this package follows, so that no field can spell a phone number), and sixteen hex characters carry up to sixteen
// digits. Eight characters never carry more than eight, and are enough to tell the old set from the new one; the full hash is in the host's
// catalog. RecipientPrintOf maps a longer fingerprint to its member.
type RecipientPrint string

// RecipientPrintNone stands for a text that is no fingerprint.
const RecipientPrintNone RecipientPrint = "none"

// RecipientPrintOf maps a fingerprint (any length from eight, lower or upper case hex) to its member.
func RecipientPrintOf(s string) RecipientPrint {
	if len(s) < 8 {
		return RecipientPrintNone
	}
	if p := RecipientPrint(lowerHex8(s[:8])); p.Valid() {
		return p
	}
	return RecipientPrintNone
}

func lowerHex8(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'F' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Valid reports membership: "none" or exactly eight lower-case hex characters.
func (p RecipientPrint) Valid() bool {
	return p == RecipientPrintNone || recipientPrintGrammar(string(p))
}

func recipientPrintGrammar(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type (
	// BackupRecipients records that the host's recipients.txt differs from the one the last run saw (9.3): the old and the new set, by print.
	BackupRecipients struct {
		Old RecipientPrint `json:"old"`
		New RecipientPrint `json:"new"`
	}
	// UserUnlock records the start of the host's `unlock-user` of an account (5.8). The clear itself writes the tenant event throttle.cleared;
	// this row is the admin side, so the chain shows that a console user asked for it. It names the account by id and holds no phone.
	UserUnlock struct {
		Tenant uuid.UUID `json:"-"`
	}
)

func (BackupRecipients) Action() string { return "backup.recipients" }
func (UserUnlock) Action() string       { return "user.unlock" }

func (BackupRecipients) Target() string { return "" }
func (e UserUnlock) Target() string     { return idTarget("tenant", e.Tenant) }

func (BackupRecipients) adminEvent() {}
func (UserUnlock) adminEvent()       {}

// The key rotations of the host that have no key domain of the key ring (p7-admin-ops 9.12, 10.6 item 7): the policy key every node
// trusts, the key that signs the backup catalog, and the keys by which the hub is the panel to its nodes. All are written by the console,
// so like the notes above they carry no admin id; the row says that a rotation was begun on the host and when, and the key ids stay on
// the host. They hold no fields: a closed event with nothing to vary cannot carry anything it should not.
type (
	// PolicyKeyRotated is written by `ctrlz rotate policy --cutover` before it changes the key the hub signs with.
	PolicyKeyRotated struct{}
	// BackupSignRotated is written by `ctrlz rotate backup-sign` before it writes the `key` line.
	BackupSignRotated struct{}
	// HubIdentityRotated is written by `ctrlz rotate hub-identity` before it replaces the hub's TLS key, the node CA, the zone CA and
	// the block page root key.
	HubIdentityRotated struct{}
)

func (PolicyKeyRotated) Action() string   { return "key.policy_rotated" }
func (BackupSignRotated) Action() string  { return "key.backup_rotated" }
func (HubIdentityRotated) Action() string { return "key.hub_identity_rotated" }

func (PolicyKeyRotated) Target() string   { return "" }
func (BackupSignRotated) Target() string  { return "" }
func (HubIdentityRotated) Target() string { return "" }

func (PolicyKeyRotated) adminEvent()   {}
func (BackupSignRotated) adminEvent()  {}
func (HubIdentityRotated) adminEvent() {}
