package audit

// The admin events of `ctrlz upgrade`, `ctrlz rollback` and `ctrlz os upgrade` (p7-admin-ops 10.9 item 9). The host writes them through
// `ctrlz-admin audit-note` with no admin session, so like the notes of the backup and restore commands they carry no admin id. A release
// is named by its dotted decimal name; a row may hold no run of more than nine digits (the rule of every closed text here), and a name of
// at most three parts of three digits cannot spell a phone number. An `os_debs` set has no such name (its manifest version has twelve
// digits), so `os.upgraded` carries only the one fact an operator needs, whether a reboot is wanted.

// ReleaseName is a release as an audit row keeps it: two or three numbers of one to three digits joined by dots (26.12.0).
type ReleaseName string

// ReleaseNameNone stands for a name the host sent that is no release; the row is still written, since that an upgrade ran matters more.
const ReleaseNameNone ReleaseName = "none"

// ParseReleaseName is the one way a text becomes a ReleaseName; anything off the grammar maps to ReleaseNameNone, ok false.
func ParseReleaseName(s string) (ReleaseName, bool) {
	r := ReleaseName(s)
	if releaseGrammar(s) {
		return r, true
	}
	return ReleaseNameNone, false
}

// Valid reports membership: "none" or the grammar above.
func (r ReleaseName) Valid() bool { return r == ReleaseNameNone || releaseGrammar(string(r)) }

func releaseGrammar(s string) bool {
	parts := 1
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			run++
			if run > 3 {
				return false
			}
		case c == '.':
			if run == 0 {
				return false
			}
			parts++
			run = 0
		default:
			return false
		}
	}
	return run > 0 && parts >= 2 && parts <= 3
}

type (
	// ReleaseUpgraded records that `ctrlz upgrade` moved the panel from one release to another and the new one passed its end test, or came
	// back by itself (the second event then follows).
	ReleaseUpgraded struct {
		From ReleaseName `json:"from"`
		To   ReleaseName `json:"to"`
	}
	// ReleaseRolledBack records that a release was put back in use: by `ctrlz rollback`, or by itself after a failed upgrade (Automatic).
	ReleaseRolledBack struct {
		From      ReleaseName `json:"from"`
		To        ReleaseName `json:"to"`
		Automatic bool        `json:"automatic"`
	}
	// OSUpgraded records that `ctrlz os upgrade` installed an os_debs set on the host.
	OSUpgraded struct {
		RebootRequired bool `json:"reboot_required"`
	}
)

func (ReleaseUpgraded) Action() string   { return "release.upgraded" }
func (ReleaseRolledBack) Action() string { return "release.rolled_back" }
func (OSUpgraded) Action() string        { return "os.upgraded" }

func (ReleaseUpgraded) Target() string   { return "" }
func (ReleaseRolledBack) Target() string { return "" }
func (OSUpgraded) Target() string        { return "" }

func (ReleaseUpgraded) adminEvent()   {}
func (ReleaseRolledBack) adminEvent() {}
func (OSUpgraded) adminEvent()        {}
