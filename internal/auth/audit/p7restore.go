package audit

import (
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// The admin events of the restore commands of the host (p7-admin-ops 9.7, 9.9, 9.12): the restore of everything, the restore of one tenant
// and the settling of a phone number that a restore left open. They are written by the console on the host through `ctrlz-admin audit-note`,
// with no admin session, so the admin id is nil, like the notes of package B6. A row holds ids, numbers and closed words: the REASON of a flag
// is one word of a closed list (an audit row is kept for good and may hold no free text, AUTH 13.3), a time is whole seconds, and a hash is
// the first eight hex characters of it, the way a recipient print is.

// RestoreReason is the REASON of a restore flag (9.7): `mistake` or `compromise`, or a value of 3 item 4 (AdminReason).
type RestoreReason string

// The reasons. RestoreReasonNone stands for a flag that was not given.
const (
	RestoreReasonNone       RestoreReason = "none"
	RestoreReasonMistake    RestoreReason = "mistake"
	RestoreReasonCompromise RestoreReason = "compromise"
	// The values of 3 item 4 (AdminReason). They are written out so that Valid is one switch over constants, which the closed-Valid lint can judge;
	// a test holds this list to AdminReason's.
	RestoreReasonUserRequest RestoreReason = RestoreReason(ReasonUserRequest)
	RestoreReasonSupport     RestoreReason = RestoreReason(ReasonSupport)
	RestoreReasonAbuse       RestoreReason = RestoreReason(ReasonAbuse)
	RestoreReasonPayment     RestoreReason = RestoreReason(ReasonPayment)
	RestoreReasonSecurity    RestoreReason = RestoreReason(ReasonSecurity)
	RestoreReasonLegal       RestoreReason = RestoreReason(ReasonLegal)
	RestoreReasonTest        RestoreReason = RestoreReason(ReasonTest)
	RestoreReasonOther       RestoreReason = RestoreReason(ReasonOther)
)

// ParseRestoreReason is the one way a text becomes a RestoreReason; ok is false for anything off the list, "none" included, since a flag
// that is given has a reason.
func ParseRestoreReason(s string) (RestoreReason, bool) {
	r := RestoreReason(s)
	return r, r != RestoreReasonNone && r.Valid()
}

// Valid reports membership.
func (r RestoreReason) Valid() bool {
	switch r {
	case RestoreReasonNone, RestoreReasonMistake, RestoreReasonCompromise,
		RestoreReasonUserRequest, RestoreReasonSupport, RestoreReasonAbuse, RestoreReasonPayment, RestoreReasonSecurity, RestoreReasonLegal, RestoreReasonTest, RestoreReasonOther:
		return true
	}
	return false
}

// RestoreScope is what a tenant restore was asked for (9.9): the whole tenant, or the part `--only` named.
type RestoreScope string

// The scopes. `erasure` is a tenant that had asked for its account to be erased and gets it back (`--undo-erasure`).
const (
	RestoreScopeWhole    RestoreScope = "whole"
	RestoreScopeProfile  RestoreScope = "profile"
	RestoreScopeRules    RestoreScope = "rules"
	RestoreScopeEndpoint RestoreScope = "endpoint"
	RestoreScopeErasure  RestoreScope = "erasure"
)

// ParseRestoreScope is the one way a text becomes a RestoreScope; ok is false for anything that is not a member.
func ParseRestoreScope(s string) (RestoreScope, bool) {
	r := RestoreScope(s)
	return r, r.Valid()
}

// Valid reports membership.
func (s RestoreScope) Valid() bool {
	switch s {
	case RestoreScopeWhole, RestoreScopeProfile, RestoreScopeRules, RestoreScopeEndpoint, RestoreScopeErasure:
		return true
	}
	return false
}

// HashPrint is the first eight lower-case hex characters of a hash, or "none": enough to tell one head from another, and no more than eight
// digits can ever be in it (the rule every closed text of this package follows). The full hash is in the host's catalog.
type HashPrint string

// HashPrintNone stands for no hash.
const HashPrintNone HashPrint = "none"

// HashPrintOf maps a hex hash of any length from eight to its print.
func HashPrintOf(s string) HashPrint { return HashPrint(RecipientPrintOf(s)) }

// Valid reports membership.
func (p HashPrint) Valid() bool { return p == HashPrintNone || recipientPrintGrammar(string(p)) }

// PhoneChoice is how a restored account's phone number was settled (9.7): the number the account has was kept, or one of the numbers that
// the restore had kept aside was put in its place.
type PhoneChoice string

// The choices.
const (
	PhoneKept    PhoneChoice = "kept"
	PhoneChanged PhoneChoice = "changed"
)

// ParsePhoneChoice is the one way a text becomes a PhoneChoice; ok is false for anything that is not a member.
func ParsePhoneChoice(s string) (PhoneChoice, bool) {
	r := PhoneChoice(s)
	return r, r.Valid()
}

// Valid reports membership.
func (c PhoneChoice) Valid() bool { return c == PhoneKept || c == PhoneChanged }

type (
	// TenantRestore records `ctrlz restore tenant` (9.9): which part was asked for, how many rows were inserted and how many another row's
	// unique value or a missing parent refused, and the reason of `--undo-erasure` (none without it). It is written before the copy, with
	// the numbers of the dry run that the copy then has to match, so a copy without its row cannot commit.
	TenantRestore struct {
		Tenant   uuid.UUID      `json:"-"`
		Only     []RestoreScope `json:"only"`
		OnlyIDs  []uuid.UUID    `json:"only_ids"`
		Inserted int            `json:"inserted"`
		Refused  int            `json:"refused"`
		Reason   RestoreReason  `json:"reason"`
	}
	// SystemRestore records `ctrlz restore full` (9.7 Audit): the values of the `restore` line of the catalog, signed first. The point is
	// whole seconds since 1970 (0 for the end of the WAL), a flag holds its reason or "none", the fork point of the new timeline is the
	// two halves of its LSN, and the catalog head above the chain that the replay left is named by its id and a print of its hash.
	SystemRestore struct {
		To          int64         `json:"to"`
		StaleFacts  RestoreReason `json:"stale_facts"`
		ClosingOnly RestoreReason `json:"closing_only"`
		Undelete    RestoreReason `json:"undelete"`
		ClickHouse  bool          `json:"clickhouse"`
		Timeline    int           `json:"timeline"`
		Parent      int           `json:"parent"`
		ForkLSNHi   int64         `json:"fork_lsn_hi"`
		ForkLSNLo   int64         `json:"fork_lsn_lo"`
		StoppedAt   int64         `json:"stopped_at"`
		PromotedAt  int64         `json:"promoted_at"`
		HeadID      int64         `json:"head_id"`
		CutHeadID   int64         `json:"cut_head_id"`
		CutHead     HashPrint     `json:"cut_head"`
		// Secrets is true when files of a `secrets` object were put in place (`--secrets`, or a new server) and KeyLines is the number of kek_<domain>
		// lines that step 8 put back (9.13 item 17).
		Secrets  bool `json:"secrets"`
		KeyLines int  `json:"key_lines"`
		// SkipClickHouse is true when `--skip-clickhouse` ended step 9 without the set (or with part of it, when the swap had begun): the row says analytics was
		// not restored whole, which `clickhouse: false` alone does not (R3-7).
		SkipClickHouse bool `json:"skip_clickhouse"`
	}
	// UserPhoneSettled records `sudo ctrlz restore phone TENANT` (9.7): the account's number was kept, or another that the restore had kept
	// aside was set. The number itself is in no row.
	UserPhoneSettled struct {
		Tenant uuid.UUID   `json:"-"`
		Choice PhoneChoice `json:"choice"`
	}
)

func (TenantRestore) Action() string    { return "tenant.restore" }
func (SystemRestore) Action() string    { return "system.restore" }
func (UserPhoneSettled) Action() string { return "user.phone_settled" }

func (e TenantRestore) Target() string    { return idTarget("tenant", e.Tenant) }
func (SystemRestore) Target() string      { return "" }
func (e UserPhoneSettled) Target() string { return idTarget("tenant", e.Tenant) }

func (TenantRestore) adminEvent()    {}
func (SystemRestore) adminEvent()    {}
func (UserPhoneSettled) adminEvent() {}

// ForkLSNOf splits a PostgreSQL LSN written `HI/LO` (two hexadecimal numbers) into its halves; ok is false for any other text. The `restore`
// line keeps the text, and the audit row, which may hold numbers and closed words only, keeps the halves.
func ForkLSNOf(s string) (hi, lo int64, ok bool) {
	h, l, found := strings.Cut(s, "/")
	if !found || h == "" || l == "" || len(h) > 8 || len(l) > 8 {
		return 0, 0, false
	}
	a, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	b, err := strconv.ParseUint(l, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	return int64(a), int64(b), true
}
