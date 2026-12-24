package updates

import "unicode/utf8"

// Code is a `last_error` code of p6-ops 6.6. An importer answers with one in a Failed Result,
// and the status page, the alerts and `bundles.error_code` store it as it is, so the set is
// closed here and a class cannot invent a code the page has no text for. The values of the
// first four equal fetch.Code, so a fetch function can pass its error's code on unchanged.
type Code string

// The codes of 6.6. The ACME codes of 5.3 belong to the certificate class and are not importer
// codes.
const (
	CodeUnreachable  Code = "unreachable"
	CodeRefused      Code = "refused"
	CodeTooLarge     Code = "too_large"
	CodeSignature    Code = "signature"
	CodeNotFresh     Code = "not_fresh"
	CodeBadFile      Code = "bad_file"
	CodeImportFailed Code = "import_failed"
	CodeHeld         Code = "held"
	CodeNoSpace      Code = "no_space"
	CodeVersionClash Code = "version_conflict"
	CodeKindRefused  Code = "kind_refused"
	CodeFilesMissing Code = "files_missing"
	CodeRootExpired  Code = "root_expired"
	CodeGrantExpired Code = "grant_expired"
	CodeZoneInvalid  Code = "zone_invalid"
	CodeClockWrong   Code = "clock_wrong"
	CodeNodeRefused  Code = "node_refused"
	// CodeTreeMissing is the engine's own word, never an importer's: the bundles directory is not the tree the store names, so no class
	// can import or fetch, and the operator's hand step (create .tree, p6-ops 6.2 item 7) is the way out.
	CodeTreeMissing Code = "tree_missing"
	// CodeNoSource is the engine's own word too: every announced source of the class is switched off, so a run had nothing to ask
	// (p6-ops 6.7). It is no failure and counts none; the class ages from its last good content, and update_stale names it.
	CodeNoSource Code = "no_source"
)

// maxHeldReasonBytes bounds a held reason: it is shown in a status row.
const maxHeldReasonBytes = 64

// Valid says c is one of the codes of 6.6 an importer may answer with.
func (c Code) Valid() bool {
	switch c {
	case CodeUnreachable, CodeRefused, CodeTooLarge, CodeSignature, CodeNotFresh, CodeBadFile,
		CodeImportFailed, CodeHeld, CodeNoSpace, CodeVersionClash, CodeKindRefused,
		CodeFilesMissing, CodeRootExpired, CodeGrantExpired, CodeZoneInvalid, CodeClockWrong,
		CodeNodeRefused, CodeTreeMissing, CodeNoSource:
		return true
	}
	return false
}

// Outcome is which of the four shapes a Result has.
type Outcome uint8

const (
	// OutcomeActivated: the content is the active version now (the Result's Version).
	OutcomeActivated Outcome = iota + 1
	// OutcomeHeld: the content is staged but waits for a person; the class's row links to
	// CAT's approval page and shows the Reason.
	OutcomeHeld
	// OutcomeUnchanged: nothing new, nothing done, and nothing for the engine to record. Content the importer already holds as the
	// active one is Activated, not this: the engine finishes its own rows on that answer and must not on this one.
	OutcomeUnchanged
	// OutcomeFailed: the content was refused or the work failed, and the previous version
	// stays in use. The Code says why.
	OutcomeFailed
)

// String is the name the status page and the logs use. It is a fixed word, never content.
func (o Outcome) String() string {
	switch o {
	case OutcomeActivated:
		return "activated"
	case OutcomeHeld:
		return "held"
	case OutcomeUnchanged:
		return "unchanged"
	case OutcomeFailed:
		return "failed"
	}
	return "unknown"
}

// Result is the answer of an import or a rollback: one of activated{version}, held{reason},
// unchanged and failed{code} (p6-ops 6.4). The fields are private and the constructors are the
// only way to build one, so a Result cannot hold a version and a code at once, and a failed
// Result always has a valid code. The zero Result has no outcome and is refused by Valid.
type Result struct {
	outcome Outcome
	version uint64
	reason  string
	code    Code
}

// Activated is a Result for content that is the active version now. The version is the one the
// kind's rows carry (the catalogue version of CAT, or the manifest version of a geoip publish);
// 0 is not a version.
func Activated(version uint64) Result {
	return Result{outcome: OutcomeActivated, version: version}
}

// Held is a Result for content that waits for an admin. reason is a short fixed word the page
// has a text for (CAT's `licence`, `size`, `base_missing`); it is cut to 64 bytes, so a caller
// that hands over something longer cannot put content in a status row.
func Held(reason string) Result {
	if len(reason) > maxHeldReasonBytes {
		// Cut on a character boundary: a status row is Postgres text and JSON, and half a
		// character is invalid in both.
		cut := maxHeldReasonBytes
		for cut > 0 && !utf8.RuneStart(reason[cut]) {
			cut--
		}
		reason = reason[:cut]
	}
	return Result{outcome: OutcomeHeld, reason: reason}
}

// Unchanged is a Result for a run that had nothing to do.
func Unchanged() Result { return Result{outcome: OutcomeUnchanged} }

// Failed is a Result for a refused file or a failed run. A code that is not in the closed set of
// 6.6 becomes CodeImportFailed, so an importer's mistake shows as a failure and never as a value
// the status page cannot render.
func Failed(code Code) Result {
	if !code.Valid() {
		code = CodeImportFailed
	}
	return Result{outcome: OutcomeFailed, code: code}
}

// Outcome returns which shape r has.
func (r Result) Outcome() Outcome { return r.outcome }

// Version is the active version of an Activated Result, and 0 for the others.
func (r Result) Version() uint64 { return r.version }

// Reason is the reason of a Held Result, and empty for the others.
func (r Result) Reason() string { return r.reason }

// Code is the code of a Failed Result, and empty for the others.
func (r Result) Code() Code { return r.code }

// Valid says r was made by a constructor and, for Activated, holds a version.
func (r Result) Valid() bool {
	switch r.outcome {
	case OutcomeActivated:
		return r.version != 0
	case OutcomeHeld, OutcomeUnchanged, OutcomeFailed:
		return true
	}
	return false
}
