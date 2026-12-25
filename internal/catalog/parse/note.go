package parse

import (
	"errors"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// Why is the closed reason a content line, or one name of a hosts line, did not become a rule. The importer counts such lines and
// needs no reason; the real data run (17.7) does, because it may not print the line and can act only on why it was skipped.
type Why string

// The reasons. None of them holds a byte of the list.
const (
	WhyOverLong     Why = "over_long"
	WhyIPAddress    Why = "ip_address"
	WhyBadByte      Why = "bad_byte"
	WhyEmptyLabel   Why = "empty_label"
	WhyNumeric      Why = "numeric"
	WhyLabelLength  Why = "label_length"
	WhyNameLength   Why = "name_length"
	WhyNotName      Why = "not_a_name" // the IDNA rules refused it
	WhyShort        Why = "short"
	WhyLocal        Why = "local"
	WhyNoName       Why = "no_name"       // a hosts line with one field
	WhyOtherAddress Why = "other_address" // a hosts line that points somewhere else
	WhyNoBar        Why = "no_bar"        // an adblock rule that starts with no bar, a regular expression among them
	WhyNoCaret      Why = "no_caret"
	WhyWildcard     Why = "wildcard"
	WhyRuleByte     Why = "rule_byte" // a path, a port or another byte no name holds
	WhyModifier     Why = "modifier"
	WhyNeverBlocked Why = "never_blocked"
)

// The reasons a line of the geosite export is not in its shape.
const (
	WhyExportStart Why = "export_start"
	WhyListName    Why = "list_name"
	WhyListPlace   Why = "list_place"
	WhyListTwice   Why = "list_twice"
	WhyListLength  Why = "list_length"
	WhyRuleCount   Why = "rule_count"
	WhyRuleKind    Why = "rule_kind"
	WhyRuleQuote   Why = "rule_quote"
	WhyRuleValue   Why = "rule_value"
	WhyRuleAttr    Why = "rule_attribute"
	WhyNotShape    Why = "shape"
)

// Note is one skipped line, told to Spec.Note.
type Note struct {
	Line int64 // 1-based
	Why  Why
	// Unread is an @@ rule that could not be read, which fails the source (CodeException).
	Unread bool
	// Text is the line without the blanks around it, valid during the call only; nil for a line over source.MaxLine, which is
	// never held. It is upstream content: a caller that prints it masks it first.
	Text []byte
}

// whyNotName says why canonical refused b. It runs names.ParseUser again, so it is called only when somebody listens: a
// hostile list of bad lines must not cost the importer a second parse of each.
func whyNotName(b []byte) Why {
	if len(b) == 0 || len(b) > names.MaxUserInput {
		return WhyNameLength
	}
	_, err := names.ParseUser(string(b))
	switch {
	case errors.Is(err, names.ErrIPLiteral):
		return WhyIPAddress
	case errors.Is(err, names.ErrBadByte):
		return WhyBadByte
	case errors.Is(err, names.ErrEmptyLbl):
		return WhyEmptyLabel
	case errors.Is(err, names.ErrNumeric):
		return WhyNumeric
	case errors.Is(err, names.ErrLabelLen):
		return WhyLabelLength
	case errors.Is(err, names.ErrNameLen), errors.Is(err, names.ErrInputLen):
		return WhyNameLength
	}
	return WhyNotName
}
