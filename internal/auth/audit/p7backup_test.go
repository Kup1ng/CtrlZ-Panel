package audit

import (
	"testing"

	"github.com/google/uuid"
)

// The prints of the recipient hash that an audit row may hold: eight lower-case hex characters, and a longer or upper-case fingerprint is
// cut and lowered, never kept whole (sixteen hex characters can hold sixteen digits, which the digit rule of the closed texts refuses).
func TestRecipientPrintOf(t *testing.T) {
	for in, want := range map[string]RecipientPrint{
		"0123456789abcdef":  "01234567",
		"ABCDEF0123456789":  "abcdef01",
		"deadbeef":          "deadbeef",
		"deadbee":           RecipientPrintNone,
		"":                  RecipientPrintNone,
		"zzzzzzzzzzzzzzzz":  RecipientPrintNone,
		"0123456 89abcdef0": RecipientPrintNone,
	} {
		got := RecipientPrintOf(in)
		if got != want || !got.Valid() {
			t.Errorf("RecipientPrintOf(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []RecipientPrint{"", "0123456", "012345678", "ABCDEF01", "0123456g"} {
		if bad.Valid() {
			t.Errorf("%q is a member", bad)
		}
	}
}

func TestHostNoteEventsWriteTheirRows(t *testing.T) {
	u := uuid.New()
	if got := (UserUnlock{Tenant: u}).Target(); got != "tenant:"+u.String() {
		t.Errorf("target %q", got)
	}
	if got := (BackupRecipients{}).Target(); got != "" {
		t.Errorf("target %q", got)
	}
	b, err := marshalParams(BackupRecipients{Old: "01234567", New: "89abcdef"})
	if err != nil || string(b) != `{"new":"89abcdef","old":"01234567"}` && string(b) != `{"old":"01234567","new":"89abcdef"}` {
		t.Errorf("params %s %v", b, err)
	}
	if _, err := marshalParams(BackupRecipients{Old: "0123456789abcdef", New: "none"}); err == nil {
		t.Error("a sixteen-character print was accepted")
	}
}
