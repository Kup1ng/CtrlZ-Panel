package updates_test

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"unicode/utf8"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A fake importer and publisher are the shape CAT's tests will have: they must satisfy the
// interfaces, so a change to either breaks here before it breaks CAT.
type fakeImporter struct{}

func (fakeImporter) Kind() updates.Kind { return signv1.Kind_KIND_GEOIP }
func (fakeImporter) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	return updates.Activated(7), nil
}
func (fakeImporter) Rollback(context.Context) (updates.Result, error) {
	return updates.Unchanged(), nil
}

var (
	_ updates.Importer  = fakeImporter{}
	_ updates.Publisher = updates.PublishFunc(nil)
	// CAT writes its fetch functions to this shape and registers them with it (p6-ops 6.4).
	_ updates.FetchFunc = func(context.Context, fetch.Getter, string) error { return nil }
)

func TestResultShapes(t *testing.T) {
	a := updates.Activated(20261203)
	if a.Outcome() != updates.OutcomeActivated || a.Version() != 20261203 || a.Reason() != "" || a.Code() != "" || !a.Valid() {
		t.Fatalf("activated: %+v", a)
	}
	h := updates.Held("licence")
	if h.Outcome() != updates.OutcomeHeld || h.Reason() != "licence" || h.Version() != 0 || h.Code() != "" || !h.Valid() {
		t.Fatalf("held: %+v", h)
	}
	u := updates.Unchanged()
	if u.Outcome() != updates.OutcomeUnchanged || !u.Valid() {
		t.Fatalf("unchanged: %+v", u)
	}
	f := updates.Failed(updates.CodeBadFile)
	if f.Outcome() != updates.OutcomeFailed || f.Code() != updates.CodeBadFile || f.Version() != 0 || !f.Valid() {
		t.Fatalf("failed: %+v", f)
	}
}

func TestZeroAndInvalidResults(t *testing.T) {
	var zero updates.Result
	if zero.Valid() || zero.Outcome().String() != "unknown" {
		t.Fatal("the zero Result must be invalid")
	}
	if updates.Activated(0).Valid() {
		t.Fatal("version 0 is not a version")
	}
	// A code outside 6.6 must not reach the status page.
	if got := updates.Failed("made_up").Code(); got != updates.CodeImportFailed {
		t.Fatalf("unknown code became %q", got)
	}
	if got := updates.Failed("").Code(); got != updates.CodeImportFailed {
		t.Fatalf("empty code became %q", got)
	}
}

// A cut inside a multi-byte character must back up to its start, or the status row holds invalid
// UTF-8 (O3A-r1-2, O3A-r1-8).
func TestHeldReasonIsCutOnACharacterBoundary(t *testing.T) {
	// 63 ASCII bytes and then two-byte characters: byte 64 is the second half of one.
	in := strings.Repeat("x", 63) + strings.Repeat("\u00e9", 5)
	got := updates.Held(in).Reason()
	if !utf8.ValidString(got) || len(got) > 64 || !strings.HasPrefix(in, got) {
		t.Fatalf("reason %q (%d bytes)", got, len(got))
	}
	if len(got) != 63 {
		t.Fatalf("expected the cut at the last whole character, got %d bytes", len(got))
	}
	// Persian text, three or four bytes a character in places, stays valid wherever it is cut.
	for n := 60; n < 70; n++ {
		r := updates.Held(strings.Repeat("x", n) + "\u0645\u062c\u0648\u0632\U0001F512\U0001F512").Reason()
		if !utf8.ValidString(r) || len(r) > 64 {
			t.Fatalf("n=%d: %q", n, r)
		}
	}
}

func TestHeldReasonIsBounded(t *testing.T) {
	if got := updates.Held(strings.Repeat("x", 500)).Reason(); len(got) != 64 {
		t.Fatalf("reason length %d", len(got))
	}
}

func TestOrigin(t *testing.T) {
	for _, o := range []updates.Origin{updates.OriginOnline, updates.OriginUpload, updates.OriginCLI, updates.OriginMirror} {
		if !o.Valid() {
			t.Errorf("%q must be valid", o)
		}
	}
	if updates.Origin("").Valid() || updates.Origin("built").Valid() {
		t.Error("an unknown origin must be invalid")
	}
}

// The fetch codes are stored as importer codes without translation (result.go says so).
func TestFetchCodesAreImporterCodes(t *testing.T) {
	for _, c := range []fetch.Code{fetch.CodeUnreachable, fetch.CodeRefused, fetch.CodeTooLarge, fetch.CodeClockWrong} {
		if !updates.Code(c).Valid() {
			t.Errorf("fetch code %q is not an updates code", c)
		}
	}
}
