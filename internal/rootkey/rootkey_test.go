package rootkey_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/rootkey"
)

// The anchors must be what ParseAnchors makes of the DS lines IANA publishes for the same keys, so a hand-typed digest or a wrong type
// cannot differ from the file a node reads.
func TestAnchorsAreWhatTheDSLinesParseTo(t *testing.T) {
	var lines []string
	for _, k := range rootkey.KSKs() {
		lines = append(lines, fmt.Sprintf(". IN DS %d %d 2 %s", k.Tag, k.Algorithm, strings.ToUpper(k.Digest)))
	}
	want, err := rootzone.ParseAnchors([]byte(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := rootkey.Anchors()
	if len(got) != len(rootkey.KSKs()) || len(got) != len(want) {
		t.Fatalf("%d anchors, %d keys, %d parsed: a digest that does not decode must not be dropped silently", len(got), len(rootkey.KSKs()), len(want))
	}
	for i := range got {
		if fmt.Sprintf("%+v", got[i]) != fmt.Sprintf("%+v", want[i]) {
			t.Fatalf("anchor %d is %+v, the DS line parses to %+v", i, got[i], want[i])
		}
	}
}

func TestTheCurrentKeyIsThere(t *testing.T) {
	if !rootzone.HasTag(rootkey.Anchors(), rootkey.CurrentTag) || rootkey.CurrentTag != 38696 {
		t.Fatal("the key that signs the root since 2026-10-11 (tag 38696) is not an anchor")
	}
}
