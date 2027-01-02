package parse

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// Catches: a skipped line with no reason or the wrong one, and an unreadable @@ rule not told apart from a dropped one: the real
// data run has only these to repair a list it may not print.
func TestEverySkippedLineIsToldWithItsReason(t *testing.T) {
	for _, c := range []struct {
		format source.Format
		body   string
		want   []string
	}{
		{source.FormatDomains, "ok.example\n192.0.2.1\nintranet\nbad name.example\na..example\n" + strings.Repeat("a", 2000) + "\n",
			[]string{"2 ip_address", "3 short", "4 bad_byte", "5 empty_label", "6 over_long"}},
		{source.FormatHosts, "0.0.0.0 ok.example localhost\n10.0.0.1 x.example\nalone\n", []string{"1 local", "2 other_address", "3 no_name"}},
		{source.FormatAdblockDNS, "||ok.example^\n/re/\n||a.example/path\n||a*.example^\n||a.example\n||b.example^$client=1\n@@||c.example\n@@/re/\n@@||d*.example^\n",
			[]string{"2 no_bar", "3 no_caret", "4 wildcard", "5 no_caret", "6 modifier", "7 no_caret unread", "8 no_bar unread", "9 wildcard unread"}},
	} {
		var got []string
		spec := Spec{Format: c.format, Match: source.MatchSuffix, MaxBytes: 1 << 16, MaxEntries: 100, Note: func(n Note) {
			s := fmt.Sprintf("%d %s", n.Line, n.Why)
			if n.Unread {
				s += " unread"
			}
			got = append(got, s)
		}}
		// The adblock body fails for its exceptions, after every line was read.
		if _, err := Parse(context.Background(), strings.NewReader(c.body), spec, func(*Entry) error { return nil }); err != nil && CodeOf(err) != CodeException {
			t.Fatal(err)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.format, got, c.want)
		}
	}
}
