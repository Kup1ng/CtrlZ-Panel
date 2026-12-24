package parse

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

func adblockSpec() Spec {
	return Spec{Format: source.FormatAdblockDNS, Match: source.MatchSuffix, MaxBytes: 1 << 24}
}

// gone parses the list with and without the allow rule and returns what the rule took out, sorted.
func gone(t *testing.T, list []string, rule string) []string {
	t.Helper()
	before, _, err := run(t, strings.Join(list, "\n")+"\n", adblockSpec())
	if err != nil {
		t.Fatal(err)
	}
	after, st, err := run(t, strings.Join(list, "\n")+"\n"+rule+"\n", adblockSpec())
	if err != nil || st.UnreadExceptions != 0 || st.Exceptions != 1 {
		t.Fatalf("%s: %v, %+v", rule, err, st)
	}
	out := []string{}
	for _, n := range before {
		if !slices.Contains(after, n) {
			out = append(out, n)
		}
	}
	return out
}

// An allow rule with a `*` or with no bar takes out of the list exactly the one-name entries it matches. Catches: a `*` that stops
// at a dot, an anchor that is ignored, an end that is not held to the end of the name, parts that are looked for in any order or
// over each other.
func TestAllowPatternMatchesExactEntries(t *testing.T) {
	names := []string{
		"ads1.cdn.example.com", "ads.x.y.cdn.example.com", "x.ads2.cdn.example.com", "myads.cdn.example.com", "cdn.example.com",
		"ads1.cdn.example.com.evil.net", "keep.example.net",
	}
	var list []string
	for _, n := range names {
		list = append(list, "|"+n+"^")
	}
	for rule, want := range map[string][]string{
		"@@||ads*.cdn.example.com^|":    {"=ads.x.y.cdn.example.com", "=ads1.cdn.example.com", "=x.ads2.cdn.example.com"},
		"@@|ads*.cdn.example.com^":      {"=ads.x.y.cdn.example.com", "=ads1.cdn.example.com"},
		"@@ads*.cdn.example.com^|":      {"=ads.x.y.cdn.example.com", "=ads1.cdn.example.com", "=myads.cdn.example.com", "=x.ads2.cdn.example.com"},
		"@@s.cdn.example.com^|":         {"=myads.cdn.example.com"},
		"@@*.cdn.example.com|":          {"=ads.x.y.cdn.example.com", "=ads1.cdn.example.com", "=myads.cdn.example.com", "=x.ads2.cdn.example.com"},
		"@@||a*.x.*.example.com^":       {"=ads.x.y.cdn.example.com"},
		"@@||y*.x*.cdn.example.com^":    {},
		"@@||ads1.cdn*cdn.example.com^": {},
		"@@||ADS1.*.Example.COM^":       {"=ads1.cdn.example.com"},
		"@@||ds*.cdn.example.com^":      {},
		"@@||x.ads*.cdn.example.com^|":  {"=x.ads2.cdn.example.com"},
		"@@||ads1.*.evil.net^":          {"=ads1.cdn.example.com.evil.net"},
	} {
		if got := gone(t, list, rule); !slices.Equal(got, want) {
			t.Errorf("%s took %v, want %v", rule, got, want)
		}
	}
}

// A suffix entry that the rule's end lies at or under goes whole, for the list cannot say "all of it but that"; one below the end
// goes only when the rule matches its own name. Catches: a suffix entry at or above the end that stays (the panel would block what
// upstream lets through), an entry below the end taken although the rule does not match it, one the rule matches kept, and a test
// of the ends that does not stop at a label (xcdn taken for cdn).
func TestAllowPatternTakesTheSuffixEntriesItReachesUnder(t *testing.T) {
	list := []string{
		"||example.com^", "||cdn.example.com^", "||a.b.cdn.example.com^", "||xcdn.example.com^", "||ads-cdn.example.com^",
		"||cdn.example.org^", "|a-cdn.example.com^", "|cdn.example.com^", "||ads1.cdn.example.com^", "||x.ads2.cdn.example.com^",
		"||myads.cdn.example.com^",
	}
	// The list's own duplicate of cdn.example.com as an exact entry is asked as a name, which the rule does not match.
	got := gone(t, list, "@@||ads*.cdn.example.com^")
	if want := []string{"ads1.cdn.example.com", "cdn.example.com", "example.com", "x.ads2.cdn.example.com"}; !slices.Equal(got, want) {
		t.Errorf("star: took %v, want %v", got, want)
	}
	got = gone(t, list, "@@-cdn.example.com^|")
	if want := []string{"=a-cdn.example.com", "ads-cdn.example.com", "example.com"}; !slices.Equal(got, want) {
		t.Errorf("no bar: took %v, want %v", got, want)
	}
	// An end with no leading dot that is the entry's own name: the rule does not match that name (no "cdn" before the end) but
	// lets cdn.static.example.com through, so the entry goes. Catches: only an end strictly under the name counted.
	got = gone(t, []string{"||static.example.com^", "||img.static.example.com^", "|static.example.com^"}, "@@||cdn*static.example.com^")
	if want := []string{"static.example.com"}; !slices.Equal(got, want) {
		t.Errorf("end is the name: took %v, want %v", got, want)
	}
}

// A wildcard allow rule unblocks no tree of names it does not name: only the entries it matches and the end's own domain and above
// go. Catches: every entry under the end taken, so that one rule for a few names unblocks every listed host of a whole domain.
func TestAllowPatternLeavesTheUnmatchedNamesUnderItsEnd(t *testing.T) {
	list := []string{
		"||adservice.google.com^", "||ads.google.com^", "||ssl-a1.google.com^", "||google.com^", "||ad.doubleclick.net^",
		"|adservice.google.com^",
	}
	got := gone(t, list, "@@||ssl-a*.google.com^")
	if want := []string{"google.com", "ssl-a1.google.com"}; !slices.Equal(got, want) {
		t.Errorf("google: took %v, want %v", got, want)
	}
	got = gone(t, list, "@@||ssl*.doubleclick.net^")
	if len(got) != 0 {
		t.Errorf("doubleclick: took %v, want nothing", got)
	}
}

// What the wildcard rules take is counted apart from what named allow rules take. Catches: no count, or a count that takes in the
// entries of named exceptions, or that counts an entry both ways.
func TestAllowPatternRemovalsAreCounted(t *testing.T) {
	list := "||cdn.example.com^\n|ads1.cdn.example.com^\n||named.example.net^\n||ads2.named.example.net^\n||keep.example.org^\n" +
		"@@||ads*.cdn.example.com^\n@@||named.example.net^\n@@||ads*.named.example.net^\n"
	got, st, err := run(t, list, adblockSpec())
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"keep.example.org"})
	if st.PatternRemoved != 2 || st.Drops[DropException] != 4 {
		t.Errorf("by pattern %d, by allow rules %d, want 2 and 4", st.PatternRemoved, st.Drops[DropException])
	}
}

// A pattern whose end fixes no more than a public suffix is not applied: it would take out every suffix entry under that suffix.
// It is counted as an allow rule that could not be read, which a list this long bears once. The last rules fix a domain of their
// own under such a suffix and are applied. Catches: a guard that asks only for a dot inside the end (.co.uk passes it), one that
// reads only the ICANN part of the suffix list, one that takes the piece of a label before the end's first dot for a whole label,
// and one so strict that a domain under a two-label suffix is refused.
func TestAllowPatternNoBroaderThanAPublicSuffix(t *testing.T) {
	watched := []string{"example.co.uk", "other.co.uk", "other.com.br", "banners.com", "tenant.cloudfront.net"}
	var sb strings.Builder
	for _, n := range watched {
		sb.WriteString("||" + n + "^\n")
	}
	// Enough lines for one unread allow rule (linesPerUnread).
	for i := range linesPerUnread {
		fmt.Fprintf(&sb, "||b%d.example.org^\n", i)
	}
	list := sb.String()
	for rule, gone := range map[string][]string{
		"@@||ads*.com^":                 nil,
		"@@||ads*.co.uk^":               nil,
		"@@||tracking*.com.br^":         nil,
		"@@||ads*.cloudfront.net^":      nil,
		"@@||ban*s.com^":                nil,
		"@@s.co.uk^|":                   nil,
		"@@*.co.uk^|":                   nil,
		"@@||ads*.example.co.uk^":       {"example.co.uk"},
		"@@||a*.tenant.cloudfront.net^": {"tenant.cloudfront.net"},
	} {
		got, st, err := run(t, list+rule+"\n", adblockSpec())
		if err != nil {
			t.Errorf("%s: %v", rule, err)
			continue
		}
		unread := int64(0)
		if gone == nil {
			unread = 1
		}
		if st.UnreadExceptions != unread {
			t.Errorf("%s: %d unread, want %d", rule, st.UnreadExceptions, unread)
		}
		for _, n := range watched {
			if slices.Contains(got, n) == slices.Contains(gone, n) {
				t.Errorf("%s: %s kept = %v", rule, n, slices.Contains(got, n))
			}
		}
	}
}

// A rule marked important is overridden only by an important allow rule, and $badfilter switches off the allow rule it names and
// no other. Catches: a pattern that overrides an important rule, a badfilter that misses or hits the wrong pattern.
func TestAllowPatternImportantAndBadfilter(t *testing.T) {
	for _, c := range []struct {
		in   string
		kept bool
	}{
		{"||ads1.a.example^$important\n@@||ads*.a.example^\n", true},
		{"||ads1.a.example^$important\n@@||ads*.a.example^$important\n", false},
		{"||ads1.a.example^\n@@||ads*.a.example^$important\n", false},
		{"||ads1.a.example^\n@@||ads*.a.example^\n@@||ads*.a.example^$badfilter\n", true},
		{"||ads1.a.example^\n@@||ads*.a.example^\n@@|ads*.a.example^$badfilter\n", false},
		{"||ads1.a.example^\n@@||ads*.a.example^\n@@||ad*.a.example^$badfilter\n", false},
	} {
		got, _, err := run(t, c.in, adblockSpec())
		if err != nil {
			t.Fatal(err)
		}
		if (len(got) == 1) != c.kept {
			t.Errorf("%q: %v", c.in, got)
		}
	}
}

// The patterns of one list are bounded, because each is asked of every blocking rule.
func TestAllowPatternsAreBounded(t *testing.T) {
	for _, n := range []int{maxPatterns, maxPatterns + 1} {
		var sb strings.Builder
		for i := range n {
			fmt.Fprintf(&sb, "@@||a*.p%d.example^\n", i)
		}
		st, err := Parse(context.Background(), strings.NewReader(sb.String()), adblockSpec(), func(*Entry) error { return nil })
		if over := n > maxPatterns; (CodeOf(err) == CodeException) != over || (st.UnreadExceptions == 1) != over {
			t.Errorf("%d patterns: %v, %d unread", n, err, st.UnreadExceptions)
		}
	}
}

// Few unread allow rules are tolerated: at most 25, and at most one for every 10,000 lines. Catches: either bound left out, or
// either edge off by one.
func TestUnreadExceptionBounds(t *testing.T) {
	for _, c := range []struct {
		unread, lines int64
		fails         bool
	}{
		{0, 0, false}, {1, 1, true}, {1, 9_999, true}, {1, 10_000, false}, {2, 19_999, true}, {2, 20_000, false},
		{25, 250_000, false}, {25, 249_999, true}, {26, 10_000_000, true},
	} {
		if got := (&Stats{UnreadExceptions: c.unread, Lines: c.lines}).ExceptionsFail(); got != c.fails {
			t.Errorf("%d unread of %d lines: %v", c.unread, c.lines, got)
		}
	}
}

// End to end at the edge: a list of 10,000 lines with one regular expression is read, its other rules applied and the unread one
// counted; one line shorter it is refused and nothing is emitted. Catches: an unread rule that still fails every list, or a
// tolerance that lets a short list drop its allow rules.
func TestOneUnreadRuleInALongListIsCountedNotFatal(t *testing.T) {
	list := func(lines int) string {
		var sb strings.Builder
		sb.WriteString("@@/banner[0-9]+/\n@@||b0.example.org^\n")
		for i := range lines - 2 {
			fmt.Fprintf(&sb, "||b%d.example.org^\n", i)
		}
		return sb.String()
	}
	emitted := 0
	st, err := Parse(context.Background(), strings.NewReader(list(10_000)), adblockSpec(), func(*Entry) error { emitted++; return nil })
	if err != nil || emitted != 9_997 || st.UnreadExceptions != 1 || st.Exceptions != 2 || st.Drops[DropException] != 1 {
		t.Fatalf("%v, emitted %d, %+v", err, emitted, st)
	}
	emitted = 0
	st, err = Parse(context.Background(), strings.NewReader(list(9_999)), adblockSpec(), func(*Entry) error { emitted++; return nil })
	if CodeOf(err) != CodeException || emitted != 0 || st.UnreadExceptions != 1 {
		t.Fatalf("%v, emitted %d, %+v", err, emitted, st)
	}
	if !strings.Contains(err.Error(), "1 of 2 @@ rules") {
		t.Errorf("the detail: %v", err)
	}
}
