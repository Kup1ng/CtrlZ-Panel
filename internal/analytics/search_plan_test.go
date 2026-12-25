package analytics

import (
	"context"
	"strings"
	"testing"
)

// A substring search has to reach the server as a condition the ngram index of qname_norm is asked for, and the characters
// that LIKE reads as more than themselves have to match as written. The container half, which counts the rows the server
// reads, is internal/hub/hubingest (TestReadersOverLoadedTables).
//
// Mutations it catches: the search written with position() again (the index is not used); `_` not escaped (a search for _dmarc
// finds admarc and every other one-character match); the backslash not escaped, or escaped after the others (an escaped name is
// not found, or its own escape is eaten).
func TestTheSubstringSearchIsALikeWithItsPatternEscaped(t *testing.T) {
	for _, c := range []struct{ typed, pattern string }{
		{"example", "%example%"},
		{"_dmarc", `%\_dmarc%`},
		{`a\032b`, `%a\\032b%`},
		{`x\.y_z`, `%x\\.y\_z%`},
	} {
		conn := &fakeConn{}
		s := scopeFor(t, tenA, conn, newDir())
		if _, err := s.Logs(context.Background(), LogQuery{From: day().From, To: day().To, Q: c.typed, Limit: 25}); err != nil {
			t.Fatalf("%q: %v", c.typed, err)
		}
		found := false
		for _, r := range conn.seen {
			i := strings.Index(r.sql, "qname_norm LIKE {")
			if i < 0 {
				continue
			}
			name := r.sql[i+len("qname_norm LIKE {"):]
			name = name[:strings.Index(name, ":")]
			if v, ok := r.param(name); !ok || v != c.pattern {
				t.Errorf("%q: the pattern is %q, want %q", c.typed, v, c.pattern)
			}
			found = true
		}
		if !found {
			t.Errorf("%q: no statement searches with LIKE", c.typed)
		}
	}
}
