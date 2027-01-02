package endpoints

import (
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The press retries once on an exclusion violation and answers ip_unavailable when the second try fails the same way, or when a
// deadlock outlasts the retry of the public path (P3 7.5 step 8). No database is needed for the decision.
func TestPressRetriedAnswersIPUnavailableAfterOneRetry(t *testing.T) {
	cases := []struct {
		name  string
		errs  []error
		tries int
		want  error // nil: success; errUnavailable: the answer
	}{
		{"first try passes", []error{nil}, 1, nil},
		{"exclusion violation then pass", []error{store.ErrConflict, nil}, 2, nil},
		{"two exclusion violations", []error{store.ErrConflict, store.ErrConflict}, 2, errUnavailable},
		{"a deadlock that outlasted the public retry", []error{store.ErrRetry}, 1, errUnavailable},
		{"another answer is passed on", []error{&Error{Kind: KindLegacyOff}}, 1, errLegacyOff},
	}
	for _, c := range cases {
		n := 0
		err := pressRetried(func() error { e := c.errs[n]; n++; return e })
		if n != c.tries {
			t.Errorf("%s: %d tries, want %d", c.name, n, c.tries)
		}
		var got *Error
		switch {
		case c.want == nil && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want == errUnavailable && !(errors.As(err, &got) && got.Kind == KindIPUnavailable):
			t.Errorf("%s: %v, want ip_unavailable", c.name, err)
		case c.want == errLegacyOff && !(errors.As(err, &got) && got.Kind == KindLegacyOff):
			t.Errorf("%s: %v, want legacy_dns_off", c.name, err)
		}
	}
}

var (
	errUnavailable = errors.New("ip_unavailable")
	errLegacyOff   = errors.New("legacy_dns_off")
)
