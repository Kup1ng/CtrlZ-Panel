package restore

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// bigRunner stands for the real runner: it keeps 8 MiB for an ordinary call and the asked limit for a call of the facts, as internal/hostexec does.
type bigRunner struct {
	answer string
	limit  int
}

func (r *bigRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

func (r *bigRunner) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	return r.RunStdinLimit(ctx, 8<<20, in, name, args...)
}

func (r *bigRunner) RunStdinLimit(_ context.Context, limit int, _ io.Reader, name string, _ ...string) ([]byte, error) {
	r.limit = limit
	if len(r.answer) > limit {
		return []byte(r.answer[:limit]), errors.New("hostexec: " + name + " wrote more than the limit")
	}
	return []byte(r.answer), nil
}

// The facts of 9.7 pass 8 MiB at about 3000 users. Both readers of them (the live database and the scratch one) ask for the facts-sized limit, so `restore full`
// step 2, check 5 live and check 5 on a bare machine are not stopped by the cap of an ordinary program.
func TestFactsScriptsAreReadPastTheOrdinaryCap(t *testing.T) {
	if hostops.FactsOutLimit != facts.MaxFile {
		t.Fatalf("the limit of the facts' output is %d and the pinned file's is %d", hostops.FactsOutLimit, facts.MaxFile)
	}
	big := strings.Repeat("x", 9<<20)
	r := &bigRunner{answer: big}
	out, err := Psql{Run: r}.RunScript(context.Background(), "SELECT 1")
	if err != nil || len(out) != len(big) || r.limit != hostops.FactsOutLimit {
		t.Fatalf("live: %d bytes, limit %d, %v", len(out), r.limit, err)
	}
	r = &bigRunner{answer: big}
	h := &RealHost{Run: r}
	out, err = h.ScratchRun(context.Background(), "SELECT 1")
	if err != nil || len(out) != len(big) || r.limit != hostops.FactsOutLimit {
		t.Fatalf("scratch: %d bytes, limit %d, %v", len(out), r.limit, err)
	}
	// An answer over the facts' own limit is still a failure of the script, not a cut-off set of facts.
	r = &bigRunner{answer: strings.Repeat("x", hostops.FactsOutLimit+1)}
	if _, err := (Psql{Run: r}).RunScript(context.Background(), "SELECT 1"); err == nil {
		t.Fatal("an answer over the limit was accepted")
	}
}
