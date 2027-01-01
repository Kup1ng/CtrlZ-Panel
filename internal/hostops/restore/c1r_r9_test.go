package restore

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Tests of the round 8 review of lane C1R (C1R-R3-1, C1R-SEC-r3-1).

// TestAnEmptiedServerRepositoryThatGainedAChainIsRefusedAtStep3 (C1R-SEC-r3-1): `--last` with `--repo`, and a server repository that something wrote a line into after
// it was emptied (the per-minute WAL run takes no host lock). copyCatalog takes files with no marker for the server's own chain and copied nothing, so the drain, the
// restore line and the base after it were signed onto a chain that does not link to the owner's. The seed now refuses before the data moves: the run stops at step 3
// with nothing drained, moved or stopped past step 2, and `restore abort` is still allowed. Mutation: without serverChainStartsWith the run goes through to the end.
func TestAnEmptiedServerRepositoryThatGainedAChainIsRefusedAtStep3(t *testing.T) {
	r, server := serverChainRig(t)
	h := &seededHost{fakeHost: r.host, server: server}
	r.cfg.Host = h
	// The line that the minute run wrote into the emptied directory: line 1 of another chain, same system, signed by whoever held the key at that time.
	other, err := catalog.GenerateKey(rngReader{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(server, 0o750); err != nil {
		t.Fatal(err)
	}
	w := *r.cfg.Writer
	w.Dir, w.Signer = server, other
	if _, err := w.Append(context.Background(), catalog.Line{Kind: catalog.KindGap, Reason: "queue", SysID: "7512345678901234567"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	err = r.cfg.Run(ctx, p, r.lines)
	if !errors.Is(err, errServerChainForeign) {
		t.Fatalf("the run: %v", err)
	}
	// The remedy is to resume with the same --repo; the moved directory holds the foreign lines and is never the source (C1R-R4-1).
	for _, want := range []string{"--resume again with the same --repo", "Do not give the moved directory as --repo"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not say %q", err, want)
		}
	}
	if got := strings.Join(r.host.calls, ","); strings.Contains(got, "drain") || strings.Contains(got, "move") {
		t.Fatalf("the run went on past the refusal: %s", got)
	}
	st, lerr := Load(Path(r.cfg.Ops))
	if lerr != nil || st.Step >= 3 || st.PreRestore != "" || st.DBStopped {
		t.Fatalf("state %+v %v", st, lerr)
	}
	if err := r.cfg.Abort(ctx); err != nil {
		t.Fatalf("abort after the refusal: %v", err)
	}
}

// TestTheSeedAcceptsAServerChainThatExtendsTheVerifiedOne: after its own seed the drain appends lines, and a resume must go on over them; a chain that holds the
// verified lines and more is this run's own.
func TestTheSeedAcceptsAServerChainThatExtendsTheVerifiedOne(t *testing.T) {
	r, server := serverChainRig(t)
	if err := r.cfg.seedServerCatalog(r.lines); err != nil {
		t.Fatal(err)
	}
	if err := serverChainStartsWith(server, r.lines); err != nil {
		t.Fatalf("the seed itself: %v", err)
	}
	// The drain's line goes through the writer of the server.
	if _, err := r.cfg.Writer.Append(context.Background(), catalog.Line{Kind: catalog.KindGap, Reason: "queue", SysID: "7512345678901234567"}); err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.seedServerCatalog(r.lines); err != nil {
		t.Fatalf("the repeat over the drain's line: %v", err)
	}
	// Fewer rows than the verified chain (a repository cut to its first line) is another chain too.
	if err := serverChainStartsWith(server, append(r.lines, r.lines[0])); !errors.Is(err, errServerChainForeign) {
		t.Fatalf("a chain shorter than the verified one: %v", err)
	}
}

// replayHost is the fake host of the steps with the real step 8, so that a Run over it meets what RealHost.ReplayFacts says.
type replayHost struct {
	*fakeHost
	real *RealHost
}

func (h replayHost) ReplayFacts(ctx context.Context, st State) (Heads, error) {
	return h.real.ReplayFacts(ctx, st)
}

// TestARestoreToATimeWithNoFactsStopsAtStep8AndAbortIsRefused (C1R-R3-1): the consequence that `restore full` now refuses before it starts. A run with a target and
// no pinned facts (a new server, where step 2 takes none) passes steps 3 to 7, fails at step 8 on every resume, and from step 3 on `restore abort` is refused, so
// the only way out was to edit restore.json. This test fixes what the run does when that state exists (a restore.json of an older version, or a host that does not
// say whether its database is its own): the failure names the cause, the step stays 7 so a resume repeats step 8, and abort says the data was moved.
func TestARestoreToATimeWithNoFactsStopsAtStep8AndAbortIsRefused(t *testing.T) {
	r := newRunRig(t)
	real, _ := newHost(t)
	r.cfg.Host = replayHost{fakeHost: r.host, real: real}
	// A target after the base needs the segment after the base's own, which the rig does not have by itself.
	r.addSegment(t, 4)
	r.in.To = r.now.Add(-30 * time.Second)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the resume fails the same way
		err = r.cfg.Run(ctx, p, r.lines)
		if err == nil || !strings.Contains(err.Error(), "step 8") || !strings.Contains(err.Error(), "needs facts from a newer database") {
			t.Fatalf("run %d: %v", i, err)
		}
		st, lerr := Load(Path(r.cfg.Ops))
		if lerr != nil || st.Step != 7 || st.To == "" || st.FactsFile != "" {
			t.Fatalf("run %d: state %+v %v", i, st, lerr)
		}
	}
	if err := r.cfg.Abort(ctx); err == nil || !strings.Contains(err.Error(), "moved aside") {
		t.Fatalf("abort: %v", err)
	}
}
