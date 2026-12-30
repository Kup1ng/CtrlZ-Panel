package hubctl_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// restarted is the sequence a log restarts at after a restore: about the clock in milliseconds (p7-admin-ops 9.8).
const restarted uint64 = 1_800_000_000_000

// followRig is a feed over a fake log with two active nodes, a fake view (its functions record the calls and answer what a test sets)
// and a clock. The real view is tested in hubview and, with the real store, in compiler/dbtest.
type followRig struct {
	t      *testing.T
	st     *feedStore
	roll   *hubroll.Roll
	feed   *hubctl.Feed
	a, b   uuid.UUID
	clk    time.Time
	wanted bool
	wErr   error
	rErr   error // what Reload answers
	bErr   map[uint64]error
	calls  []string
	alerts int
	taken  bool // whether an alert is taken
}

func newFollowRig(t *testing.T, log ...uint64) *followRig {
	t.Helper()
	r := &followRig{t: t, a: uuid.New(), b: uuid.New(), clk: time.Unix(1_800_000_000, 0), bErr: map[uint64]error{}, taken: true}
	r.st = &feedStore{free: true, ver: 1, nodes: store.HubMembership{Nodes: []store.MemberNode{{ID: r.a, Status: "active", Slot: 1}, {ID: r.b, Status: "active", Slot: 2}}}}
	r.put(log...)
	r.roll = hubroll.New(hubroll.Config{})
	r.feed = &hubctl.Feed{St: recording{r.st, &r.calls}, Roll: r.roll, Now: func() time.Time { return r.clk },
		Wanted: func(context.Context) (bool, error) {
			r.calls = append(r.calls, "wanted")
			return r.wanted, r.wErr
		},
		Reload: func(context.Context) error {
			r.calls = append(r.calls, "reload")
			return r.rErr
		},
		Before: func(_ context.Context, h store.HubLogHead, live bool) error {
			call := "apply"
			if !live {
				call = "start"
			}
			r.calls = append(r.calls, call)
			err := r.bErr[h.Seq]
			delete(r.bErr, h.Seq)
			return err
		},
		Stuck: func() bool {
			r.alerts++
			return r.taken
		},
	}
	return r
}

// put replaces the log with entries at these sequences.
func (r *followRig) put(seqs ...uint64) {
	r.st.mu.Lock()
	defer r.st.mu.Unlock()
	r.st.log = nil
	for _, s := range seqs {
		r.st.log = append(r.st.log, store.HubLogHead{Seq: s, Class: "policy"})
	}
}

func (r *followRig) start() {
	r.t.Helper()
	if err := r.feed.Start(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *followRig) poll() { r.feed.PollLog(context.Background()) }
func (r *followRig) head() { r.feed.PollHead(context.Background()) }

func (r *followRig) bounds() (a, b uint64) {
	a, _ = r.roll.Bound(r.a)
	b, _ = r.roll.Bound(r.b)
	return a, b
}

func (r *followRig) want(state hubctl.LogState, latest uint64) {
	r.t.Helper()
	if r.feed.State() != state || r.roll.Latest() != latest {
		r.t.Fatalf("state %v latest %d, want %v %d (calls %v)", r.feed.State(), r.roll.Latest(), state, latest, r.calls)
	}
}

// recording notes the two reads of the log whose order with the flag read matters.
type recording struct {
	*feedStore
	calls *[]string
}

func (s recording) HubLogLatest(ctx context.Context) (store.HubLogHead, bool, error) {
	*s.calls = append(*s.calls, "latest")
	return s.feedStore.HubLogLatest(ctx)
}

// A normal start and a new panel do what they did before: the view is loaded, the head applied without Revocations and told to the
// roll, and the flag is one read before them.
func TestAFeedOnALogThatNeedsNoRestartStartsAsBefore(t *testing.T) {
	r := newFollowRig(t, 1, 2)
	r.start()
	r.want(hubctl.LogFollowing, 2)
	if want := []string{"wanted", "reload", "latest", "start"}; !slices.Equal(r.calls, want) || !r.feed.Begun() {
		// Mutation: the head applied as a live entry, or read before the view is loaded.
		t.Fatalf("calls %v, want %v", r.calls, want)
	}

	r = newFollowRig(t)
	r.start()
	r.want(hubctl.LogFollowing, 0)
	if want := []string{"wanted", "reload", "latest"}; !slices.Equal(r.calls, want) || !r.feed.Begun() {
		t.Fatalf("a new panel: calls %v, want %v", r.calls, want)
	}
	r.head()
	r.want(hubctl.LogFollowing, 0) // an empty log with the flag clear is a new panel, not a fault
}

// A hub that starts on a log emptied by a restore loads nothing until the compiler has written the new one, then begins without a
// restart. The two nodes get it in the order of the rollout.
func TestAFeedThatStartsWhileTheLogRestartsBeginsOnceItIsWritten(t *testing.T) {
	r := newFollowRig(t)
	r.wanted = true
	r.start()
	r.want(hubctl.LogWaiting, 0)
	r.poll()
	r.head()
	if r.feed.Begun() || slices.Contains(r.calls, "reload") || slices.Contains(r.calls, "latest") {
		// Mutation: an empty view is loaded and counts as the log, so the failover loop starts on it.
		t.Fatalf("a waiting feed read the log: %v", r.calls)
	}
	r.put(restarted)
	r.wanted = false
	r.calls = nil
	r.poll()
	r.want(hubctl.LogFollowing, restarted)
	if want := []string{"wanted", "reload", "latest", "start"}; !slices.Equal(r.calls, want) || !r.feed.Begun() {
		t.Fatalf("calls %v, want %v", r.calls, want)
	}
	if a, b := r.bounds(); a != restarted || b != restarted {
		t.Fatalf("bounds %d %d: both nodes are told the head of the new log", a, b)
	}
	// What is written after it goes to one node first.
	r.roll.Stream(r.a, true)
	r.put(restarted, restarted+1)
	r.poll()
	if a, b := r.bounds(); a != restarted+1 || b != restarted {
		t.Fatalf("bounds %d %d: the second node waits for the first", a, b)
	}
}

// The compiler clears the flag in the transaction that writes the log, so the flag is read first: a flag read as clear is followed
// by a read that sees the log.
func TestAFeedReadsTheFlagBeforeTheLog(t *testing.T) {
	r := newFollowRig(t)
	r.feed.Wanted = func(context.Context) (bool, error) {
		r.put(restarted) // the restart commits between this read and the next one
		return false, nil
	}
	r.start()
	r.want(hubctl.LogFollowing, restarted) // Mutation: the head read before the flag leaves the hub on the empty log
}

// A restore under a running hub: the log is emptied, then written again far above. The feed waits, then loads the new log, and the
// canary order holds.
func TestARestartOfTheLogUnderARunningFeedIsLoadedAgain(t *testing.T) {
	r := newFollowRig(t, 1, 2)
	r.start()
	r.roll.Stream(r.a, true)
	r.wanted = true
	r.put()
	r.head()
	r.want(hubctl.LogWaiting, 2)
	r.put(restarted)
	r.wanted = false
	r.calls = nil
	r.bErr[restarted] = hubview.ErrNewLog // what the view answers for an entry that starts a log
	r.poll()
	r.want(hubctl.LogFollowing, restarted)
	if want := []string{"apply", "wanted", "reload", "latest", "apply"}; !slices.Equal(r.calls, want) {
		t.Fatalf("calls %v, want %v", r.calls, want)
	}
	if a, b := r.bounds(); a != restarted || b != 2 {
		// Mutation: a reload that resets the rollout releases the new log to every node at once.
		t.Fatalf("bounds %d %d: the canary takes the new log first", a, b)
	}
	// The next poll reads from the new head.
	r.calls = nil
	r.poll()
	if slices.Contains(r.calls, "apply") {
		t.Fatalf("the head was read twice: %v", r.calls)
	}

	// Entries pruned while the hub was cut off are a gap, met the same way.
	r.put(restarted + 7)
	r.bErr[restarted+7] = hubview.ErrGap
	r.poll()
	r.want(hubctl.LogFollowing, restarted+7)
}

// A log that went back below what the hub holds is refused: the roll, the nodes and the view stay, the state says stuck, and the
// operator is told once, after a minute.
func TestALogThatGoesBackLeavesTheFeedStuckAndTellsTheOperatorOnce(t *testing.T) {
	r := newFollowRig(t, 1, 2)
	r.start()
	r.roll.Stream(r.a, true)
	r.taken = false
	before := [2]uint64{}
	before[0], before[1] = r.bounds()
	r.put(1)
	r.poll()
	r.head()
	r.want(hubctl.LogStuck, 2)
	if a, b := r.bounds(); a != before[0] || b != before[1] {
		t.Fatalf("bounds moved: %d %d, were %v", a, b, before)
	}
	r.clk = r.clk.Add(hubctl.StuckAlertAfter - time.Second)
	r.head()
	if r.alerts != 0 {
		t.Fatal("alerted inside the first minute")
	}
	r.clk = r.clk.Add(2 * time.Second)
	r.head()
	r.head()
	if r.alerts != 2 {
		t.Fatalf("an alert that is not taken is asked again: %d", r.alerts)
	}
	r.taken = true
	r.head()
	r.head()
	r.head()
	if r.alerts != 3 {
		t.Fatalf("an alert that was taken is raised once: %d", r.alerts) // Mutation: no alerted flag
	}
	// The log catches up again: the hub follows.
	r.put(1, 2, 3)
	r.poll()
	r.want(hubctl.LogFollowing, 3)
}

// A database that cannot be read says nothing about the log, and a load that fails on the log is not repeated every half second.
func TestAReadThatFailsKeepsTheStateAndALogThatCannotBeFollowedIsNotReloadedAtOnce(t *testing.T) {
	r := newFollowRig(t, 1, 2)
	r.start()
	r.put(1, 2, 5)
	r.bErr[5] = hubview.ErrGap
	r.rErr = errors.New("database down")
	r.poll()
	r.want(hubctl.LogFollowing, 2) // Mutation: every error of a load counts as stuck, and /healthz fails with the database

	r.bErr[5] = hubview.ErrGap
	r.rErr = hubview.ErrBehind
	r.calls = nil
	r.poll()
	r.want(hubctl.LogStuck, 2)
	r.bErr[5] = hubview.ErrGap
	r.calls = nil
	r.poll()
	if slices.Contains(r.calls, "reload") {
		t.Fatalf("a load at once after one that failed: %v", r.calls) // Mutation: no retry spacing
	}
	r.clk = r.clk.Add(time.Minute)
	r.rErr = nil
	r.bErr[5] = hubview.ErrGap
	r.poll()
	r.want(hubctl.LogFollowing, 5)

	// A start that cannot read the flag or the log fails, as before.
	r = newFollowRig(t, 1)
	r.wErr = errors.New("database down")
	if err := r.feed.Start(context.Background()); err == nil {
		t.Fatal("a start with an unread flag")
	}
	r = newFollowRig(t, 1)
	r.rErr = hubview.ErrGap
	if err := r.feed.Start(context.Background()); err == nil || r.feed.Begun() {
		t.Fatalf("a start on a log with a gap: %v", err)
	}
}
