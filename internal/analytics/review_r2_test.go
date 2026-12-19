package analytics

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

// blockDir is a directory whose Postgres reads do not finish until their context ends, as a database that has stopped
// answering: what a test learns from it is when the call that waits on it ends.
type blockDir struct {
	*fakeDir
	access, clients, names bool
	// entered is called when a blocking read starts, so a test acts once the call is waiting and not after a guessed time.
	entered func()
}

func (d blockDir) Access(ctx context.Context, t uuid.UUID) (Access, error) {
	if d.access {
		<-ctx.Done()
		return Access{}, ctx.Err()
	}
	return d.fakeDir.Access(ctx, t)
}

func (d blockDir) ClientsByID(ctx context.Context, t uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]ClientRef, error) {
	if d.clients {
		if d.entered != nil {
			d.entered()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return d.fakeDir.ClientsByID(ctx, t, ids)
}

func (d blockDir) Names(ctx context.Context, t uuid.UUID, q NameQuery) (Names, error) {
	if d.names {
		<-ctx.Done()
		return Names{}, ctx.Err()
	}
	return d.fakeDir.Names(ctx, t, q)
}

const r2Deadline = 150 * time.Millisecond

// r2Reader is a reader of the tenant A whose single call deadline is short and whose caller's context has none, which is what a
// request with no deadline of its own looks like.
func r2Reader(t *testing.T, dir Directory, adm *admission.Analytics) *Reader {
	t.Helper()
	r, err := New(Config{Conn: &fakeConn{}, Dir: dir, Adm: adm, Now: func() time.Time { return testNow }, Deadline: r2Deadline})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// endsAtTheDeadline checks that a call ended with ErrTooHeavy near the reader's deadline and gave its turn back (B3-r2-1).
func endsAtTheDeadline(t *testing.T, what string, adm *admission.Analytics, start time.Time, err error) {
	t.Helper()
	if !errors.Is(err, ErrTooHeavy) {
		t.Errorf("%s: %v, want ErrTooHeavy", what, err)
	}
	if d := time.Since(start); d < r2Deadline/2 || d > 5*time.Second {
		t.Errorf("%s: ended after %v, the reader's deadline is %v", what, d, r2Deadline)
	}
	if p, of := adm.Held(tenA.String()); p != 0 || of != 0 {
		t.Errorf("%s: turns still held: %d %d", what, p, of)
	}
}

// A Postgres read inside a turn stops at the call's one deadline, not at the caller's: the log client filter, the client
// filter of a widget and the names of a block all end in ErrTooHeavy and free the turn (B3-r2-1).
func TestPostgresReadsOfACallEndAtTheCallDeadline(t *testing.T) {
	cid := uuid.MustParse("c0000000-0000-4000-8000-0000000000a9")
	newScope := func(bd blockDir) (*Scope, *admission.Analytics) {
		adm := admission.NewAnalytics(admission.AnalyticsConfig{})
		return r2Reader(t, bd, adm).Open(context.Background(), tenA, testAccess()), adm
	}
	t.Run("the client filter of the log", func(t *testing.T) {
		s, adm := newScope(blockDir{fakeDir: newDir(), clients: true})
		start := time.Now()
		_, err := s.Logs(context.Background(), LogQuery{From: day().From, To: day().To, Limit: 25, ClientIDs: []uuid.UUID{cid}})
		endsAtTheDeadline(t, "Logs", adm, start, err)
		start = time.Now()
		_, _, err = s.Tail(context.Background(), LogQuery{ClientIDs: []uuid.UUID{cid}}, StreamPos{}, 10)
		endsAtTheDeadline(t, "Tail", adm, start, err)
	})
	t.Run("the client filter of a widget", func(t *testing.T) {
		s, adm := newScope(blockDir{fakeDir: newDir(), clients: true})
		start := time.Now()
		_, err := s.Summary(context.Background(), day(), Filters{EndpointID: epA, ClientID: cid})
		endsAtTheDeadline(t, "Summary", adm, start, err)
	})
	t.Run("the names of a block", func(t *testing.T) {
		s, adm := newScope(blockDir{fakeDir: newDir(), names: true})
		c, err := s.begin(context.Background(), maxStatements)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = s.names(c, NameQuery{Endpoints: []uuid.UUID{epA}})
		c.end()
		endsAtTheDeadline(t, "names", adm, start, err)
	})
	t.Run("a wait for the tenant's Postgres slot", func(t *testing.T) {
		// Another request of the tenant holds its one slot for good. The wait of this call must end at the call's deadline.
		d := newDir()
		d.clients[cid] = ClientRef{ID: cid, EndpointID: epA, Hash: uuid.New(), Label: "phone"}
		adm := admission.NewAnalytics(admission.AnalyticsConfig{})
		hold, err := adm.Postgres(context.Background(), tenA.String())
		if err != nil {
			t.Fatal(err)
		}
		defer hold()
		s := r2Reader(t, d, adm).Open(context.Background(), tenA, testAccess())
		start := time.Now()
		_, err = s.Summary(context.Background(), day(), Filters{EndpointID: epA, ClientID: cid})
		endsAtTheDeadline(t, "Summary behind a held slot", adm, start, err)
		if n := adm.PostgresWaiting(); n != 0 {
			t.Errorf("%d waiters left in the Postgres queue", n)
		}
	})
}

// A caller that leaves is its own error, not a call that was too heavy.
func TestPostgresReadOfACallThatTheCallerLeftIsACancel(t *testing.T) {
	adm := admission.NewAnalytics(admission.AnalyticsConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := r2Reader(t, blockDir{fakeDir: newDir(), clients: true, entered: cancel}, adm).Open(context.Background(), tenA, testAccess())
	_, err := s.Summary(ctx, day(), Filters{EndpointID: epA, ClientID: uuid.New()})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled caller: %v, want context.Canceled", err)
	}
}

// LoadAccess holds no turn, so the reader's deadline and the slot's bounded wait are what end it: a read that hangs ends as
// ErrAnalyticsBusy and gives the slot back (B3-r2-2).
func TestLoadAccessEndsAtTheDeadlineAndFreesItsSlot(t *testing.T) {
	adm := admission.NewAnalytics(admission.AnalyticsConfig{})
	r := r2Reader(t, blockDir{fakeDir: newDir(), access: true}, adm)
	start := time.Now()
	if _, err := r.LoadAccess(context.Background(), tenA); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Fatalf("a read that hangs: %v, want ErrAnalyticsBusy", err)
	}
	if d := time.Since(start); d < r2Deadline/2 || d > 5*time.Second {
		t.Errorf("LoadAccess ended after %v", d)
	}
	rel, err := adm.Postgres(context.Background(), tenA.String())
	if err != nil {
		t.Fatalf("the slot was not given back: %v", err)
	}
	rel()
	// A wait behind a held slot ends too, and does not queue for ever.
	hold, _ := adm.Postgres(context.Background(), tenA.String())
	defer hold()
	r2 := r2Reader(t, newDir(), adm)
	if _, err := r2.LoadAccess(context.Background(), tenA); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Errorf("LoadAccess behind a held slot: %v, want ErrAnalyticsBusy", err)
	}
}

// A call that holds no turn (an export, a preview) puts the reader's deadline on each of its Postgres steps, the wait for the
// slot and the read, though the caller's context has none: a stalled names read must not hold a process slot for the
// database's own statement timeout (B3-r3-1).
func TestPostgresStepsOfAnUnmeteredCallEndAtTheReadersDeadline(t *testing.T) {
	t.Run("a stalled names read", func(t *testing.T) {
		adm := admission.NewAnalytics(admission.AnalyticsConfig{})
		s := r2Reader(t, blockDir{fakeDir: newDir(), names: true}, adm).Open(context.Background(), tenA, testAccess())
		c, err := s.beginUnmetered(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = s.names(c, NameQuery{Endpoints: []uuid.UUID{epA}})
		c.end()
		endsAtTheDeadline(t, "names of an export", adm, start, err)
		// The tenant's slot came back: another step takes it at once.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		rel, perr := adm.Postgres(ctx, tenA.String())
		if perr != nil {
			t.Fatalf("the slot was not given back: %v", perr)
		}
		rel()
	})
	t.Run("a wait for the tenant's slot", func(t *testing.T) {
		adm := admission.NewAnalytics(admission.AnalyticsConfig{})
		hold, err := adm.Postgres(context.Background(), tenA.String())
		if err != nil {
			t.Fatal(err)
		}
		defer hold()
		s := r2Reader(t, newDir(), adm).Open(context.Background(), tenA, testAccess())
		c, err := s.beginUnmetered(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = s.names(c, NameQuery{Endpoints: []uuid.UUID{epA}})
		c.end()
		endsAtTheDeadline(t, "names behind a held slot", adm, start, err)
		if n := adm.PostgresWaiting(); n != 0 {
			t.Errorf("%d waiters left in the Postgres queue", n)
		}
	})
}
