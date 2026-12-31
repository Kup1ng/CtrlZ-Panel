// Package hubalert holds the one rule every hub alert about a condition follows: the alert is raised when the condition begins and
// resolved when it ends.
//
// The hub raises with INSERT only and resolves through migration 0106's hub_alert_close. A condition's alert is keyed (params.key), so
// raising it again while it is open is a no-op; what the hub has to remember is only whether it has to resolve. That memory is in
// process, and a hub restart loses it, so a condition that ended while the hub was down would leave its alert open for ever. The
// first look at a key after a start therefore resolves once whether or not the process raised anything: it costs one call for each
// key a process looks at, and closes what an earlier process left.
package hubalert

import (
	"context"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Resolve queues the resolution of the open alert of a kind and a key. It says whether the request was taken; a request that was not
// (a full queue) is asked again at the next look. A request that was taken and then failed to reach the database calls failed (once,
// from the writer goroutine), so the next look asks again then too. A Resolve that ends the alert at once reports a failure through
// failed and says true.
type Resolve func(kind store.HubAlertKind, key string, failed func()) bool

// RetryAfter is how long a key waits after a resolution that failed before a look asks again. The failures that last (a hub role without
// the grant, a migration not applied, a database that is down) would otherwise make every look of every key a try that holds the alert
// writer for its timeout and writes a warning; a minute bounds both, and the alert of a condition that has ended is a minute late at worst.
const RetryAfter = time.Minute

// Open follows the alerts of one kind.
type Open struct {
	kind    store.HubAlertKind
	resolve Resolve
	now     func() time.Time // the caller's clock; nil means a failed resolution is asked again at the next look

	mu      sync.Mutex
	open    map[string]bool      // raised by this process and not resolved since
	looked  map[string]bool      // this process has resolved the key, or raised it, at least once
	retryAt map[string]time.Time // no look asks for the key before this time: its last resolution failed
	gen     map[string]uint64    // the number of the latest Bad of each key, which the undo of a raise must still match
	seq     uint64
}

// NewOpen follows the alerts of kind. A nil resolve follows nothing: every call is then a no-op (a hub with no telemetry pool). now is
// the caller's own clock (the hub reads no other) and spaces the tries after a failed resolution.
func NewOpen(kind store.HubAlertKind, resolve Resolve, now func() time.Time) *Open {
	return &Open{kind: kind, resolve: resolve, now: now, open: make(map[string]bool), looked: make(map[string]bool), retryAt: make(map[string]time.Time), gen: make(map[string]uint64)}
}

// Bad says the condition holds for key, and that the caller has raised or is raising its alert. The condition began again, so a wait
// left by an earlier failure is over: the resolution that comes when it ends is a new one.
func (o *Open) Bad(key string) {
	o.mu.Lock()
	o.bad(key)
	o.mu.Unlock()
}

// bad is Bad for a caller that holds the lock; it returns the number of this Bad.
func (o *Open) bad(key string) uint64 {
	o.open[key] = true
	o.looked[key] = true
	delete(o.retryAt, key)
	o.seq++
	o.gen[key] = o.seq
	return o.seq
}

// Good says the condition does not hold for key. It queues the resolution when this process raised the alert, or has not looked at the
// key yet. The state is settled before the request goes out and put back when the request is refused, so a Bad that follows at once
// is not lost.
func (o *Open) Good(key string) {
	if o.resolve == nil {
		return
	}
	o.mu.Lock()
	need := o.open[key] || !o.looked[key]
	wasOpen, at := o.open[key], o.gen[key]
	if need && o.waiting(key) {
		need = false // the last try failed a moment ago: the state stays as it is for the look that follows the wait
	}
	if need {
		delete(o.open, key)
		o.looked[key] = true
	}
	o.mu.Unlock()
	if !need || o.resolve(o.kind, key, func() { o.failed(key, wasOpen, at) }) {
		return
	}
	o.again(key, wasOpen, at)
}

// Owes says whether a Good for key would ask for a resolution now: this process raised the alert, or has not looked at the key yet. A
// caller whose proof that the condition is over costs something (a statfs, a look at another stream) asks first and pays only then.
func (o *Open) Owes(key string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.open[key] || !o.looked[key]
}

// Raising is Bad for a caller that is about to raise the alert, and it returns the undo of that raise, for the case that the raise did
// not happen: the queue refused it, or the writer could not insert it. Good is not the undo: it asks for a resolution, and when that
// is refused too (the queue is full for the same reason that refused the raise) it puts the state back as raised, so every later look
// sees Raised and never tries the raise again while the fault lasts (B7-r1-6). The undo sends the key back to unraised and unlooked:
// the next look raises again, and a later Good resolves once, which closes whatever an earlier process left and is harmless otherwise.
//
// The writer calls the undo after the fact. When the condition has ended and begun again since, and the second raise was taken, the
// key holds a newer Bad, and the late undo of the first raise does nothing: it must not erase the mark of a raise that succeeded
// (B7-r2-2).
func (o *Open) Raising(key string) (notRaised func()) {
	o.mu.Lock()
	mine := o.bad(key)
	o.mu.Unlock()
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.gen[key] != mine {
			return
		}
		delete(o.open, key)
		delete(o.looked, key)
		// The undo changes the key like a Bad does: a resolution queued before it carries the old number and must not put the
		// raise back (B7-r3-1).
		o.seq++
		o.gen[key] = o.seq
	}
}

// waiting says whether key is inside the wait that a failed resolution set. The caller holds the lock.
func (o *Open) waiting(key string) bool {
	at, ok := o.retryAt[key]
	if !ok || o.now == nil {
		return false
	}
	if o.now().Before(at) {
		return true
	}
	delete(o.retryAt, key)
	return false
}

// failed is a resolution that was taken and did not reach the database: the state goes back as it was and the key waits RetryAfter.
// Both happen under one lock, and only when no Bad has come since the Good that queued the resolution. A Bad means the condition has
// begun again: the wait is over and a new resolution is owed when that run ends, so a late failure note of the old one must neither
// set a wait over the new run nor put the old state back (HA-r1-1, HA-r1-4).
func (o *Open) failed(key string, wasOpen bool, at uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.open[key] {
		return // Good removes the key's open flag when it queues, so a set flag is a Bad that came after it
	}
	o.restore(key, wasOpen, at)
	if o.now != nil {
		o.retryAt[key] = o.now().Add(RetryAfter)
	}
}

// again puts the state of key back as it was before Good, so the next Good asks for the resolution once more. A Bad that came in
// between has set open already, and stays.
func (o *Open) again(key string, wasOpen bool, at uint64) {
	o.mu.Lock()
	o.restore(key, wasOpen, at)
	o.mu.Unlock()
}

// restore is again for a caller that holds the lock. at is the number of the key when Good took its state. When the undo of a raise has
// changed the key since, the raise that made wasOpen true has no row (its insert failed), and putting open back would make the hub
// believe in an alert that does not exist, so no later look would raise it while the fault lasts (B7-r3-1).
func (o *Open) restore(key string, wasOpen bool, at uint64) {
	if wasOpen && o.gen[key] == at {
		o.open[key] = true
	} else if !o.open[key] {
		delete(o.looked, key)
	}
}

// Raised says whether this process raised the alert of key and has not resolved it since. It is the one case in which a caller that
// has not seen the condition end for itself may still end the alert on what it saw before; an alert an earlier process left open is
// not raised by this one.
func (o *Open) Raised(key string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.open[key]
}

// Keys are the keys this process believes have an open alert, for a caller that resolves those whose subject went away.
func (o *Open) Keys() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]string, 0, len(o.open))
	for k := range o.open {
		out = append(out, k)
	}
	return out
}

// directTimeout bounds one synchronous resolution.
const directTimeout = 5 * time.Second

// Direct makes a Resolve that ends the alert at once on the store the caller already raises on, for a component that raises in its own
// goroutine and has no queue. An error is reported through failed, as the queue's writer does, so the key waits before its next try. It is nil when a does not resolve (a test double that only raises), which follows nothing.
func Direct(a any) Resolve {
	r, ok := a.(store.HubAlertResolver)
	if !ok || r == nil {
		return nil
	}
	return func(kind store.HubAlertKind, key string, failed func()) bool {
		ctx, cancel := context.WithTimeout(context.Background(), directTimeout)
		defer cancel()
		if _, err := r.HubAlertResolve(ctx, kind, key); err != nil {
			if failed == nil {
				return false
			}
			failed()
		}
		return true // taken: a failure was reported through failed, which is what the wait is for
	}
}
