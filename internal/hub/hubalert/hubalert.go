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
// from the writer goroutine), so the next look asks again then too. A Resolve that ends the alert at once says false and does not
// call it.
type Resolve func(kind store.HubAlertKind, key string, failed func()) bool

// Open follows the alerts of one kind.
type Open struct {
	kind    store.HubAlertKind
	resolve Resolve

	mu     sync.Mutex
	open   map[string]bool // raised by this process and not resolved since
	looked map[string]bool // this process has resolved the key, or raised it, at least once
}

// NewOpen follows the alerts of kind. A nil resolve follows nothing: every call is then a no-op (a hub with no telemetry pool).
func NewOpen(kind store.HubAlertKind, resolve Resolve) *Open {
	return &Open{kind: kind, resolve: resolve, open: make(map[string]bool), looked: make(map[string]bool)}
}

// Bad says the condition holds for key, and that the caller has raised or is raising its alert.
func (o *Open) Bad(key string) {
	o.mu.Lock()
	o.open[key] = true
	o.looked[key] = true
	o.mu.Unlock()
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
	wasOpen := o.open[key]
	if need {
		delete(o.open, key)
		o.looked[key] = true
	}
	o.mu.Unlock()
	if !need || o.resolve(o.kind, key, func() { o.again(key, wasOpen) }) {
		return
	}
	o.again(key, wasOpen)
}

// again puts the state of key back as it was before Good, so the next Good asks for the resolution once more. A Bad that came in
// between has set open already, and stays.
func (o *Open) again(key string, wasOpen bool) {
	o.mu.Lock()
	if wasOpen {
		o.open[key] = true
	} else if !o.open[key] {
		delete(o.looked, key)
	}
	o.mu.Unlock()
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
// goroutine and has no queue. It is nil when a does not resolve (a test double that only raises), which follows nothing.
func Direct(a any) Resolve {
	r, ok := a.(store.HubAlertResolver)
	if !ok || r == nil {
		return nil
	}
	return func(kind store.HubAlertKind, key string, _ func()) bool {
		ctx, cancel := context.WithTimeout(context.Background(), directTimeout)
		defer cancel()
		_, err := r.HubAlertResolve(ctx, kind, key)
		return err == nil
	}
}
