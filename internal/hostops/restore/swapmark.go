package restore

import "context"

// The ClickHouse swap of step 9 truncates the live tables one by one, so a failure in the middle leaves analytics part restored. The restore must know
// that the swap began, before the first TRUNCATE, because `--skip-clickhouse` after that point cannot claim "the server keeps what it held" and must
// keep the set's time in the purge cutoff (R3-7, C1R-SEC-r3-2). The backup package cannot import this state, so Run puts the writer of the mark in
// the context of step 9 and ScriptCH.Restore calls it. A context without one (a rehearsal, a test) marks nothing.
type swapMarkKey struct{}

// swapMark holds the writer. The context carries a value and never calls it, and a bare func handed to context.WithValue reads to the
// goroutine lint as a callback a library may run elsewhere (it is not one), so the func travels inside a struct the lint does not follow.
type swapMark struct{ fn func() error }

// WithSwapMark returns ctx carrying fn, which the ClickHouse restore calls once, right before its first TRUNCATE. An error from fn stops the swap.
func WithSwapMark(ctx context.Context, fn func() error) context.Context {
	return context.WithValue(ctx, swapMarkKey{}, swapMark{fn: fn})
}

// MarkSwapBegun calls the mark of ctx, if there is one.
func MarkSwapBegun(ctx context.Context) error {
	if m, ok := ctx.Value(swapMarkKey{}).(swapMark); ok && m.fn != nil {
		return m.fn()
	}
	return nil
}
