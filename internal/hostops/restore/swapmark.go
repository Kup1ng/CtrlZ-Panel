package restore

import "context"

// The ClickHouse swap of step 9 truncates the live tables one by one, so a failure in the middle leaves analytics part restored. The restore must know
// that the swap began, before the first TRUNCATE, because `--skip-clickhouse` after that point cannot claim "the server keeps what it held" and must
// keep the set's time in the purge cutoff (R3-7, C1R-SEC-r3-2). The backup package cannot import this state, so Run puts the writer of the mark in
// the context of step 9 and ScriptCH.Restore calls it. A context without one (a rehearsal, a test) marks nothing.
type swapMarkKey struct{}

// WithSwapMark returns ctx carrying fn, which the ClickHouse restore calls once, right before its first TRUNCATE. An error from fn stops the swap.
func WithSwapMark(ctx context.Context, fn func() error) context.Context {
	return context.WithValue(ctx, swapMarkKey{}, fn)
}

// MarkSwapBegun calls the mark of ctx, if there is one.
func MarkSwapBegun(ctx context.Context) error {
	if fn, ok := ctx.Value(swapMarkKey{}).(func() error); ok && fn != nil {
		return fn()
	}
	return nil
}
