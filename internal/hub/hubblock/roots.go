package hubblock

import (
	"bytes"
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// PassEvery is how often the hub gives an account's empty block_roots row its certificate (11: every 5 s, on the control pool).
const PassEvery = 5 * time.Second

type unit string

const unitRoots unit = "hub_block_roots"

func (u unit) Valid() bool { return u == unitRoots }

// RootStore is what the roots pass reads and writes: the block_roots rows, through the hub's three named policies.
type RootStore interface {
	HubBlockRoots(ctx context.Context) ([]store.BlockRoot, error)
	HubBlockRootsEmpty(ctx context.Context) ([]uuid.UUID, error)
	HubBlockRootSet(ctx context.Context, tenant uuid.UUID, der, spki []byte, notBefore, notAfter time.Time) (bool, error)
}

// Roots gives each account's root its certificate. An account's row is made empty when the account first needs a page over HTTPS
// (store.BlockRootEnsure: a block page or a Redirect through a location is written, or the certificate is asked for), and the hub,
// which holds block_root_key, fills it. The key of the root is derived at each use and written nowhere.
type Roots struct {
	Auth  *Authority
	Store RootStore
	Now   func() time.Time
	Log   *slog.Logger
	// Every is the gap between passes; zero means PassEvery. A test shortens it.
	Every time.Duration
}

// Start is the pass at the hub's start: every row is compared with the root this key gives its account, and a row of another key
// (a rotated block_root_key, 10.3) is issued again, so the next epoch finds a root that chains. It reports whether every row now
// holds the root of the present key. Run repeats it on the 5 s pass until it has said yes once, because Pass looks at empty rows
// only, and a row of the old key that failed here would otherwise wait for the next restart while every node asks for an
// intermediate it cannot be given (B7-r1-3, B7-r1-7). A repeat costs one read of the table and a write only for a row still wrong.
func (r *Roots) Start(ctx context.Context) (complete bool) {
	defer safego.Keep(r.Log, unitRoots)
	rows, err := r.Store.HubBlockRoots(ctx)
	if err != nil {
		r.warn(stepReadAtStart)
		return false
	}
	complete = true
	for _, row := range rows {
		want, err := r.Auth.RootSPKI(row.Tenant)
		if err != nil {
			r.warn(stepDerive)
			complete = false
			continue
		}
		if bytes.Equal(row.SPKI, want) {
			continue
		}
		if !r.issue(ctx, row.Tenant) {
			complete = false
		}
	}
	return complete
}

// Pass gives every empty row its certificate. It reads through the partial index of the empty rows, so its cost follows the
// accounts that wait and not every account that has a block page.
func (r *Roots) Pass(ctx context.Context) {
	defer safego.Keep(r.Log, unitRoots)
	ids, err := r.Store.HubBlockRootsEmpty(ctx)
	if err != nil {
		r.warn(stepRead)
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		r.issue(ctx, id)
	}
}

// Run is Start and then Pass every PassEvery until ctx ends. A Start that did not complete is run again before each Pass.
func (r *Roots) Run(ctx context.Context) {
	synced := r.Start(ctx)
	every := r.Every
	if every <= 0 {
		every = PassEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !synced {
				synced = r.Start(ctx)
			}
			r.Pass(ctx)
		}
	}
}

func (r *Roots) issue(ctx context.Context, tenant uuid.UUID) bool {
	root, err := r.Auth.IssueRoot(tenant, r.Now())
	if err != nil {
		r.warn(stepIssue)
		return false
	}
	if _, err := r.Store.HubBlockRootSet(ctx, tenant, root.DER, root.SPKI, root.NotBefore, root.NotAfter); err != nil {
		r.warn(stepWrite)
		return false
	}
	return true
}

// step names where a pass failed: a closed value, so a log line can carry it, and the one place the text is.
type step string

const (
	stepReadAtStart step = "read_at_start"
	stepRead        step = "read"
	stepDerive      step = "derive"
	stepIssue       step = "issue"
	stepWrite       step = "write"
)

// Valid reports membership.
func (s step) Valid() bool {
	switch s {
	case stepReadAtStart, stepRead, stepDerive, stepIssue, stepWrite:
		return true
	}
	return false
}

// warn logs a fixed line with the step: no tenant, key or error text, because a root's account and the secret it derives from are not
// for a log.
func (r *Roots) warn(s step) {
	if r.Log != nil {
		r.Log.Warn("block root pass failed", logattr.Enum("unit", unitRoots), logattr.Enum("step", s))
	}
}
