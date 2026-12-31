package admincli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/throttle"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// UserTools is what `ctrlz unlock-user` works with: the api role's store and key ring (see app.ConnectUser).
type UserTools struct {
	Store *store.Store
	Keys  *keyring.Ring
	Close func()
}

// openUser is the default Env.OpenUser: it connects from the environment of the api container.
func openUser(getenv func(string) string) func(ctx context.Context) (*UserTools, error) {
	return func(ctx context.Context) (*UserTools, error) {
		_, ring, st, err := app.ConnectUser(ctx, getenv)
		if err != nil {
			return nil, err
		}
		return &UserTools{Store: st, Keys: ring, Close: st.Close}, nil
	}
}

// RunUnlockUser is `ctrlz unlock-user TENANT` (p7-admin-ops 5.8, D64): it clears the login throttle of a locked-out account. The throttle keys
// of a tenant's users are MACs under auth_mac, which the admin service does not hold, so this is a console act, run in the api container by
// `sudo ctrlz unlock-user TENANT` on the host (which writes `audit-note user.unlock` first). It returns the process exit code.
func RunUnlockUser(ctx context.Context, args []string, env Env) int {
	env = env.withDefaults()
	return finish(env, runUnlockUser(ctx, env, args))
}

func runUnlockUser(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "unlock-user")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("unlock-user needs the tenant id")
	}
	tenant, err := uuid.Parse(pos[0])
	if err != nil {
		return usageErr("unlock-user: the tenant id is not a UUID")
	}
	t, err := env.OpenUser(ctx)
	if err != nil {
		return err
	}
	if t.Close != nil {
		defer t.Close()
	}
	// The owner's phone and id, read as the tenant. A tenant that does not exist finds no user.
	var owner store.AccountOwner
	var found bool
	if err := t.Store.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (err error) {
		owner, found, err = tx.AccountOwner()
		return err
	}); err != nil {
		return err
	}
	if !found {
		return errors.New("no such account")
	}
	svc := throttle.NewUser(t.Store.Auth(), t.Keys)
	// The row comes first and the clear only follows a row that committed: the scopes are reset one by one outside any transaction, so a row
	// written after them could be lost to a crash or a lost connection between the two and leave a lock-out lifted with no trace, which is the
	// hole the audit exists to close (rule console-state-change-is-audited). A clear that then fails half way still has its row.
	auditErr := t.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		return audit.Tenant(tx, uuid.Nil, netip.Addr{}, audit.ThrottleCleared{Scopes: svc.OwnerScopeCount()})
	})
	if auditErr != nil {
		return errors.New("the throttle clear could not be recorded in the account's audit log, so nothing was cleared")
	}
	if _, clearErr := svc.UnlockOwner(ctx, throttle.Who{Phone: owner.Phone, User: owner.ID, Tenant: tenant}); clearErr != nil {
		// The lock-out itself is not cleared (or not all of it): that is a failed unlock. No error text: it may name a key.
		return errors.New("the login throttle could not be cleared")
	}
	fmt.Fprintln(env.Stdout, "unlocked")
	return nil
}
