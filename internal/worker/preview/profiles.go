package preview

import (
	"context"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ProfileSource reads what a profile compiles from (9.2 step 3). found is false for a profile that is not the tenant's. With all set it
// also lists the table wires (filter wire << 16 | mode wire) of every filter any profile of the tenant has on, which the evaluator
// needs open: the other profile of a pair may have a filter that decides before the previewed one does.
type ProfileSource interface {
	Profile(ctx context.Context, tenant, id uuid.UUID, all bool) (pd *compiler.ProfileData, maps *store.CompilerMaps, wires []uint32, found bool, err error)
	// AnySourceRule says whether any profile of the tenant has an enabled rule by source country. The evaluator runs a pair as one
	// stack, so the other profile of a pair needs the clients' countries as much as the previewed one (9.2 step 2).
	AnySourceRule(ctx context.Context, tenant uuid.UUID) (bool, error)
}

// storeProfiles reads in one repeatable-read snapshot of the tenant, so the profile and the ids it names are one picture.
type storeProfiles struct{ st *store.Store }

func (s storeProfiles) Profile(ctx context.Context, tenant, id uuid.UUID, all bool) (pd *compiler.ProfileData, maps *store.CompilerMaps, wires []uint32, found bool, err error) {
	err = s.st.WithTenant(ctx, tenant, store.TxOpts{Isolation: store.RepeatableRead, ReadOnly: true}, func(tx store.Tx) error {
		var err error
		if pd, maps, found, err = compiler.ReadProfile(tx, id); err != nil || !found || !all {
			return err
		}
		rows, err := tx.CompilerFilters()
		if err != nil {
			return err
		}
		for _, f := range rows {
			if !f.Enabled {
				continue
			}
			fw, ok := maps.Filters[f.FilterID]
			if !ok {
				continue
			}
			if mw, ok := modeWire(maps.Modes[f.FilterID], f.Mode); ok {
				wires = append(wires, uint32(fw)<<16|uint32(mw))
			}
		}
		return nil
	})
	return pd, maps, wires, found, err
}

// AnySourceRule implements ProfileSource.
func (s storeProfiles) AnySourceRule(ctx context.Context, tenant uuid.UUID) (yes bool, err error) {
	err = s.st.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (e error) {
		yes, e = tx.PreviewHasSourceRule()
		return e
	})
	return yes, err
}
