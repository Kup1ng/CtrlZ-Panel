package profiles

import (
	"errors"

	"github.com/google/uuid"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The branded block page of a profile (docs/specs/p4b-proxy.md 10.5, 13.2). Writing the row goes through the guard like any
// other content of a profile, so a locked profile refuses it and the compiler is told once.

// The unblock modes of the API, which are the values of block_pages.unblock_mode.
const (
	UnblockNone    = "none"
	UnblockDefault = "default"
	UnblockCustom  = "custom"
)

// BlockPageIn is a whole page: PUT replaces the row, so an absent member clears it.
type BlockPageIn struct {
	Title       string
	Message     string
	LogoAssetID uuid.UUID // Nil: no logo
	UnblockMode string
	UnblockURL  string
}

// unblockWire maps the mode names of the API to the wire enum the node reads.
func unblockWire(mode string) (policyv1.UnblockMode, bool) {
	switch mode {
	case UnblockNone:
		return policyv1.UnblockMode_UNBLOCK_MODE_NONE, true
	case UnblockDefault:
		return policyv1.UnblockMode_UNBLOCK_MODE_REQUEST, true
	case UnblockCustom:
		return policyv1.UnblockMode_UNBLOCK_MODE_URL, true
	}
	return 0, false
}

// checkBlockPage is ValidateBlockPage of the wire package, run on each part alone so that a refusal names its field. The
// wire validator is the one the node trusts, so the text rules and the https-only link are written once.
func checkBlockPage(in BlockPageIn) []Field {
	var fs []Field
	page := func(b *policyv1.BlockPage) error {
		// The check wants a profile id and a mode; neither is the subject of a probe of the text.
		b.ProfileId = make([]byte, 16)
		if b.UnblockMode == policyv1.UnblockMode_UNBLOCK_MODE_UNSPECIFIED {
			b.UnblockMode = policyv1.UnblockMode_UNBLOCK_MODE_NONE
		}
		return wire.ValidateBlockPage(b)
	}
	if page(&policyv1.BlockPage{Title: in.Title}) != nil {
		fs = append(fs, Field{"/title", CodeInvalid})
	}
	if page(&policyv1.BlockPage{Message: in.Message}) != nil {
		fs = append(fs, Field{"/message", CodeInvalid})
	}
	mode, ok := unblockWire(in.UnblockMode)
	if !ok {
		return append(fs, Field{"/unblock_mode", CodeInvalid})
	}
	if page(&policyv1.BlockPage{UnblockMode: mode, UnblockUrl: in.UnblockURL}) != nil {
		code := CodeInvalid
		if mode == policyv1.UnblockMode_UNBLOCK_MODE_URL && in.UnblockURL == "" {
			code = CodeRequired
		}
		fs = append(fs, Field{"/unblock_url", code})
	}
	return fs
}

// SetBlockPage writes the page row of the profile. The logo must be an asset of this tenant: another tenant's id is the
// same refusal as a missing one, and no asset is written here (assets.Store is the only writer of that table).
func (e *Env) SetBlockPage(tx store.Tx, profile uuid.UUID, in BlockPageIn) (store.BlockPageRow, error) {
	if fs := checkBlockPage(in); len(fs) > 0 {
		// The profile is looked at first, so a request for a profile that is not the caller's is a 404 whatever its body.
		if _, ok, err := tx.ProfileGet(profile); err != nil {
			return store.BlockPageRow{}, err
		} else if !ok {
			return store.BlockPageRow{}, notFound()
		}
		return store.BlockPageRow{}, invalid(fs...)
	}
	w, err := e.begin(tx, profile, 0)
	if err != nil {
		return store.BlockPageRow{}, err
	}
	if in.LogoAssetID != uuid.Nil {
		ok, err := tx.AssetExists(in.LogoAssetID)
		if err != nil {
			return store.BlockPageRow{}, err
		}
		if !ok {
			return store.BlockPageRow{}, invalid(Field{"/logo_asset_id", CodeInvalid})
		}
	}
	row := store.BlockPageRow{LogoAssetID: in.LogoAssetID, Title: in.Title, Message: in.Message, UnblockMode: in.UnblockMode, UnblockURL: in.UnblockURL}
	if err := tx.BlockPageSet(w.pw, row); err != nil {
		// A 23503 here is the logo deleted by the daily asset sweep between AssetExists and the write: the same answer as a
		// logo that was never there, not a 500.
		if in.LogoAssetID != uuid.Nil && errors.Is(err, store.ErrConstraint) {
			return store.BlockPageRow{}, invalid(Field{"/logo_asset_id", CodeInvalid})
		}
		return store.BlockPageRow{}, err
	}
	if err := w.mark(); err != nil {
		return store.BlockPageRow{}, err
	}
	out, _, err := tx.BlockPage(profile)
	return out, err
}

// AllowName is the Allow of an unblock request (10.5): a Bypass rule for the name through the guard, and an existing rule
// of that key becomes Bypass and enabled. expires is "" for no end, or one of the expiries of a rule (1h, 1d, 1w, 1m).
func (e *Env) AllowName(tx store.Tx, profile uuid.UUID, qname, expires string) (store.RuleRow, error) {
	p, err := parse(qname)
	if err != nil {
		return store.RuleRow{}, invalid(Field{"/qname", PatternCode(err)})
	}
	exist, err := tx.RulesByKeys(profile, []string{p.key})
	if err != nil {
		return store.RuleRow{}, err
	}
	bypass := Act{Action: "bypass"}
	if len(exist) > 0 {
		on := true
		patch := RulePatch{Act: &bypass, Enabled: &on}
		if expires != "" {
			patch.Expiry = &Expiry{In: expires}
		} else {
			patch.Clear = []string{"expires"}
		}
		return e.UpdateRule(tx, profile, exist[0].ID, patch)
	}
	rows, err := e.CreateRules(tx, profile, RuleIn{Patterns: []string{qname}, Act: bypass, Expiry: Expiry{In: expires}})
	if err != nil || len(rows) != 1 {
		return store.RuleRow{}, err
	}
	return rows[0], nil
}
