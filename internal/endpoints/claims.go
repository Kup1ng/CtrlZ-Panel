package endpoints

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/claimlink"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The routes' half of the Plain DNS claims by link (docs/specs/p3-endpoints.md 4.6 and 7.5, D82). The rule of a claim is the SQL of
// ctrlz_fn.ip_claim_link; this file takes the Endpoint's row before calling it (spec 3.7 step 5: a claim function is called only
// after its caller's Endpoint lock), maps its outcomes to the refusals of 7.5, and writes the notices after the commit.
// No code of P3 writes ip_claims by any other path than the functions of PS 8, the owner's delete (ip_claim_release) and the toggle
// of auto_delete.

func (e *Env) lockEndpoint(tx store.Tx, endpoint uuid.UUID) error {
	found, err := tx.EndpointsLock([]uuid.UUID{endpoint})
	if err != nil {
		return err
	}
	if len(found) != 1 {
		return notFound()
	}
	return nil
}

// errUnexpected is an outcome of a database function that the code does not know: the handler answers 500 internal. A function,
// not a variable: a package-level error would be state.
func errUnexpected() error {
	return errors.New("endpoints: a database function answered an outcome the code does not know")
}

// ReleaseClaim releases a claim of the Endpoint (4.6 Routes): the delete button beside an address, a /32 or a range. The claim was a
// Plain DNS identity, so its devices lose their filtering, and the lock passwords of 3.3 are asked for the profiles they lose: the
// stack of the identity is read before and after, the claim being absent from the second. The mark is written for every release:
// the function does not return the prior state and a mark is idempotent. record, when set, writes the audit row in the same transaction
// (as RotateClaimLink does): a release that commits without its row, or a row for one that rolled back, would leave the trail wrong.
func (e *Env) ReleaseClaim(ctx context.Context, st *store.Store, tenant uuid.UUID, opts store.TxOpts, a Auth, endpoint, claim uuid.UUID, record func(tx store.Tx) error) error {
	return e.Run(ctx, st, tenant, opts, a, func(tx store.Tx, g *Guard) error {
		if err := g.Begin(tx, []uuid.UUID{endpoint}); err != nil {
			return err
		}
		if err := e.lockEndpoint(tx, endpoint); err != nil {
			return err
		}
		if _, ok, err := tx.ClaimGet(endpoint, claim); err != nil {
			return err
		} else if !ok {
			return notFound()
		}
		before, err := g.Inputs(tx, []uuid.UUID{endpoint})
		if err != nil {
			return err
		}
		outcome, err := tx.IPClaimRelease(claim)
		if err != nil {
			return err
		}
		switch outcome {
		case "released":
		case "suspended":
			return &Error{Kind: KindIPSuspended}
		case "not_found":
			return notFound()
		default:
			return errUnexpected()
		}
		after, err := g.Inputs(tx, []uuid.UUID{endpoint})
		if err != nil {
			return err
		}
		if err := g.Check(tx, before, after); err != nil {
			return err
		}
		if record != nil {
			if err := record(tx); err != nil {
				return err
			}
		}
		return store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID())
	})
}

// SetAutoDelete turns the auto-delete toggle of one claim on or off (owner answer 73). It changes no claim, so nothing is compiled.
func (e *Env) SetAutoDelete(ctx context.Context, st *store.Store, tenant uuid.UUID, opts store.TxOpts, endpoint, claim uuid.UUID, on bool) (store.ClaimRow, error) {
	var out store.ClaimRow
	err := e.Plain(ctx, st, tenant, opts, func(tx store.Tx) error {
		if err := e.lockEndpoint(tx, endpoint); err != nil {
			return err
		}
		found, err := tx.ClaimSetAutoDelete(endpoint, claim, on)
		if err != nil {
			return err
		}
		if !found {
			return notFound()
		}
		c, ok, err := tx.ClaimGet(endpoint, claim)
		if err != nil {
			return err
		}
		if !ok {
			return errUnexpected()
		}
		out = c
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------------------
// The link itself (7.5 Stored).

// LinkOut is a claim link as the IPs page reads it. Value is the zero secret while the Endpoint has no link.
type LinkOut struct {
	Value     secret.String
	CreatedAt time.Time
}

// Has says whether the Endpoint has a link.
func (l LinkOut) Has() bool { return !l.Value.IsZero() }

// claimLinkAAD binds the sealed value to its Endpoint and tells it from the DoH token's ciphertext, which sits under the same
// domain and the same row: a ciphertext copied from one column to the other does not open.
func claimLinkAAD(endpoint uuid.UUID) keyring.Context {
	return keyring.RowContext([]uuid.UUID{endpoint}, "claim_link")
}

// MakeClaimLink gives the Endpoint a new link in the caller's transaction, replacing any it had, and returns it. The old value ends
// at once and every claim stays (owner question 71). It is called by Create for a new Endpoint and by the rotate route.
func (e *Env) MakeClaimLink(tx store.Tx, endpoint uuid.UUID) (LinkOut, error) {
	if e.ClaimLinks == nil || e.Keys == nil {
		return LinkOut{}, errors.New("endpoints: no claim link signer")
	}
	// A value collides with another Endpoint's with probability 2^-80; the retry only keeps a constraint violation from ever being a 500.
	for range 3 {
		value, key, err := e.ClaimLinks.Mint()
		if err != nil {
			return LinkOut{}, err
		}
		ct, err := e.Keys.Seal(keyring.DomainDOHToken, claimLinkAAD(endpoint), []byte(value.Reveal()))
		if err != nil {
			return LinkOut{}, errors.New("endpoints: seal claim link")
		}
		at := e.now()
		err = tx.ClaimLinkSet(endpoint, claimlink.Hash(value.Reveal()), ct, int16(key), at)
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		if err != nil {
			return LinkOut{}, err
		}
		return LinkOut{Value: value, CreatedAt: at}, nil
	}
	return LinkOut{}, errors.New("endpoints: no free claim link value")
}

// GetClaimLink unseals the Endpoint's link (GET /endpoints/{id}/claim-link). It is the one route that returns the value.
func (e *Env) GetClaimLink(ctx context.Context, st *store.Store, tenant uuid.UUID, endpoint uuid.UUID) (LinkOut, error) {
	var out LinkOut
	err := st.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		out = LinkOut{}
		l, found, err := tx.ClaimLinkGet(endpoint)
		if err != nil {
			return err
		}
		if !found {
			return notFound()
		}
		if l.Hash == nil {
			return nil
		}
		if e.Keys == nil {
			return errors.New("endpoints: no key ring")
		}
		plain, err := e.Keys.Open(keyring.DomainDOHToken, claimLinkAAD(endpoint), l.CT)
		if err != nil {
			return err
		}
		defer plain.Wipe()
		out = LinkOut{Value: secret.New(string(plain.Reveal())), CreatedAt: l.At}
		return nil
	})
	return out, err
}

// RotateClaimLink makes the Endpoint's first link or replaces it (POST /endpoints/{id}/claim-link:rotate). It changes no claim.
func (e *Env) RotateClaimLink(ctx context.Context, st *store.Store, tenant uuid.UUID, opts store.TxOpts, endpoint uuid.UUID, record func(tx store.Tx) error) (LinkOut, error) {
	var out LinkOut
	err := e.Plain(ctx, st, tenant, opts, func(tx store.Tx) error {
		if err := e.lockEndpoint(tx, endpoint); err != nil {
			return err
		}
		l, err := e.MakeClaimLink(tx, endpoint)
		if err != nil {
			return err
		}
		out = l
		// The audit row goes in this transaction: a rotation that commits without its row, or a row for a rotation that rolled back,
		// would leave the trail of a leaked link wrong.
		if record != nil {
			return record(tx)
		}
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------------------
// The public press (7.5 steps 5 to 8).

// ClaimLinkLookup finds the Endpoint a value whose tag checked belongs to. found is false for a value no Endpoint holds, which the
// route puts in the dead set; a tenant that is not active is found and answered like an unknown value by the caller.
func (e *Env) ClaimLinkLookup(ctx context.Context, st *store.Store, canonical string) (store.ClaimLinkInfo, bool, error) {
	return st.Auth().ClaimLinkByHash(ctx, claimlink.Hash(canonical))
}

// PressOut is a confirmed press: the outcome, the address linked and the two Legacy DNS addresses to set on the device.
type PressOut struct {
	Outcome string // linked or already_linked
	Address netip.Addr
	Legacy  []netip.Addr // primary then fallback; a slice because the by-value lint refuses an array in a result
}

// PressClaimLink is the confirmed press of a claim link from address (4.6, 7.5 step 8). It locks the Endpoint, reads the link's hash
// again (a rotation since the lookup is the 404), calls ip_claim_link and marks the tenant's endpoint_set when a claim was written.
// The notices of the press are written after the commit, each in a transaction of its own: a failure to write one is not a failure of
// the press, and notifications rank below ip_claims in the lock order, so none could be written inside it.
func (e *Env) PressClaimLink(ctx context.Context, st *store.Store, opts store.TxOpts, info store.ClaimLinkInfo, canonical string, address netip.Addr) (PressOut, error) {
	var out PressOut
	var res store.IPLinkResult
	hash := claimlink.Hash(canonical)
	err := pressRetried(func() error {
		return e.public(ctx, st, info.TenantID, opts, func(tx store.Tx) error {
			out, res = PressOut{}, store.IPLinkResult{}
			if err := e.lockEndpoint(tx, info.EndpointID); err != nil {
				return err
			}
			l, found, err := tx.ClaimLinkGet(info.EndpointID)
			if err != nil {
				return err
			}
			if !found || string(l.Hash) != string(hash) {
				return notFound()
			}
			r, err := tx.IPClaimLink(info.EndpointID, address)
			if err != nil {
				return err
			}
			res = r
			switch r.Outcome {
			case "active":
				if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
					return err
				}
				out.Outcome = "linked"
			case "already_active":
				out.Outcome = "already_linked"
			case "legacy_off":
				return &Error{Kind: KindLegacyOff}
			case "endpoint_disabled":
				return &Error{Kind: KindEndpointDisabled}
			case "suspended":
				return &Error{Kind: KindIPSuspended}
			case "unavailable", "invalid_address", "unsupported", "node_address":
				return &Error{Kind: KindIPUnavailable}
			case "quota_exceeded":
				return invalid(Field{"max_ip_claims", CodeExceeded})
			case "not_found":
				return notFound()
			default:
				return errUnexpected()
			}
			out.Address = address.Unmap()
			pairs, err := tx.EndpointPairIPs()
			if err != nil {
				return err
			}
			for _, p := range pairs {
				if p.EndpointID == info.EndpointID {
					out.Legacy = []netip.Addr{p.PrimaryDNSIP, p.FallbackDNSIP}
				}
			}
			return nil
		})
	})
	if err != nil {
		return PressOut{}, err
	}
	if res.Outcome == "active" {
		e.noticeLinked(ctx, st, info, res, address.Unmap())
	}
	return out, nil
}

// The kinds of the notices of a press (P3 4.6 Notices). None names the other tenant, its Endpoint or its account, and none is
// sent by SMS.
const (
	NoticeClaimLinked   = "ip_claim_linked"
	NoticeClaimMoved    = "ip_claim_moved"
	NoticeRangeReleased = "claim_range_released"
)

// noticeLinked writes ip_claim_linked to the tenant of the Endpoint and, when the press moved a claim, one notice to the tenant
// moved from: ip_claim_moved for a single address, which is the presser's own, and claim_range_released for a range (only a
// deleting account's, 4.6), which names the range that is gone and never the presser's address: that is another customer's, and a
// deletion can still be undone. Each is one row per Endpoint, address and clock hour: the notice key holds all three and meets the unique key of the notifications table, so the same
// address pressed in a loop writes one row, while a second address of the hour is told as its own row (a leaked link pressed from a new
// address must not hide behind the owner's familiar one). The rows are bounded by the Endpoint's press budget (claim-link-endpoint). The
// notifications grant of the tenant role has no UPDATE of params, so an address cannot be appended to an earlier row. Failures are not
// retried: the claim is what matters, and the owner sees it in the list.
func (e *Env) noticeLinked(ctx context.Context, st *store.Store, info store.ClaimLinkInfo, res store.IPLinkResult, addr netip.Addr) {
	bg := context.WithoutCancel(ctx)
	at := e.now()
	hour := strconv.FormatInt(at.Unix()/3600, 10)
	// what is the address or the range the row is about; it is part of the key and it is the text of the params member named as.
	params := func(endpoint uuid.UUID, as, what string) map[string]string {
		return map[string]string{"key": endpoint.String() + ":" + hour + ":" + what, "endpoint_id": endpoint.String(), as: what, "at": at.UTC().Format(time.RFC3339)}
	}
	_ = st.WithTenant(bg, info.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		return tx.NotificationAddKeyed(NoticeClaimLinked, "info", params(info.EndpointID, "address", addr.String()))
	})
	if res.MovedTenant == uuid.Nil {
		return
	}
	_ = st.WithTenant(bg, res.MovedTenant, store.TxOpts{}, func(tx store.Tx) error {
		was, found, err := tx.ClaimCIDR(res.MovedClaim)
		if err != nil || !found {
			return err
		}
		if was.Bits() < was.Addr().BitLen() {
			return tx.NotificationAddKeyed(NoticeRangeReleased, "warning", params(res.MovedEndpoint, "cidr", was.String()))
		}
		p := params(res.MovedEndpoint, "address", addr.String())
		if res.MovedTenant == info.TenantID {
			// Inside one account the notice names the Endpoint that took it (4.6 Notices); across accounts it names nobody.
			p["to_endpoint_id"] = info.EndpointID.String()
		}
		return tx.NotificationAddKeyed(NoticeClaimMoved, "warning", p)
	})
}

// pressRetried runs a press once more when it met an exclusion violation (23P01: it raced a range or another press for the address) and
// answers ip_unavailable when the second try fails the same way or a deadlock (40P01) outlasted the retry public() already made (P3
// 7.5 step 8). The press is one transaction, so a try that failed left nothing behind.
func pressRetried(run func() error) error {
	err := run()
	if errors.Is(err, store.ErrConflict) {
		err = run()
	}
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrRetry) {
		return &Error{Kind: KindIPUnavailable}
	}
	return err
}
