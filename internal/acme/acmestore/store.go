// Package acmestore is the certificate issuer's Store and Leaser over internal/store (p6-ops 5.10 item 1), run as
// ctrlz_worker. internal/acme opens no database; this is the one place that turns its seam into statements.
//
// Every method is one transaction. A method that writes an order or an account locks the row first and judges what it
// reads there, because the admin and the hub write beside the worker. Alerts have transactions of their own: they rank
// below the tables of the issuer (p6-ops 3.2), and an alert must not be held by a transaction that is about to fail. The
// grants and policies of migration 0117 are the boundary; nothing here asks for one more.
package acmestore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sweepbatch"
)

// The ceilings of the reads. Each sorts what must not be cut first (open orders, active rows, requests not done), so a
// long history is what a ceiling drops.
const (
	recentLimit     = 500
	certLimit       = 400 // the apply step's own ceiling (5.10 item 1)
	revocationLimit = 500
	// requeueLimit is far above the one order a worker runs at a time.
	requeueLimit = 100
)

// The batches of retention: the rows of one statement and the statements of one run.
const (
	sweepSize    = 500
	sweepBatches = 20
)

// PG is the issuer's store. Holder names this process in lease `acme` and must differ between two processes.
type PG struct {
	S      *store.Store
	Now    appclock.Func
	Holder string
	// PanelHost and AdminHost are the names the process was configured with, without a port: what the two services answer on
	// while domain_settings names none. The admin's cards use the same rule (nodeadmin.ChoiceHost).
	PanelHost, AdminHost string
	// Log keeps the line of a panic of the lease renewer; nil says nothing.
	Log *slog.Logger
	// RenewEvery is how often a held lease is renewed; zero is one minute. Only a test sets it.
	RenewEvery time.Duration
}

var (
	_ acme.Store  = (*PG)(nil)
	_ acme.Leaser = (*PG)(nil)
)

func (p *PG) do(ctx context.Context, fn func(store.GlobalTx) error) error {
	return p.S.WithGlobal(ctx, store.TxOpts{}, fn)
}

func (p *PG) now() time.Time { return appclock.Or(p.Now)() }

// ended says the stored state is one an order never leaves.
func ended(state string) bool {
	return state == string(acme.OrderDone) || state == string(acme.OrderFailed)
}

// Settings implements acme.Store.
func (p *PG) Settings(ctx context.Context) (out acme.Settings, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		s, err := g.AcmeSettingsGet()
		if err != nil {
			return err
		}
		ca, _ := acme.ParseCA(s.CA)
		out = acme.Settings{Enabled: s.Enabled, CA: ca, AutoPanel: s.AutoPanel, AutoAdmin: s.AutoAdmin, Sightings: sightingsOfRow(s.AcmeSightings)}
		return nil
	})
	return out, err
}

func sightingsOfRow(s store.AcmeSightings) acme.Sightings {
	out := acme.Sightings{CheckedAt: s.DNSCheckedAt,
		PanelFor: acme.SeenFor{CAA: s.CAAPanelSeenFor, CNAME: s.CNAMEPanelSeenFor},
		AdminFor: acme.SeenFor{CAA: s.CAAAdminSeenFor, CNAME: s.CNAMEAdminSeenFor}}
	out.Seen.Panel = acme.Sighting{CAA: s.CAAPanelSeenAt, CNAME: s.CNAMEPanelSeenAt, OtherCNAME: s.CNAMEPanelOther}
	out.Seen.Claim = acme.Sighting{CAA: s.CAAClaimSeenAt, CNAME: s.CNAMEClaimSeenAt, OtherCNAME: s.CNAMEClaimOther}
	out.Seen.Admin = acme.Sighting{CAA: s.CAAAdminSeenAt, CNAME: s.CNAMEAdminSeenAt, OtherCNAME: s.CNAMEAdminOther}
	return out
}

// SaveSightings implements acme.Store.
func (p *PG) SaveSightings(ctx context.Context, s acme.Sightings) error {
	panel, claim, admin := s.Seen.Panel, s.Seen.Claim, s.Seen.Admin
	return p.do(ctx, func(g store.GlobalTx) error {
		return g.AcmeSightingsSet(store.AcmeSightings{
			CAAPanelSeenAt: panel.CAA, CAAClaimSeenAt: claim.CAA, CAAAdminSeenAt: admin.CAA,
			CNAMEPanelSeenAt: panel.CNAME, CNAMEClaimSeenAt: claim.CNAME, CNAMEAdminSeenAt: admin.CNAME,
			CNAMEPanelOther: panel.OtherCNAME, CNAMEClaimOther: claim.OtherCNAME, CNAMEAdminOther: admin.OtherCNAME,
			CAAPanelSeenFor: s.PanelFor.CAA, CAAAdminSeenFor: s.AdminFor.CAA,
			CNAMEPanelSeenFor: s.PanelFor.CNAME, CNAMEAdminSeenFor: s.AdminFor.CNAME, DNSCheckedAt: s.CheckedAt,
		})
	})
}

func accountOfRow(r store.AcmeAccountSealed) (acme.Account, bool) {
	ca, ok := acme.ParseCA(r.CA)
	if !ok {
		return acme.Account{}, false
	}
	code, _ := acme.ParseCode(r.ErrorCode)
	return acme.Account{
		CA: ca, KeyCT: r.KeyCT, KidURL: r.KidURL, EABKid: r.EABKid, EABHMACCT: r.EABHMACCT, TermsURL: r.TermsURL,
		AcceptedTermsURL: r.AcceptedTermsURL, State: acme.AccountState(r.State), DeactivateRequested: r.DeactivateRequestedAt,
		ErrorCode: code, AcceptedAt: r.AcceptedAt,
	}, true
}

// ListAccounts implements acme.Store.
func (p *PG) ListAccounts(ctx context.Context) (out []acme.Account, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		rows, err := g.AcmeAccountsWorker()
		if err != nil {
			return err
		}
		out = out[:0]
		for _, r := range rows {
			if a, ok := accountOfRow(r); ok {
				out = append(out, a)
			}
		}
		return nil
	})
	return out, err
}

// SaveAccount implements acme.Store: the row is locked, merged by acme.MergeAccount and written, in one transaction.
func (p *PG) SaveAccount(ctx context.Context, read, next acme.Account) error {
	return p.do(ctx, func(g store.GlobalTx) error {
		rows, err := g.AcmeAccountsWorkerLock()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(rows, func(r store.AcmeAccountSealed) bool { return r.CA == string(next.CA) })
		if i < 0 {
			return errors.New("acmestore: the account row is not seeded")
		}
		cur, ok := accountOfRow(rows[i])
		if !ok {
			return errors.New("acmestore: the account row names no preset")
		}
		a := acme.MergeAccount(cur, read, next)
		found, err := g.AcmeAccountWorkerSet(string(a.CA), store.AcmeAccountWrite{
			KeyCT: a.KeyCT, KidURL: a.KidURL, TermsURL: a.TermsURL, AcceptedTermsURL: a.AcceptedTermsURL, State: string(a.State),
			DeactivateRequestedAt: a.DeactivateRequested, ErrorCode: string(a.ErrorCode),
		})
		if err != nil {
			return err
		}
		if !found {
			return errors.New("acmestore: the account row is gone")
		}
		return nil
	})
}

// ResetStuck implements acme.Store.
func (p *PG) ResetStuck(ctx context.Context) error {
	return p.do(ctx, func(g store.GlobalTx) error {
		_, err := g.AcmeOrdersRequeue(requeueLimit)
		return err
	})
}

func orderOfRow(r store.AcmeOrder) (acme.Order, bool) {
	kind, ok := certcheck.ParseKind(r.Kind)
	if !ok {
		return acme.Order{}, false
	}
	ca, _ := acme.ParseCA(r.CA)
	code, _ := acme.ParseCode(r.ErrorCode)
	o := acme.Order{
		ID: r.ID, CA: ca, Kind: kind, Purpose: acme.Purpose(r.Purpose), Names: r.Names, State: acme.OrderState(r.State),
		ErrorCode: code, ErrorDetail: r.ErrorDetail, MissingNodes: r.MissingNodes, CreatedAt: r.CreatedAt, FinishedAt: r.FinishedAt,
	}
	if r.CertificateID != uuid.Nil {
		id := r.CertificateID
		o.CertID = &id
	}
	if r.RequestedBy != uuid.Nil {
		by := r.RequestedBy
		o.RequestedBy = &by
	}
	if r.NextTryAt != nil {
		o.NextTryAt = *r.NextTryAt
	}
	return o, true
}

// NextOrder implements acme.Store.
func (p *PG) NextOrder(ctx context.Context, now time.Time) (out acme.Order, found bool, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		r, ok, err := g.AcmeOrderClaim(now)
		if err != nil || !ok {
			return err
		}
		out, found = orderOfRow(r)
		return nil
	})
	return out, found, err
}

// RecentOrders implements acme.Store: the newest first, which the run of failures of a set is counted along (5.4).
func (p *PG) RecentOrders(ctx context.Context, since time.Time) (out []acme.Order, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		rows, err := g.AcmeOrdersRecent(since, recentLimit)
		if err != nil {
			return err
		}
		out = out[:0]
		for _, r := range rows {
			if o, ok := orderOfRow(r); ok {
				out = append(out, o)
			}
		}
		return nil
	})
	slices.SortStableFunc(out, func(a, b acme.Order) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, err
}

// CreateOrder implements acme.Store.
func (p *PG) CreateOrder(ctx context.Context, o acme.NewOrder) (id uuid.UUID, err error) {
	var by uuid.UUID
	if o.RequestedBy != nil {
		by = *o.RequestedBy
	}
	err = p.do(ctx, func(g store.GlobalTx) error {
		var err error
		id, err = g.AcmeOrderQueue(string(o.Kind), string(o.Purpose), o.Names, by)
		return err
	})
	if errors.Is(err, store.ErrAcmeOrderOpen) {
		return uuid.Nil, acme.ErrOrderOpen
	}
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// UpdateOrder implements acme.Store. The row is locked and the named fields are merged into what it holds, so a field this
// package does not know (a code of a later release) is kept as it is.
func (p *PG) UpdateOrder(ctx context.Context, id uuid.UUID, u acme.OrderUpdate) error {
	return p.do(ctx, func(g store.GlobalTx) error {
		cur, err := g.AcmeOrderLock(id)
		if err != nil {
			return err
		}
		if ended(cur.State) {
			return acme.ErrOrderEnded
		}
		w := store.AcmeOrderUpdate{
			State: cur.State, CA: cur.CA, ErrorCode: cur.ErrorCode, ErrorDetail: cur.ErrorDetail, MissingNodes: cur.MissingNodes,
			CertificateID: cur.CertificateID, FinishedAt: cur.FinishedAt, NextTryAt: cur.NextTryAt,
		}
		if u.State != nil {
			w.State = string(*u.State)
		}
		if u.CA != nil {
			w.CA = string(*u.CA)
		}
		if u.ErrorCode != nil {
			w.ErrorCode = string(*u.ErrorCode)
		}
		if u.ErrorDetail != nil {
			w.ErrorDetail = *u.ErrorDetail
		}
		if u.MissingNodes != nil {
			w.MissingNodes = *u.MissingNodes
		}
		if u.NextTryAt != nil {
			w.NextTryAt = u.NextTryAt
		}
		if u.Finished != nil {
			w.FinishedAt = u.Finished
		}
		found, err := g.AcmeOrderSet(id, w)
		if err != nil {
			return err
		}
		if !found {
			return store.ErrNotFound
		}
		return nil
	})
}

// FinishOrder implements acme.Store (5.3 step 8): the order is locked and seen to be open, the certificate is inserted in
// the lowest free slot and the order ends done, all in one commit.
func (p *PG) FinishOrder(ctx context.Context, orderID uuid.UUID, c acme.NewCert) (id uuid.UUID, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		cur, err := g.AcmeOrderLock(orderID)
		if err != nil {
			return err
		}
		if ended(cur.State) {
			return acme.ErrOrderEnded
		}
		id, err = g.CertIssuedInsert(store.IssuedInsert{
			Kind: string(c.Kind), ChainPEM: c.ChainPEM, SealedKey: c.SealedKey, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
			Names: c.Names, ACMECA: string(c.CA),
		})
		if err != nil {
			return err
		}
		now := p.now()
		found, err := g.AcmeOrderSet(orderID, store.AcmeOrderUpdate{
			State: string(acme.OrderDone), CA: cur.CA, MissingNodes: cur.MissingNodes, CertificateID: id, FinishedAt: &now, NextTryAt: cur.NextTryAt,
		})
		if err != nil {
			return err
		}
		if !found {
			return store.ErrNotFound
		}
		return nil
	})
	if errors.Is(err, store.ErrCertSlotsFull) {
		return uuid.Nil, acme.ErrSlotsFull
	}
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// ActiveIssuedCount implements acme.Store.
func (p *PG) ActiveIssuedCount(ctx context.Context, kind certcheck.Kind) (n int, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		var err error
		n, err = g.CertSlotsUsed(string(kind))
		return err
	})
	return n, err
}

// AddChallenge implements acme.Store.
func (p *PG) AddChallenge(ctx context.Context, c acme.NewChallenge) (id uuid.UUID, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		var err error
		id, err = g.AcmeChallengeInsert(c.OrderID, c.FQDN, c.Value, c.ExpiresAt)
		return err
	})
	return id, err
}

// Challenge implements acme.Store. The value is not read back: the issuer wrote it and asks only what the hub answered.
func (p *PG) Challenge(ctx context.Context, id uuid.UUID) (out acme.Challenge, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		c, err := g.AcmeChallengeGet(id)
		if err != nil {
			return err
		}
		out = acme.Challenge{ID: c.ID, OrderID: c.OrderID, FQDN: c.FQDN, ExpiresAt: c.ExpiresAt, Needed: c.Needed, ReadyAt: c.ReadyAt}
		return nil
	})
	return out, err
}

// NodesNotSeen implements acme.Store.
func (p *PG) NodesNotSeen(ctx context.Context, id uuid.UUID) (out []uuid.UUID, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		c, err := g.AcmeChallengeGet(id)
		if err != nil {
			return err
		}
		acks, err := g.AcmeAcks(id)
		if err != nil {
			return err
		}
		seen := map[uuid.UUID]bool{}
		for _, a := range acks {
			seen[a.NodeID] = a.SeenAt != nil
		}
		out = out[:0]
		for _, n := range c.Needed {
			if !seen[n] {
				out = append(out, n)
			}
		}
		return nil
	})
	return out, err
}

// Domains implements acme.Store: the zones and hosts the admin's cards use.
func (p *PG) Domains(ctx context.Context) (out acme.Domains, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		d, err := g.DomainGet()
		if err != nil {
			return err
		}
		zones := nodeadmin.DomainState{DNSZone: d.DNSZone, PrevDNSZone: d.PrevDNSZone, TransitionUntil: d.TransitionUntil}
		out = acme.Domains{
			LiveZones:        zones.LiveZones(p.now()),
			CurrentZone:      d.DNSZone,
			PanelHost:        nodeadmin.ChoiceHost(d.PanelHost, d.AppliedPanelHost, p.PanelHost),
			AdminHost:        nodeadmin.ChoiceHost(d.AdminHost, d.AppliedAdminHost, p.AdminHost),
			AppliedPanelCert: d.AppliedPanelCertID,
			AppliedAdminCert: d.AppliedAdminCertID,
			AppliedClaimCert: d.AppliedClaimCertID,
			ChosenPanel:      acme.Choice{ID: d.PinnedPanelCertID, At: d.PinnedPanelAt},
			ChosenAdmin:      acme.Choice{ID: d.PinnedAdminCertID, At: d.PinnedAdminAt},
		}
		return nil
	})
	return out, err
}

// CertRows implements acme.Store.
func (p *PG) CertRows(ctx context.Context) (out []acme.CertRow, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		rows, err := g.AcmeCerts(certLimit)
		if err != nil {
			return err
		}
		out = out[:0]
		for _, r := range rows {
			kind, ok := certcheck.ParseKind(r.Kind)
			if !ok {
				continue
			}
			ca, _ := acme.ParseCA(r.ACMECA)
			out = append(out, acme.CertRow{
				ID: r.ID, Kind: kind, Source: acme.Source(r.Source), State: r.State, ChainPEM: r.ChainPEM, ACMECA: ca,
				ARIStart: r.AriStart, IssueSlot: r.IssueSlot, CreatedAt: r.CreatedAt,
			})
		}
		return nil
	})
	return out, err
}

// SetCertState implements acme.Store. The grants let the worker move an issued row and no other.
func (p *PG) SetCertState(ctx context.Context, id uuid.UUID, state string) error {
	return p.do(ctx, func(g store.GlobalTx) error {
		found, err := g.CertSetState(id, state)
		if err != nil {
			return err
		}
		if !found {
			return store.ErrNotFound
		}
		return nil
	})
}

// SetARIStart implements acme.Store.
func (p *PG) SetARIStart(ctx context.Context, id uuid.UUID, at time.Time) error {
	return p.do(ctx, func(g store.GlobalTx) error {
		_, err := g.CertSetAriStart(id, &at)
		return err
	})
}

// Revocations implements acme.Store.
func (p *PG) Revocations(ctx context.Context, doneSince time.Time) (out []acme.Revocation, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		rows, err := g.AcmeRevocations(doneSince, revocationLimit)
		if err != nil {
			return err
		}
		out = out[:0]
		for _, r := range rows {
			code, _ := acme.ParseCode(r.ErrorCode)
			rv := acme.Revocation{CertID: r.CertificateID, Reason: acme.RevokeReason(r.Reason), CreatedAt: r.CreatedAt, DoneAt: r.DoneAt, ErrorCode: code}
			if r.NextTryAt != nil {
				rv.NextTryAt = *r.NextTryAt
			}
			out = append(out, rv)
		}
		return nil
	})
	return out, err
}

// UpdateRevocation implements acme.Store.
func (p *PG) UpdateRevocation(ctx context.Context, r acme.Revocation) error {
	var next *time.Time
	if !r.NextTryAt.IsZero() {
		next = &r.NextTryAt
	}
	return p.do(ctx, func(g store.GlobalTx) error {
		found, err := g.RevocationOutcome(r.CertID, next, r.DoneAt, string(r.ErrorCode))
		if err != nil {
			return err
		}
		if !found {
			return store.ErrNotFound
		}
		return nil
	})
}

// classCertificate is the row of update_status the issuer owns.
const classCertificate = "certificate"

// SaveStatus implements acme.Store: the row is read, merged by acme.MergeStatus and written only when a value differs. The
// version and release columns are written empty, which is what they are for this class (5.10 item 7); `enabled` is not named by
// the statement. No row lock: lease `acme` leaves one writer of the row, and the update engine skips the class.
func (p *PG) SaveStatus(ctx context.Context, next acme.ClassStatus) error {
	return p.do(ctx, func(g store.GlobalTx) error {
		rows, err := g.UpdateStatusAll()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(rows, func(r store.UpdateClass) bool { return r.Class == classCertificate })
		if i < 0 {
			return errors.New("acmestore: the certificate row of update_status is not seeded")
		}
		row := rows[i]
		code, known := acme.ParseCode(row.LastError)
		out, changed := acme.MergeStatus(acme.ClassStatus{
			State: acme.ClassState(row.State), Online: row.Online, LastOKAt: row.LastOKAt, LastTryAt: row.LastTryAt, NextTryAt: row.NextTryAt,
			Failures: row.Failures, LastError: code,
		}, next)
		// A stored word that is on no list reads as no code above, so it is compared here or it would never be replaced.
		stray := (row.LastError != "" && !known) || row.ActiveVersion != nil || row.AvailableVersion != "" || row.AvailableNote != ""
		if !changed && !stray {
			return nil
		}
		found, err := g.UpdateStatusSet(store.UpdateClass{
			Class: classCertificate, State: string(out.State), Online: out.Online, LastError: string(out.LastError),
			LastTryAt: out.LastTryAt, LastOKAt: out.LastOKAt, NextTryAt: out.NextTryAt, Failures: out.Failures,
		})
		if err != nil {
			return err
		}
		if !found {
			return errors.New("acmestore: the certificate row of update_status is gone")
		}
		return nil
	})
}

// Sweep implements acme.Store: ended orders past OrderKeep, then challenges past ChallengeKeep, in bounded batches.
func (p *PG) Sweep(ctx context.Context, now time.Time) error {
	plan := sweepbatch.Plan{Size: sweepSize, Max: sweepBatches}
	_, err := sweepbatch.Drain(ctx, plan, func(ctx context.Context, size int) (int, bool, error) {
		var n int64
		err := p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			var err error
			n, err = g.AcmeOrdersDeleteOldBatch(now.Add(-acme.OrderKeep), size)
			return err
		})
		return int(n), int(n) == size, err
	})
	if err != nil {
		return fmt.Errorf("acmestore: ended orders: %w", err)
	}
	_, err = sweepbatch.Drain(ctx, plan, func(ctx context.Context, size int) (int, bool, error) {
		var n int64
		err := p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			var err error
			n, err = g.AcmeChallengesDeleteExpiredBatch(now.Add(-acme.ChallengeKeep), size)
			return err
		})
		return int(n), int(n) == size, err
	})
	if err != nil {
		return fmt.Errorf("acmestore: expired challenges: %w", err)
	}
	return nil
}
