package adminapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The certificates of the web hosts (p6-ops 5.11 items 3 and 5): which of the panel, claim and admin hosts serves what, and the
// owner's choice of an uploaded row. A chosen row wins over every other, so a renewal never replaces it. Only the mark is
// written here: the apply step on the host reads it at its next run.

// webKindOf is a kind a choice can be made for: the two of the web hosts.
func webKindOf(s string) (certcheck.Kind, bool) {
	k, ok := certcheck.ParseKind(s)
	return k, ok && (k == certcheck.Panel || k == certcheck.Admin)
}

// pinnedCert is the owner's choice of a web kind, nil for the automatic rule.
func pinnedCert(kind certcheck.Kind, d store.DomainSettings) *uuid.UUID {
	switch kind {
	case certcheck.Panel:
		return d.PinnedPanelCertID
	case certcheck.Admin:
		return d.PinnedAdminCertID
	}
	return nil
}

// pickFor is the row the apply step would put on a host of a web kind now, or nil when none passes (p4-nodes 4.3). It adds to the
// rows what the apply step adds: the revocation flag (p6-ops 5.5), without which the two choose different rows and apply_pending
// never falls, and the owner's mark (5.11).
func (s *Server) pickFor(rows []store.CertRow, revoked map[uuid.UUID]bool, kind certcheck.Kind, host string, pin *uuid.UUID, now time.Time) *uuid.UUID {
	in := make([]certcheck.Row, len(rows))
	for i, r := range rows {
		in[i] = certcheck.Row{ID: r.ID, State: r.State, ChainPEM: r.ChainPEM, Revoked: revoked[r.ID], Preferred: pin != nil && *pin == r.ID}
	}
	row, _, ok := certcheck.Choose(in, kind, certcheck.Scope{Host: host}, now, certcheck.Options{Roots: s.d.certRoots})
	if !ok {
		return nil
	}
	return &row.ID
}

// webHost is one of the three public hosts: its kind of row, its name and the row the last apply run installed.
type webHost struct {
	view    gen.WebHostViewKind
	kind    certcheck.Kind
	host    string
	applied *uuid.UUID
}

// webHosts are the three public hosts. The claim host is a third site on a row of the panel kind (certcheck.ClaimHost), which can
// be another row than the panel host's: without it a stolen key would go on being served there with nothing shown as waiting.
func (s *Server) webHosts(d store.DomainSettings) []webHost {
	panel := s.hostForChoice(certcheck.Panel, d)
	claim := ""
	if panel != "" {
		claim = certcheck.ClaimHost(panel)
	}
	return []webHost{
		{gen.WebHostViewKindPanel, certcheck.Panel, panel, d.AppliedPanelCertID},
		{gen.WebHostViewKindClaim, certcheck.Panel, claim, d.AppliedClaimCertID},
		{gen.WebHostViewKindAdmin, certcheck.Admin, s.hostForChoice(certcheck.Admin, d), d.AppliedAdminCertID},
	}
}

// certReader is what the description of a row needs, of either store seam.
type certReader interface {
	CertByID(id uuid.UUID) (store.CertRow, error)
}

// webCertificate says what a row is to a host: `chosen` the owner's choice, `issued` by the panel, `uploaded` otherwise, and
// `outside` for no row at all: the private CA, or a certificate another tool put on the server, which the panel cannot tell apart.
func webCertificate(g certReader, id, pin *uuid.UUID) (gen.WebCertificate, error) {
	outside := gen.WebCertificate{Why: gen.WebCertificateWhyOutside}
	if id == nil {
		return outside, nil
	}
	row, err := g.CertByID(*id)
	if errors.Is(err, store.ErrNotFound) {
		return outside, nil
	}
	if err != nil {
		return gen.WebCertificate{}, err
	}
	why := gen.WebCertificateWhyUploaded
	switch {
	case pin != nil && *pin == row.ID:
		why = gen.WebCertificateWhyChosen
	case row.Source == "issued":
		why = gen.WebCertificateWhyIssued
	}
	return gen.WebCertificate{Why: why, CertificateId: &row.ID, NotAfter: ptr(row.NotAfter.UTC())}, nil
}

func errNotServable() error {
	return httpx.New(http.StatusUnprocessableEntity, httpx.CodeCertNotServable)
}

// choiceAnswer is the answer of both routes: the row the next apply run puts in force on the host of the kind.
func (s *Server) choiceAnswer(g opsTx, kind certcheck.Kind, d store.DomainSettings, now time.Time) (gen.CertificateChoice, error) {
	rows, err := g.CertsActive(string(kind))
	if err != nil {
		return gen.CertificateChoice{}, err
	}
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	revs, err := g.RevocationsFor(ids)
	if err != nil {
		return gen.CertificateChoice{}, err
	}
	revoked := make(map[uuid.UUID]bool, len(revs))
	for id := range revs {
		revoked[id] = true
	}
	return gen.CertificateChoice{Kind: gen.CertificateChoiceKind(kind),
		CertificateId: s.pickFor(rows, revoked, kind, s.hostForChoice(kind, d), pinnedCert(kind, d), now)}, nil
}

// ServeCertificate is POST /certificates/{id}:serve: the owner's choice of an uploaded row. The row has to be one the apply step
// would take on the present host, or the choice would be silently without effect.
func (s *Server) ServeCertificate(ctx context.Context, req gen.ServeCertificateRequestObject) (gen.ServeCertificateResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.CertificateChoice
	err = s.ops(ctx, func(g opsTx) error {
		row, err := g.CertByID(req.Id)
		if err != nil {
			return err
		}
		if row.State != "active" {
			return httpx.NotFound()
		}
		kind, ok := webKindOf(row.Kind)
		if !ok || row.Source != "uploaded" {
			return errNotServable()
		}
		// The settings row is locked first: two changes of the choice, and a retire of this row, are ordered by it.
		d, err := g.DomainLock()
		if err != nil {
			return err
		}
		revs, err := g.RevocationsFor([]uuid.UUID{row.ID})
		if err != nil {
			return err
		}
		if _, in := revs[row.ID]; in {
			return errNotServable()
		}
		rows, err := g.CertsActive(string(kind))
		if err != nil {
			return err
		}
		n := slices.IndexFunc(rows, func(r store.CertRow) bool { return r.ID == row.ID })
		if n < 0 {
			return httpx.NotFound() // retired since the first read
		}
		now := s.now()
		if s.pickFor(rows[n:n+1], nil, kind, s.hostForChoice(kind, d), nil, now) == nil {
			return errNotServable()
		}
		if pin := pinnedCert(kind, d); pin == nil || *pin != row.ID {
			if err := g.DomainPin(string(kind), &row.ID, now); err != nil {
				return err
			}
			auditKind, _ := audit.ParseCertKind(string(kind))
			if _, err := audit.Admin(g, now, p.AdminID, httpx.ClientIPFrom(g.Context()), audit.CertificateServe{Certificate: row.ID, Kind: auditKind}); err != nil {
				return err
			}
			if d, err = g.DomainGet(); err != nil {
				return err
			}
		}
		out, err = s.choiceAnswer(g, kind, d, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ServeCertificate200JSONResponse(out), nil
}

// AutomaticCertificate is POST /certificates:automatic: the way back. It clears the choice and nothing else, so the row that ends
// last serves again; that may still be the upload, and the answer says which row it is. With no choice it writes nothing.
func (s *Server) AutomaticCertificate(ctx context.Context, req gen.AutomaticCertificateRequestObject) (gen.AutomaticCertificateResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	kind, ok := webKindOf(string(req.Body.Kind))
	if !ok {
		return nil, errValidation("kind", "invalid")
	}
	var out gen.CertificateChoice
	err = s.ops(ctx, func(g opsTx) error {
		d, err := g.DomainLock()
		if err != nil {
			return err
		}
		now := s.now()
		if pin := pinnedCert(kind, d); pin != nil {
			if err := g.DomainPin(string(kind), nil, now); err != nil {
				return err
			}
			auditKind, _ := audit.ParseCertKind(string(kind))
			if _, err := audit.Admin(g, now, p.AdminID, httpx.ClientIPFrom(g.Context()), audit.CertificateAutomatic{Certificate: *pin, Kind: auditKind}); err != nil {
				return err
			}
			if d, err = g.DomainGet(); err != nil {
				return err
			}
		}
		out, err = s.choiceAnswer(g, kind, d, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.AutomaticCertificate200JSONResponse(out), nil
}
