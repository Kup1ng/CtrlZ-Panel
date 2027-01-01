package adminapi

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"net/http"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The certificate routes (p4-nodes 4.3, 9.2). An upload is checked in full before anything is stored. The private key is
// parsed, compared with the leaf, written as PKCS #8 and sealed to the intake public key of its kind in one step, and the
// plaintext is never kept: not in the row, not in the audit row, not in an error, not in the answer. The admin holds no
// private half of an intake key, so it cannot read back what it stored.

// certError maps a refusal of certcheck to its code and the field that failed.
func certError(err error) error {
	field := "chain_pem"
	var code string
	switch {
	case errors.Is(err, certcheck.ErrKeyMismatch):
		code, field = httpx.CodeCertKeyMismatch, "key_pem"
	case errors.Is(err, certcheck.ErrNotPublic):
		code = httpx.CodeCertNotPublic
	case errors.Is(err, certcheck.ErrExpiring):
		code = httpx.CodeCertExpiring
	case errors.Is(err, certcheck.ErrInvalid):
		code = httpx.CodeCertInvalid
	default:
		return err
	}
	return httpx.New(http.StatusUnprocessableEntity, code).WithFields(httpx.FieldError{Name: field, Code: "refused"})
}

// scopeFor is what a certificate of a kind must cover now: the live zones for a wildcard, the host for panel and admin.
func (s *Server) scopeFor(kind certcheck.Kind, d store.DomainSettings, now time.Time) certcheck.Scope {
	if kind == certcheck.Wildcard {
		st := nodeadmin.DomainState{DNSZone: d.DNSZone, PrevDNSZone: d.PrevDNSZone, TransitionUntil: d.TransitionUntil}
		return certcheck.Scope{Zones: st.LiveZones(now)}
	}
	return certcheck.Scope{Host: s.hostForChoice(kind, d)}
}

// UploadCertificate is POST /certificates.
func (s *Server) UploadCertificate(ctx context.Context, req gen.UploadCertificateRequestObject) (gen.UploadCertificateResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.d.Intake == nil {
		return nil, httpx.Unavailable()
	}
	kind, ok := certcheck.ParseKind(string(req.Body.Kind))
	if !ok {
		return nil, errValidation("kind", "invalid")
	}
	auditKind, _ := audit.ParseCertKind(string(kind))
	// Only the web hosts have a choice; the nodes take the wildcard row by their own rule (p6-ops 5.11 item 3).
	serve := req.Body.Serve != nil && *req.Body.Serve
	if _, web := webKindOf(string(kind)); serve && !web {
		return nil, errValidation("serve", "invalid")
	}
	purpose, pub := intakeseal.Web, s.d.Intake.Web
	if kind == certcheck.Wildcard {
		purpose, pub = intakeseal.Wildcard, s.d.Intake.Wildcard
	}
	// The key is read before the database is asked for anything, so a body that is not a key costs no transaction.
	keyPublic, keyPKCS8, err := certcheck.ParseKey([]byte(req.Body.KeyPem))
	if err != nil {
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeCertInvalid).WithFields(httpx.FieldError{Name: "key_pem", Code: "refused"})
	}
	// What the certificate must cover comes from the settings, read in a transaction of its own: the chain is verified
	// against the embedded roots outside any transaction, which keeps a connection free of that work.
	now := s.now()
	var settings store.DomainSettings
	if err := s.readGlobal(ctx, func(g store.GlobalTx) (err error) {
		settings, err = g.DomainGet()
		return err
	}); err != nil {
		return nil, err
	}
	res, err := certcheck.Check([]byte(req.Body.ChainPem), kind, s.scopeFor(kind, settings, now), now,
		certcheck.Options{KeyPublic: keyPublic, MinLife: certcheck.MinUploadLife, Roots: s.d.certRoots})
	if err != nil {
		return nil, certError(err)
	}
	sealed, err := intakeseal.Seal(pub, purpose, keyPKCS8)
	if err != nil {
		return nil, err // a broken intake key is the deployment's fault; the text names no key
	}
	var out gen.CertificateCreated
	err = s.global(ctx, func(g store.GlobalTx) error {
		id, err := g.CertInsertUploaded(string(kind), res.ChainPEM, sealed, res.NotBefore.UTC(), res.NotAfter.UTC(), res.Names)
		if err != nil {
			return err
		}
		// The row first, then the settings that name it, then the audit rows: the audit lock ranks last (lockrank), so a
		// settings write behind an audit row is refused and the whole upload answers 500.
		now := s.now()
		if serve {
			if err := g.DomainPin(string(kind), &id, now); err != nil {
				return err
			}
		}
		ip := httpx.ClientIPFrom(g.Context())
		if _, err := audit.Admin(g, now, p.AdminID, ip, audit.CertificateUpload{Certificate: id, Kind: auditKind, Names: len(res.Names)}); err != nil {
			return err
		}
		if serve {
			if _, err := audit.Admin(g, now, p.AdminID, ip, audit.CertificateServe{Certificate: id, Kind: auditKind}); err != nil {
				return err
			}
		}
		out = gen.CertificateCreated{Id: id, Names: res.Names, NotAfter: res.NotAfter.UTC()}
		// A panel certificate that does not name the claim host is taken, and the claim host goes on with another row.
		if host := s.hostForChoice(kind, settings); kind == certcheck.Panel && host != "" && !certcheck.CoversHost(res.Names, certcheck.ClaimHost(host)) {
			out.ClaimHostMissing = ptr(certcheck.ClaimHost(host))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.UploadCertificate201JSONResponse(out), nil
}

// RetireCertificate is POST /certificates/{id}:retire.
func (s *Server) RetireCertificate(ctx context.Context, req gen.RetireCertificateRequestObject) (gen.RetireCertificateResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.global(ctx, func(g store.GlobalTx) error {
		ok, err := g.CertRetire(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		// Retiring the chosen row ends the choice with it (p6-ops 5.11 item 3): the certificate row first, then the settings.
		d, err := g.DomainLock()
		if err != nil {
			return err
		}
		for _, k := range []certcheck.Kind{certcheck.Panel, certcheck.Admin} {
			if pin := pinnedCert(k, d); pin != nil && *pin == req.Id {
				if err := g.DomainPin(string(k), nil, s.now()); err != nil {
					return err
				}
			}
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.CertificateRetire{Certificate: req.Id})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.RetireCertificate204Response{}, nil
}

func certView(c store.CertRow) gen.CertificateView {
	names := c.Names
	if names == nil {
		names = []string{}
	}
	return gen.CertificateView{Id: c.ID, Kind: gen.CertificateViewKind(c.Kind), Source: gen.CertificateViewSource(c.Source), State: gen.CertificateViewState(c.State),
		Names: names, NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(), CreatedAt: c.CreatedAt.UTC()}
}

// ListCertificates is GET /certificates.
func (s *Server) ListCertificates(ctx context.Context, req gen.ListCertificatesRequestObject) (gen.ListCertificatesResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.CertificatePage{Items: []gen.CertificateView{}}
	err = s.opsRead(ctx, func(g opsTx) error {
		rows, err := g.CertsPage(before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		ids := make([]uuid.UUID, len(rows))
		for i, r := range rows {
			ids[i] = r.ID
		}
		revs, err := g.RevocationsFor(ids)
		if err != nil {
			return err
		}
		for _, r := range rows {
			v := certView(r)
			// The CA and the renewal point belong to an issued row (5.4); an uploaded row has neither, its alerts run on not_after.
			if r.Source == "issued" {
				if r.ACMECA != "" {
					v.Ca = ptr(gen.AcmeAccountCa(r.ACMECA))
				}
				if r.State == "active" {
					v.RenewAt = ptr(renewAt(r.NotBefore, r.NotAfter, r.AriStart).UTC())
				}
			}
			if rev, has := revs[r.ID]; has {
				rv := gen.CertificateRevocationView{Reason: gen.CertificateRevocationViewReason(rev.Reason), DoneAt: timePtr(rev.DoneAt)}
				if rev.ErrorCode != "" {
					rv.ErrorCode = ptr(rev.ErrorCode)
				}
				v.Revocation = &rv
			}
			out.Items = append(out.Items, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListCertificates200JSONResponse(out), nil
}
