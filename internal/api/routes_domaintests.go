package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The Domain Test routes (docs/specs/p5-analytics.md 10.2 steps 1 and 6). The test itself is the hub's and a node's business: this file asks
// for a row and reads it back. Nothing here names a node, and the row never holds more than the name the person typed, the Endpoint, the
// client label and the address of the browser.

// CreateDomainTest is POST /domain-tests. The per-minute bound of 30 is the `domain-test` class, charged by the pipeline through
// x-ctrlz-rate-also before this runs; the bound of two running tests is the statement that inserts the row (store.MaxRunningDomainTests).
func (s *Server) CreateDomainTest(ctx context.Context, req gen.CreateDomainTestRequestObject) (gen.CreateDomainTestResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var bad []httpx.FieldError
	// ParseUser is the parser of every name a person types (rules, Endpoint names): an address, a wildcard and a name that is not a host name
	// are refused with the code of the rules, so the page words them as it words a rule.
	name, perr := names.ParseUser(req.Body.Domain)
	if perr != nil {
		bad = append(bad, httpx.FieldError{Name: "/domain", Code: profiles.PatternCode(perr)})
	}
	var qtype int16
	switch req.Body.Qtype {
	case gen.DomainTestCreateQtypeA:
		qtype = 1
	case gen.DomainTestCreateQtypeAAAA:
		qtype = 28
	default:
		bad = append(bad, httpx.FieldError{Name: "/qtype", Code: "invalid"})
	}
	// "default" is the name the activity log gives the Endpoint's own view (Plain DNS, a query with no label), so a test of it is a test with no
	// client, which is also what the node judges it as.
	label := ""
	if c := req.Body.Client; c != nil && *c != "default" {
		if !names.ValidClientLabel(*c) {
			bad = append(bad, httpx.FieldError{Name: "/client", Code: "invalid"})
		} else {
			label = *c
		}
	}
	if len(bad) > 0 {
		return nil, invalidFields(bad)
	}
	in := store.DomainTestNew{Endpoint: uuid.UUID(req.Body.EndpointId), Label: label, QName: name.String(), QType: qtype, Source: httpx.ClientIPFrom(ctx)}
	var id uuid.UUID
	if err := s.inTenant(ctx, p.TenantID, func(tx store.Tx) error {
		// The quota lock first, as every transaction that adds a row against a tenant-wide count: two requests of one tenant are decided one
		// after the other, so "two running" is exact.
		if err := tx.QuotaLock(); err != nil {
			return err
		}
		if _, found, err := tx.EndpointGetPlain(in.Endpoint); err != nil {
			return err
		} else if !found {
			return httpx.NotFound()
		}
		if in.Label != "" {
			known, err := tx.DomainTestClientKnown(in.Endpoint, in.Label)
			if err != nil {
				return err
			}
			if !known {
				return invalidFields([]httpx.FieldError{{Name: "/client", Code: "invalid"}})
			}
		}
		made, won, err := tx.DomainTestCreate(in)
		if err != nil {
			return err
		}
		if !won.Yes() {
			return httpx.New(http.StatusConflict, httpx.CodeTestRunning)
		}
		id = made
		return nil
	}); err != nil {
		return nil, err
	}
	return gen.CreateDomainTest202JSONResponse(gen.DomainTestCreated{Id: id}), nil
}

// GetDomainTest is GET /domain-tests/{id}. The store reads the two endings of step 6 (no_node after 5 seconds queued, timeout after 10 seconds
// sent) with the database clock, so this only shapes the row.
func (s *Server) GetDomainTest(ctx context.Context, req gen.GetDomainTestRequestObject) (gen.GetDomainTestResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var row store.DomainTestRow
	if err := s.readTenant(ctx, p.TenantID, func(tx store.Tx) error {
		r, found, err := tx.DomainTestGet(uuid.UUID(req.Id))
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		row = r
		return nil
	}); err != nil {
		return nil, err
	}
	out := gen.DomainTest{
		Id: row.ID, EndpointId: row.Endpoint, Domain: row.QName, Qtype: gen.DomainTestQtypeA, State: gen.DomainTestState(row.State), CreatedAt: row.CreatedAt,
	}
	if row.QType == 28 {
		out.Qtype = gen.DomainTestQtypeAAAA
	}
	if row.Label != "" {
		l := row.Label
		out.Client = &l
	}
	if row.Error != "" {
		e := gen.DomainTestError(row.Error)
		out.Error = &e
	}
	if len(row.Result) > 0 {
		var res gen.DomainTestResult
		// The hub wrote the object from a validated result (hubdomtest.Encode), whose names are the schema's. A row that does not read back is a
		// defect of the hub and is an internal error, not a result the page would show half of.
		if err := json.Unmarshal(row.Result, &res); err != nil {
			return nil, httpx.Internal()
		}
		out.Result = &res
	}
	return gen.GetDomainTest200JSONResponse(out), nil
}
