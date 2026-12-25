package analytics

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// P5 11.2 A2: every method of Scope is bound to a two-tenant case of 11.1. The methods are read by reflection, so a method added with no
// case here fails. A case asks the method as tenant A with A's own ids, where every statement and every read of Postgres must be A's, and
// then with each id of tenant B. What the server does with a statement, and that no row of B comes back, is the container test
// (internal/lint TestAnalyticsReaderOnClickHouse, which TestEveryScopeMethodIsAskedOfTheRealServer holds to the same list of methods).

// scopeIDs are what one tenant owns.
type scopeIDs struct {
	tenant, endpoint, profile, client uuid.UUID
	rule                              string // the hex of a rule id, as a request carries it
}

func (o scopeIDs) ruleID() uuid.UUID { id, _ := ruleID(o.rule); return id }

var (
	ownA = scopeIDs{tenant: tenA, endpoint: epA, profile: profA, client: uuid.MustParse("c0000000-0000-4000-8000-0000000000a1"), rule: strings.Repeat("a1", 16)}
	ownB = scopeIDs{tenant: tenB, endpoint: epB, profile: uuid.MustParse("f0000000-0000-4000-8000-0000000000b1"),
		client: uuid.MustParse("c0000000-0000-4000-8000-0000000000b1"), rule: strings.Repeat("b1", 16)}
)

// tenantDir is a directory that keeps the tenants apart, as row level security does: a read for a tenant sees that tenant's rows only.
type tenantDir struct{ of map[uuid.UUID]*fakeDir }

func newTenantDir() *tenantDir {
	d := &tenantDir{of: map[uuid.UUID]*fakeDir{}}
	for _, o := range []scopeIDs{ownA, ownB} {
		f := newDir()
		f.access.Levels = map[uuid.UUID]string{o.endpoint: "full"}
		f.endpoints[o.endpoint] = "Home"
		f.profiles[o.profile] = "Family"
		f.rules[o.ruleID()] = "r"
		f.clients[o.client] = ClientRef{ID: o.client, EndpointID: o.endpoint, Hash: defaultClientHash(), Label: defaultLabel}
		d.of[o.tenant] = f
	}
	return d
}

func (d *tenantDir) at(t uuid.UUID) *fakeDir {
	if f := d.of[t]; f != nil {
		return f
	}
	return newDir()
}

func (d *tenantDir) Access(ctx context.Context, t uuid.UUID) (Access, error) {
	return d.at(t).Access(ctx, t)
}

func (d *tenantDir) ClientsByID(ctx context.Context, t uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]ClientRef, error) {
	return d.at(t).ClientsByID(ctx, t, ids)
}

func (d *tenantDir) Names(ctx context.Context, t uuid.UUID, q NameQuery) (Names, error) {
	return d.at(t).Names(ctx, t, q)
}

// scopeCall is one way of asking a method, with the ids of one owner in its parameters.
type scopeCall func(ctx context.Context, s *Scope, ids scopeIDs) error

// scopeCase is the two-tenant case of one method.
type scopeCase struct {
	// judged are the calls that carry an id of a tenant: with another tenant's id each is ErrNotFound and sends no statement.
	judged map[string]scopeCall
	// unjudged are the calls with no id the Reader judges: whatever id they carry, the tenant line alone keeps the other tenant's rows out.
	unjudged map[string]scopeCall
}

func rangeFilters() map[string]func(scopeIDs) Filters {
	return map[string]func(scopeIDs) Filters{
		"endpoint": func(o scopeIDs) Filters { return Filters{EndpointID: o.endpoint} },
		"profile":  func(o scopeIDs) Filters { return Filters{ProfileID: o.profile} },
		"client":   func(o scopeIDs) Filters { return Filters{EndpointID: o.endpoint, ClientID: o.client} },
		"rule":     func(o scopeIDs) Filters { return Filters{Rule: o.rule} },
	}
}

// filtered makes a judged call for each id a filter of the statistics can carry.
func filtered(ask func(ctx context.Context, s *Scope, f Filters) error) scopeCase {
	c := scopeCase{judged: map[string]scopeCall{}}
	for name, f := range rangeFilters() {
		c.judged[name] = func(ctx context.Context, s *Scope, ids scopeIDs) error { return ask(ctx, s, f(ids)) }
	}
	return c
}

// logged makes a judged call for each id a query of the log can carry.
func logged(ask func(ctx context.Context, s *Scope, q LogQuery) error) scopeCase {
	c := scopeCase{judged: map[string]scopeCall{}}
	for name, q := range map[string]func(scopeIDs) LogQuery{
		"endpoint": func(o scopeIDs) LogQuery { return LogQuery{EndpointIDs: []uuid.UUID{o.endpoint}} },
		"profile":  func(o scopeIDs) LogQuery { return LogQuery{ProfileIDs: []uuid.UUID{o.profile}} },
		"client":   func(o scopeIDs) LogQuery { return LogQuery{ClientIDs: []uuid.UUID{o.client}} },
	} {
		c.judged[name] = func(ctx context.Context, s *Scope, ids scopeIDs) error {
			lq := q(ids)
			lq.From, lq.To, lq.Limit = day().From, day().To, 25
			return ask(ctx, s, lq)
		}
	}
	return c
}

// previewed makes the unjudged call of a method of the filter preview, whose profile the worker reads from the job under row level
// security before it asks.
func previewed(ask func(ctx context.Context, s *Scope, profile uuid.UUID, from, to time.Time) error) scopeCase {
	return scopeCase{unjudged: map[string]scopeCall{"profile": func(ctx context.Context, s *Scope, ids scopeIDs) error {
		return ask(ctx, s, ids.profile, day().From, day().To)
	}}}
}

// scopeCases are the cases by the name of the method. Tenant is the accessor and has its own assertion below.
func scopeCases() map[string]scopeCase {
	return map[string]scopeCase{
		"Summary": filtered(func(ctx context.Context, s *Scope, f Filters) error { _, err := s.Summary(ctx, day(), f); return err }),
		"Series":  filtered(func(ctx context.Context, s *Scope, f Filters) error { _, err := s.Series(ctx, day(), f); return err }),
		"Top": filtered(func(ctx context.Context, s *Scope, f Filters) error {
			_, err := s.Top(ctx, TopRequest{By: ByDomain, Sort: SortDesc, Limit: 5, Range: day(), Filters: f})
			return err
		}),
		"Logs": logged(func(ctx context.Context, s *Scope, q LogQuery) error { _, err := s.Logs(ctx, q); return err }),
		"Tail": logged(func(ctx context.Context, s *Scope, q LogQuery) error {
			_, _, err := s.Tail(ctx, q, StreamPos{}, 10)
			return err
		}),
		"Export": logged(func(ctx context.Context, s *Scope, q LogQuery) error {
			_, err := s.Export(ctx, q, func(LogRow) error { return nil })
			return err
		}),
		"TailHead": {unjudged: map[string]scopeCall{"head": func(ctx context.Context, s *Scope, _ scopeIDs) error {
			_, err := s.TailHead(ctx)
			return err
		}}},
		"PreviewNames": previewed(func(ctx context.Context, s *Scope, p uuid.UUID, from, to time.Time) error {
			_, err := s.PreviewNames(ctx, p, from, to, true, func(PreviewName) error { return nil })
			return err
		}),
		"PreviewSeries": previewed(func(ctx context.Context, s *Scope, p uuid.UUID, from, to time.Time) error {
			_, err := s.PreviewSeries(ctx, p, []string{"a.example"}, from, to)
			return err
		}),
		"PreviewCoverage": previewed(func(ctx context.Context, s *Scope, p uuid.UUID, from, to time.Time) error {
			_, err := s.PreviewCoverage(ctx, p, from, to)
			return err
		}),
	}
}

func TestEveryScopeMethodIsBoundToATwoTenantCase(t *testing.T) {
	cases := scopeCases()
	methods := map[string]bool{}
	for typ, i := reflect.TypeOf(&Scope{}), 0; i < typ.NumMethod(); i++ {
		methods[typ.Method(i).Name] = true
	}
	var unbound, stale []string
	for m := range methods {
		if _, ok := cases[m]; !ok && m != "Tenant" {
			unbound = append(unbound, m)
		}
	}
	for m := range cases {
		if !methods[m] {
			stale = append(stale, m)
		}
	}
	sort.Strings(unbound)
	sort.Strings(stale)
	if len(unbound) > 0 {
		t.Errorf("methods of Scope with no two-tenant case of P5 11.1: %v; add one to scopeCases, and ask the method in TestAnalyticsReaderOnClickHouse", unbound)
	}
	if len(stale) > 0 {
		t.Errorf("cases of methods Scope does not have: %v", stale)
	}

	ctx := context.Background()
	names := make([]string, 0, len(cases))
	for m := range cases {
		names = append(names, m)
	}
	sort.Strings(names)
	for _, method := range names {
		c := cases[method]
		run := func(what string, call scopeCall, ids scopeIDs) (error, *fakeConn) {
			// A new reader for each call, so no budget or turn of one case is left for the next.
			conn, dir := &fakeConn{}, newTenantDir()
			own := newTestReader(t, conn, dir.at(tenA), nil)
			own.dir = dir
			s := own.Open(ctx, tenA, dir.at(tenA).access)
			if s.Tenant() != tenA {
				t.Fatalf("Tenant() of A's scope is %v", s.Tenant())
			}
			err := call(ctx, s, ids)
			if len(conn.seen) > 0 {
				max := maxStatements
				if method == "Export" {
					max = exportStatements
				}
				checkStatements(t, what, conn, tenA, max)
			}
			for tenant, f := range dir.of {
				if tenant != tenA && len(f.tenants) > 0 {
					t.Errorf("%s: Postgres was read for tenant %v", what, tenant)
				}
			}
			for _, got := range dir.of[tenA].tenants {
				if got != tenA {
					t.Errorf("%s: a read of Postgres for tenant %v", what, got)
				}
			}
			return err, conn
		}
		all := map[string]scopeCall{}
		for k, v := range c.judged {
			all[k] = v
		}
		for k, v := range c.unjudged {
			all[k] = v
		}
		if len(all) == 0 {
			t.Errorf("the case of %s asks nothing", method)
		}
		for what, call := range all {
			// With its own ids the call is answered and asks the server, so the refusal below is one of the id and of nothing else.
			err, conn := run(method+" own "+what, call, ownA)
			if err != nil || len(conn.seen) == 0 {
				t.Errorf("%s with A's own %s: %d statements, %v", method, what, len(conn.seen), err)
			}
		}
		for what, call := range c.judged {
			err, conn := run(method+" foreign "+what, call, ownB)
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s with B's %s: %v, want the answer of an unknown id", method, what, err)
			}
			for _, r := range conn.seen {
				t.Errorf("%s with B's %s asked the server: %.80s", method, what, r.sql)
			}
		}
		for what, call := range c.unjudged {
			// The statement may carry B's id; its tenant is checked in run.
			err, conn := run(method+" foreign "+what, call, ownB)
			if err != nil || len(conn.seen) == 0 {
				t.Errorf("%s with B's %s: %d statements, %v", method, what, len(conn.seen), err)
			}
			for _, r := range conn.seen {
				for _, a := range r.args {
					if strings.Contains(fmt.Sprint(a.Value), tenB.String()) {
						t.Errorf("%s with B's %s: parameter %s holds B's tenant", method, what, a.Name)
					}
				}
			}
		}
	}
}
