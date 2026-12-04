package analytics

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// C12-r1-9: an Endpoint or profile id of a filter that is not the tenant's is the unknown id of 8.1 (404), on every route that
// takes one, and no statement reaches ClickHouse for it. A deleted Endpoint that has a floor of its own stays reachable, since
// its history is the tenant's.
func TestAnEndpointOrProfileOfAnotherTenantIsNotFound(t *testing.T) {
	ctx := context.Background()
	foreignEp := uuid.MustParse("e0000000-0000-4000-8000-0000000000f1")
	foreignProf := uuid.MustParse("f0000000-0000-4000-8000-0000000000f1")
	deletedEp := uuid.MustParse("e0000000-0000-4000-8000-0000000000d1")
	lq := func(eps, profs []uuid.UUID) LogQuery {
		return LogQuery{From: testNow.Add(-time.Hour), To: testNow, EndpointIDs: eps, ProfileIDs: profs, Limit: 25}
	}
	calls := map[string]func(s *Scope, ep, prof uuid.UUID) error{
		"Summary": func(s *Scope, ep, prof uuid.UUID) error {
			_, err := s.Summary(ctx, day(), Filters{EndpointID: ep, ProfileID: prof})
			return err
		},
		"Series": func(s *Scope, ep, prof uuid.UUID) error {
			_, err := s.Series(ctx, day(), Filters{EndpointID: ep, ProfileID: prof})
			return err
		},
		"Top": func(s *Scope, ep, prof uuid.UUID) error {
			_, err := s.Top(ctx, TopRequest{By: ByDomain, Sort: SortDesc, Limit: 5, Range: day(), Filters: Filters{EndpointID: ep, ProfileID: prof}})
			return err
		},
		"Logs": func(s *Scope, ep, prof uuid.UUID) error {
			_, err := s.Logs(ctx, lq([]uuid.UUID{ep}, []uuid.UUID{prof}))
			return err
		},
		"Tail": func(s *Scope, ep, prof uuid.UUID) error {
			_, _, err := s.Tail(ctx, lq([]uuid.UUID{ep}, []uuid.UUID{prof}), StreamPos{}, 10)
			return err
		},
		"Export": func(s *Scope, ep, prof uuid.UUID) error {
			_, err := s.Export(ctx, lq([]uuid.UUID{ep}, []uuid.UUID{prof}), func(LogRow) error { return nil })
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			conn, dir := &fakeConn{}, newDir()
			dir.profiles[profA] = "mine"
			dir.access.Endpoints[deletedEp] = FloorTimes{All: testNow.Add(-48 * time.Hour)}
			s := scopeFor(t, tenA, conn, dir)
			// A foreign Endpoint and a foreign profile are each refused, and nothing was asked of ClickHouse.
			if err := call(s, foreignEp, uuid.Nil); !errors.Is(err, ErrNotFound) {
				t.Errorf("an Endpoint of another tenant: %v", err)
			}
			if err := call(s, uuid.Nil, foreignProf); !errors.Is(err, ErrNotFound) {
				t.Errorf("a profile of another tenant: %v", err)
			}
			if n := len(conn.seen); n != 0 {
				t.Errorf("%d statements were sent for an unknown id", n)
			}
			// The tenant's own ids, and the deleted Endpoint that has a floor, are answered.
			if err := call(s, epA, profA); err != nil {
				t.Errorf("the tenant's own Endpoint and profile: %v", err)
			}
			if err := call(s, deletedEp, uuid.Nil); err != nil {
				t.Errorf("a deleted Endpoint with a floor: %v", err)
			}
		})
	}
}

// The custom rule of a statistics filter is judged the same way: a rule that is not the tenant's is 404 and sends nothing.
func TestARuleOfAnotherTenantIsNotFound(t *testing.T) {
	conn, dir := &fakeConn{}, newDir()
	mine := uuid.MustParse("12345678-1234-4234-8234-123456789abc")
	dir.rules[mine] = "*.example"
	s := scopeFor(t, tenA, conn, dir)
	hex := func(id uuid.UUID) string { return strings.ReplaceAll(id.String(), "-", "") }
	if _, err := s.Summary(context.Background(), day(), Filters{Rule: hex(uuid.MustParse("99999999-1234-4234-8234-123456789abc"))}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a rule of another tenant: %v", err)
	}
	if n := len(conn.seen); n != 0 {
		t.Errorf("%d statements were sent for an unknown rule", n)
	}
	if _, err := s.Summary(context.Background(), day(), Filters{Rule: hex(mine)}); err != nil {
		t.Errorf("the tenant's own rule: %v", err)
	}
}
