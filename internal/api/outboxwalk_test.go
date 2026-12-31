package api

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/identity"
)

// The walk of p4-nodes 11.2 N9 ("Marks"), over every operation of api/openapi.yaml that declares an outbox write. A change a
// tenant makes reaches the nodes by these rows: the compiler compiles the tenant a row names and nobody else, so a route that
// stops writing its row leaves the nodes on the old answer until something unrelated marks the tenant.
//
// An operation declares what a change of something compiled writes, so each case makes such a change: a rename, a move between
// groups or a DDNS host with no learned address writes nothing, and rightly.

// reachCase is one successful call of tenant A.
type reachCase struct {
	op     string
	status int
	// prep makes the state the call needs. What it writes to the outbox is thrown away before the call.
	prep func(s *scn)
	call func(s *scn) *resp
}

// reachEndpoint gives the tenant an Endpoint of its own with Plain DNS on, past the routes as the isolation fixtures make one.
func reachEndpoint(s *scn) {
	f := s.f
	f.t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		f.t.Fatal(err)
	}
	rid, err := identity.NewResolverID()
	if err != nil {
		f.t.Fatal(err)
	}
	f.env.Exec(f.t, `INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id)
		VALUES ($1, $2, $3, (SELECT key FROM ctrlz.endpoint_types ORDER BY position LIMIT 1), $4, $5)`, s.tenant, id, "reach "+s.salt, rid, s.ids["profile"])
	f.env.Exec(f.t, `UPDATE ctrlz.endpoints SET legacy_dns = true WHERE tenant_id = $1 AND id = $2`, s.tenant, id)
	s.ids["ep"] = id.String()
}

// row inserts one row of the tenant's and keeps its id under name.
func (s *scn) row(name, sql string, args ...any) {
	s.f.t.Helper()
	var id string
	s.f.env.Scan(s.f.t, sql, args, &id)
	s.ids[name] = id
}

func reachClient(s *scn) {
	reachEndpoint(s)
	s.row("client", `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, alias, source, is_custom) VALUES ($1, $2, 'kid', 'kid', 'manual', true) RETURNING id::text`,
		s.tenant, s.ids["ep"])
}

func onEndpoint(method, suffix string, body func(s *scn) any) func(*scn) *resp {
	return func(s *scn) *resp {
		return s.send(p2Spec{method: method, path: "/endpoints/" + s.ids["ep"] + suffix, body: body(s)})
	}
}

func noBody(*scn) any { return map[string]any{} }

// reachCases are the marking operations outside the P2 scenario table, whose own cases the walk takes as they are. An
// operation is added here or there; the walk fails for one that is in neither.
func reachCases() []reachCase {
	toProfile2 := func(s *scn) any { return map[string]any{"profile_id": s.ids["profile2"]} }
	return []reachCase{
		{op: "createEndpoints", status: 201, call: func(s *scn) *resp {
			var typ string
			s.f.env.Scan(s.f.t, `SELECT key FROM ctrlz.endpoint_types ORDER BY position LIMIT 1`, nil, &typ)
			return s.send(p2Spec{method: "POST", path: "/endpoints", hdr: s.key(),
				body: map[string]any{"type": typ, "names": []string{"made by the walk"}, "profile_id": s.ids["profile"]}})
		}},
		{op: "batchEndpoints", status: 200, prep: reachEndpoint, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "POST", path: "/endpoints:batch",
				body: map[string]any{"op": "edit", "ids": []string{s.ids["ep"]}, "set": map[string]any{"profile_id": s.ids["profile2"]}}})
		}},
		{op: "patchEndpoint", status: 200, prep: reachEndpoint, call: onEndpoint("PATCH", "", toProfile2)},
		{op: "deleteEndpoint", status: 204, prep: reachEndpoint, call: onEndpoint("POST", ":delete", noBody)},
		{op: "rotateEndpointResolver", status: 200, prep: reachEndpoint, call: onEndpoint("POST", ":rotate-resolver", noBody)},
		{op: "putEndpointSchedule", status: 200, prep: reachEndpoint, call: onEndpoint("PUT", "/schedule", func(s *scn) any {
			return map[string]any{"timezone": "Asia/Tehran", "windows": []map[string]any{{"start": 0, "end": 60, "profile_id": s.ids["profile2"]}}}
		})},
		{op: "createClient", status: 201, prep: reachEndpoint, call: onEndpoint("POST", "/clients", func(s *scn) any {
			return map[string]any{"alias": "laptop", "profile_id": s.ids["profile2"]}
		})},
		{op: "patchClient", status: 200, prep: reachClient, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "PATCH", path: "/endpoints/" + s.ids["ep"] + "/clients/" + s.ids["client"], body: toProfile2(s)})
		}},
		{op: "batchClients", status: 200, prep: reachClient, call: onEndpoint("POST", "/clients:batch", func(s *scn) any {
			return map[string]any{"op": "edit", "ids": []string{s.ids["client"]}, "set": map[string]any{"profile_id": s.ids["profile2"]}}
		})},
		{op: "deleteDdnsHost", status: 204, prep: func(s *scn) {
			reachEndpoint(s)
			s.row("host", `INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, endpoint_id, hostname) VALUES ($1, $2, 'walk.example.org') RETURNING id::text`,
				s.tenant, s.ids["ep"])
			s.row("learned", `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, source, ddns_host_id) VALUES ($1, $2, '203.0.114.99/32', 'ddns', $3) RETURNING id::text`,
				s.tenant, s.ids["ep"], s.ids["host"])
		}, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "POST", path: "/endpoints/" + s.ids["ep"] + "/ddns-hosts/" + s.ids["host"] + ":delete", body: map[string]any{}})
		}},
		{op: "addAuthorizedIps", status: 201, prep: reachEndpoint, call: onEndpoint("POST", "/authorized-ips", func(*scn) any {
			return map[string]any{"cidrs": []string{"203.0.114.77"}}
		})},
		{op: "deleteAuthorizedIps", status: 204, prep: func(s *scn) {
			reachEndpoint(s)
			s.row("auth", `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr) VALUES ($1, $2, '203.0.114.0/24') RETURNING id::text`,
				s.tenant, s.ids["ep"])
		}, call: onEndpoint("POST", "/authorized-ips:delete", func(s *scn) any { return map[string]any{"ids": []string{s.ids["auth"]}} })},
		{op: "releaseIpClaim", status: 204, prep: func(s *scn) {
			reachEndpoint(s)
			s.row("claim", `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at)
				VALUES ($1, $2, '203.0.114.200/32', 'active', 'link', 'link', now()) RETURNING id::text`, s.tenant, s.ids["ep"])
		}, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "POST", path: "/endpoints/" + s.ids["ep"] + "/ip-claims/" + s.ids["claim"] + ":release", body: map[string]any{}})
		}},
		// The press is public: it takes no session, only the link, from the address it links.
		{op: "pressClaimLink", status: 200, prep: func(s *scn) {
			reachEndpoint(s)
			var made struct {
				URL string `json:"url"`
			}
			s.take().post("/endpoints/"+s.ids["ep"]+"/claim-link:rotate", map[string]any{}).want(200, "").json(&made)
			s.ids["link"] = made.URL[strings.LastIndex(made.URL, "/")+1:]
		}, call: func(s *scn) *resp {
			return s.f.press("198.51.88.9", map[string]any{"link": s.ids["link"], "confirm": true}, nil)
		}},
		{op: "putBlockPage", status: 200, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "PUT", path: "/profiles/" + s.ids["profile"] + "/block-page",
				body: map[string]any{"title": "written by the walk", "unblock_mode": "default"}})
		}},
		{op: "allowUnblockRequest", status: 200, prep: func(s *scn) {
			s.row("request", `INSERT INTO ctrlz.unblock_requests (tenant_id, profile_id, endpoint_id, qname)
				VALUES ($1, $2, $3, 'walk.example.org') RETURNING id::text`, s.tenant, s.ids["profile"], s.f.env.A.Endpoint)
		}, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "POST", path: "/unblock-requests/" + s.ids["request"] + ":allow", body: map[string]any{}})
		}},
		// It ends the account, so the walk makes it last.
		{op: "deleteAccount", status: 204, call: func(s *scn) *resp {
			return s.send(p2Spec{method: "POST", path: "/account:delete",
				body: map[string]any{"phone": s.f.env.A.Phone, "password": pwA, "keep_analytics": false}})
		}},
	}
}

// walkMark is one outbox row, of whatever tenant.
type walkMark struct {
	Tenant uuid.UUID `json:"tenant"`
	Type   string    `json:"type"`
	ID     uuid.UUID `json:"id"`
}

func (w *walkRig) marks() []walkMark {
	w.f.t.Helper()
	var js string
	w.f.env.Scan(w.f.t, `SELECT coalesce(jsonb_agg(jsonb_build_object('tenant', tenant_id, 'type', aggregate_type, 'id', aggregate_id) ORDER BY id), '[]'::jsonb)::text
		FROM ctrlz.policy_outbox`, nil, &js)
	var out []walkMark
	if err := json.Unmarshal([]byte(js), &out); err != nil {
		w.f.t.Fatal(err)
	}
	return out
}

func (w *walkRig) profilesOf(tenant uuid.UUID) []uuid.UUID {
	w.f.t.Helper()
	var js string
	w.f.env.Scan(w.f.t, `SELECT coalesce(jsonb_agg(id), '[]'::jsonb)::text FROM ctrlz.profiles WHERE tenant_id = $1`, []any{tenant}, &js)
	var out []uuid.UUID
	if err := json.Unmarshal([]byte(js), &out); err != nil {
		w.f.t.Fatal(err)
	}
	return out
}

// TestEveryDeclaredOutboxWriteIsMade: one successful call of tenant A for every operation that declares an outbox write gives
// rows of the declared aggregates and no other, with A's ids, and none of tenant B. An operation with no case fails, and so does
// a case whose operation is gone or declares nothing.
//
// Mutants: no mark in the route (putBlockPage and allowUnblockRequest had no assertion of their own); a mark of the wrong
// aggregate or with another row's id; a declaration changed to none while the route still marks, or the other way round.
func TestEveryDeclaredOutboxWriteIsMade(t *testing.T) {
	w := newWalkRig(t)
	f := w.f
	A := f.env.A
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_endpoints = 1000, max_ip_claims = 100`)
	f.env.Exec(t, `UPDATE ctrlz.plans SET max_ip_claims = 100`)

	cases := map[string]reachCase{}
	for _, c := range p2Cases() {
		if w.ops[c.op].Outbox == "none" {
			continue
		}
		cases[c.op] = reachCase{op: c.op, status: c.status, prep: c.prep, call: func(s *scn) *resp { return s.send(c.call(s, refs{s: s})) }}
	}
	for _, c := range reachCases() {
		if op, ok := w.ops[c.op]; !ok || op.Outbox == "none" {
			t.Errorf("a case for %s, which is not an operation that writes the outbox", c.op)
		}
		if _, twice := cases[c.op]; twice {
			t.Errorf("two cases for %s", c.op)
		}
		cases[c.op] = c
	}
	var ids []string
	for id, op := range w.ops {
		if op.Outbox == "none" {
			continue
		}
		if _, ok := cases[id]; !ok {
			t.Errorf("%s declares x-ctrlz-outbox %q and has no case in this walk", id, op.Outbox)
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ids = append(slices.DeleteFunc(ids, func(id string) bool { return id == "deleteAccount" }), "deleteAccount")

	for _, id := range ids {
		c := cases[id]
		t.Run(id, func(t *testing.T) {
			f.ck.add(time.Minute)
			s := newScn(f, A.Tenant, A.User, "A")
			if c.prep != nil {
				c.prep(s)
			}
			f.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
			mine := w.profilesOf(A.Tenant)
			c.call(s).want(c.status, "")
			mine = append(mine, w.profilesOf(A.Tenant)...)

			var got []string
			rows := w.marks()
			for _, r := range rows {
				switch {
				case r.Tenant != A.Tenant:
					t.Errorf("a row of another tenant than the caller: %+v", r)
				case r.Type == "profile" && !slices.Contains(mine, r.ID):
					t.Errorf("a profile row that names no profile of the caller: %+v", r)
				case r.Type == "endpoint_set" && r.ID != A.Tenant:
					t.Errorf("an endpoint_set row that does not name the caller: %+v", r)
				}
				got = append(got, r.Type)
			}
			sort.Strings(got)
			got = slices.Compact(got)
			want := strings.Split(w.ops[id].Outbox, "+")
			sort.Strings(want)
			if !slices.Equal(got, want) {
				t.Errorf("%s wrote %+v, want the aggregates %v", id, rows, want)
			}
		})
	}
}
