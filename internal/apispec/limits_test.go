package apispec_test

import (
	"fmt"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
)

// The twelve limits of a plan and of a user's own caps (T-563, T-336; p7-admin-ops 7.3, D31; the log ceiling of P5 5.6). A maximum is a promise of the document: the
// schema is what refuses a plan with 5,000 profiles before any statement runs, and the CHECKs of migration 0139 repeat the table in the database. So the test holds
// the document to the table of 7.3, key by key, in every schema that carries the limits, and a maximum edited in one place only fails here.

// limitMaxima returns the table of 7.3, in the order a page shows the limits.
func limitMaxima() (keys []string, max map[string]int) {
	keys = []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}
	max = map[string]int{
		"max_profiles": 1000, "max_endpoints": 10000, "max_clients_per_endpoint": 10000, "max_authorized_ips": 800, "max_api_tokens": 100,
		"max_rules_per_request": 10000, "max_rules_per_profile": 10000, "max_wildcards_per_profile": 10000, "max_realtime_sessions": 20,
		"max_publishes_per_hour": 3600, "max_ip_claims": 256, "max_log_rows_per_day": 500_000_000,
	}
	return keys, max
}

func adminSchemas(t *testing.T) map[string]map[string]any {
	t.Helper()
	var root struct {
		Components struct {
			Schemas map[string]map[string]any `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(api.Admin(), &root); err != nil {
		t.Fatal(err)
	}
	return root.Components.Schemas
}

func TestPlanAndCapSchemasHoldTheMaximaOfTheSpec(t *testing.T) {
	keys, max := limitMaxima()
	schemas := adminSchemas(t)

	// The enum a page reads the order from.
	enum, _ := schemas["PlanLimitKey"]["enum"].([]any)
	if fmt.Sprint(enum) != fmt.Sprint(toAny(keys)) {
		t.Errorf("PlanLimitKey = %v, want the twelve limits of 7.3 in their order %v", enum, keys)
	}

	// Writes carry the table's maximum; a null is allowed only where the plan's value may be followed.
	for _, c := range []struct {
		schema   string
		nullable bool
		top      int
	}{
		{"PlanWrite", false, 0},
		{"SetTenantEntitlementsRequest", true, 0},
		{"Plan", false, 2147483647},
		{"TenantEntitlements", true, 2147483647},
	} {
		s, ok := schemas[c.schema]
		if !ok {
			t.Errorf("no schema %s", c.schema)
			continue
		}
		props, _ := s["properties"].(map[string]any)
		required := map[string]bool{}
		for _, r := range anyList(s["required"]) {
			required[fmt.Sprint(r)] = true
		}
		for _, k := range keys {
			p, ok := props[k].(map[string]any)
			if !ok {
				t.Errorf("%s has no %s", c.schema, k)
				continue
			}
			if !required[k] {
				t.Errorf("%s does not require %s: a plan states every limit and an override row is whole", c.schema, k)
			}
			want := max[k]
			if c.top != 0 {
				want = c.top // an answer states what the database holds (int32), not the maximum a write may carry
			}
			if got, _ := p["maximum"].(int); got != want {
				t.Errorf("%s.%s maximum = %v, want %d", c.schema, k, p["maximum"], want)
			}
			if got, ok := p["minimum"].(int); !ok || got != 0 {
				t.Errorf("%s.%s minimum = %v, want 0 (a zero closes a feature and is the owner's choice, D56)", c.schema, k, p["minimum"])
			}
			_, isList := p["type"].([]any)
			if isList != c.nullable {
				t.Errorf("%s.%s type = %v, nullable should be %v", c.schema, k, p["type"], c.nullable)
			}
		}
		// No thirteenth limit slips in: the twelve plus the schema's own non-limit members.
		limits := 0
		for name := range props {
			if len(name) > 4 && name[:4] == "max_" {
				limits++
			}
		}
		if limits != len(keys) {
			t.Errorf("%s has %d members named max_*, want %d", c.schema, limits, len(keys))
		}
	}
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

// An answer that lists the limits holds one row for each, so its maxItems is the number of keys, and its row names every key. The server validates requests only
// (internal/httpx), so a limit added without raising either one breaks the published contract and nothing else says so: GET /account/plan then answers what a
// client built from the public document refuses.
//
// Mutations: maxItems left at the old count in any of the three documents; a key added to PlanLimitKey and not to the inline enum of the tenant's PlanLimit.
func TestEveryListOfLimitsHoldsOneRowForEachKey(t *testing.T) {
	keys, _ := limitMaxima()
	for name, raw := range map[string][]byte{"openapi.yaml": api.Tenant(), "public-openapi.yaml": api.Public(), "admin-openapi.yaml": api.Admin()} {
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		components, _ := doc["components"].(map[string]any)
		schemas, _ := components["schemas"].(map[string]any)
		// The row schemas: the ones whose `key` member is a limit's name, written in place or by reference.
		rows := map[string]bool{}
		for schema, v := range schemas {
			props, _ := mapOf(v)["properties"].(map[string]any)
			key := mapOf(props["key"])
			if key["$ref"] == "#/components/schemas/PlanLimitKey" {
				key = mapOf(schemas["PlanLimitKey"])
			}
			enum := anyList(key["enum"])
			if len(enum) == 0 || enum[0] != keys[0] {
				continue
			}
			if fmt.Sprint(enum) != fmt.Sprint(toAny(keys)) {
				t.Errorf("%s: %s.key = %v, want %v", name, schema, enum, keys)
			}
			rows["#/components/schemas/"+schema] = true
		}
		lists := 0
		var walk func(at string, v any)
		walk = func(at string, v any) {
			switch n := v.(type) {
			case map[string]any:
				if ref, _ := mapOf(n["items"])["$ref"].(string); rows[ref] {
					lists++
					if got, _ := n["maxItems"].(int); got != len(keys) {
						t.Errorf("%s: %s has maxItems %v, want %d: one row for each limit", name, at, n["maxItems"], len(keys))
					}
				}
				for k, child := range n {
					walk(at+"."+k, child)
				}
			case []any:
				for _, child := range n {
					walk(at, child)
				}
			}
		}
		walk("", doc)
		if lists == 0 {
			t.Errorf("%s: no list of limits found, so this test proves nothing about it", name)
		}
	}
}

func mapOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
