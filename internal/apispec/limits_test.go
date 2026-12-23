package apispec_test

import (
	"fmt"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
)

// The eleven limits of a plan and of a user's own caps (T-563, T-336; p7-admin-ops 7.3, D31). A maximum is a promise of the document: the
// schema is what refuses a plan with 5,000 profiles before any statement runs, and the CHECKs of migration 0139 repeat the table in the database. So the test holds
// the document to the table of 7.3, key by key, in every schema that carries the limits, and a maximum edited in one place only fails here.

// limitMaxima returns the table of 7.3, in the order a page shows the limits.
func limitMaxima() (keys []string, max map[string]int) {
	keys = []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims"}
	max = map[string]int{
		"max_profiles": 1000, "max_endpoints": 10000, "max_clients_per_endpoint": 10000, "max_authorized_ips": 800, "max_api_tokens": 100,
		"max_rules_per_request": 10000, "max_rules_per_profile": 10000, "max_wildcards_per_profile": 10000, "max_realtime_sessions": 20,
		"max_publishes_per_hour": 3600, "max_ip_claims": 256,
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
		t.Errorf("PlanLimitKey = %v, want the eleven limits of 7.3 in their order %v", enum, keys)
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
		// No twelfth limit slips in: the eleven plus the schema's own non-limit members.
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
