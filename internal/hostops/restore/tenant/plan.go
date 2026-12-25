// Package tenant is `ctrlz restore tenant` (p7-admin-ops 9.9): one tenant's rows come back from a point in time, into a live database,
// without touching anything the live database has. The rows are read from a scratch recovery of that point, moved into a staging schema of
// the live database, and inserted from there in one superuser transaction that only adds rows (ON CONFLICT DO NOTHING) and never updates or
// deletes one.
//
// Which tables are copied, and in which order, is derived from the two catalog fixtures the database tests already hold equal to the
// schema (tables.yaml, foreign_keys.yaml), so a table that a later migration adds is either copied or listed here with its reason, and the
// test of this package fails until one of the two is true (13.2 X7).
package tenant

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	catalogfixtures "github.com/Kup1ng/CtrlZ-Panel/migrations/catalog"
)

// Never lists the tenant tables that a restore of one tenant does not copy, with the reason (9.9). A table that is neither here nor
// copied fails TestEveryTenantTableIsCopiedOrListed.
func Never() map[string]string {
	return map[string]string{
		"webauthn_credentials":    "a passkey of the point in time may be one that was removed on purpose",
		"recovery_codes":          "the codes of the point may be ones that were replaced because they leaked",
		"sessions":                "a session is a login; the person signs in again",
		"refresh_tokens":          "a login",
		"api_tokens":              "a token is a secret that may have been revoked",
		"setup_share_tokens":      "a link that was shared; the tenant makes a new one",
		"profile_download_tokens": "a link that was shared",
		"phone_change_requests":   "a request that was open at the point",
		"idempotency_keys":        "an answer kept for a retry",
		"batch_jobs":              "a job that ran or was running",
		"policy_outbox":           "work for the compiler; the restore marks what it changed",
		"job_outbox":              "work for the workers",
		"notifications":           "what the tenant was told, not what it holds",
		"announcement_reads":      "what the tenant read",
		"user_resets":             "a reset that was open at the point",
		"admin_phone_changes":     "a change that was waiting at the point may have been cancelled since",
		"restore_phones":          "the phones of a full restore's replay, never of a tenant's",
		"filter_preview_jobs":     "a preview",
		"filter_preview_results":  "a preview",
		"domain_tests":            "a test that ran",
		// Not in the list of 9.9 but in its last sentence ("Analytics is not restored"): a floor or a purge row is an instruction to the
		// analytics store, and bringing back a purge that an erasure wrote would erase again what the restore means to keep.
		"analytics_log_cuts":    "a mark of what the log cut, and analytics is not restored",
		"analytics_purges":      "an instruction to the analytics store, and analytics is not restored",
		"analytics_read_floors": "a floor of the analytics store, and analytics is not restored",

		"profile_compile_problems": "what the compiler found, which its next pass over the restored tenant finds again",
	}
}

// fk is one line of foreign_keys.yaml.
type fk struct {
	Child, Parent         string
	ChildCols, ParentCols []string
	OnDelete              string
	// NullCols are the columns a `set_null(col)` key sets to NULL, and every column but tenant_id for a bare `set_null`.
	NullCols []string
}

var fkRe = regexp.MustCompile(`^(\w+)\(([^)]*)\) -> (\w+)\(([^)]*)\) (\w+)(?:\(([^)]*)\))?`)

type fixtures struct {
	tenant []string // tables.yaml, tenant tables other than tenants itself
	fks    map[string][]fk
	order  []string // the copied tables, parents first
}

func load() (*fixtures, error) {
	never := Never()
	tb, err := fs.ReadFile(catalogfixtures.FS, "tables.yaml")
	if err != nil {
		return nil, err
	}
	var t struct {
		Tenant []string `yaml:"tenant"`
	}
	if err := yaml.Unmarshal(tb, &t); err != nil {
		return nil, fmt.Errorf("tenant restore: tables.yaml: %w", err)
	}
	fb, err := fs.ReadFile(catalogfixtures.FS, "foreign_keys.yaml")
	if err != nil {
		return nil, err
	}
	var f struct {
		FKs []string `yaml:"foreign_keys"`
	}
	if err := yaml.Unmarshal(fb, &f); err != nil {
		return nil, fmt.Errorf("tenant restore: foreign_keys.yaml: %w", err)
	}
	c := &fixtures{fks: map[string][]fk{}}
	for _, line := range f.FKs {
		m := fkRe.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("tenant restore: foreign_keys.yaml: cannot read %q", line)
		}
		k := fk{Child: m[1], Parent: m[3], ChildCols: split(m[2]), ParentCols: split(m[4]), OnDelete: m[5]}
		if k.OnDelete == "set_null" {
			if m[6] != "" {
				k.NullCols = split(m[6])
			} else {
				for _, col := range k.ChildCols {
					if col != "tenant_id" {
						k.NullCols = append(k.NullCols, col)
					}
				}
			}
		}
		c.fks[k.Child] = append(c.fks[k.Child], k)
	}
	for _, name := range t.Tenant {
		if _, never := never[name]; !never && name != "tenants" {
			c.tenant = append(c.tenant, name)
		}
	}
	c.order, err = topo(c)
	return c, err
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// topo puts every copied table after the copied tables it has a key to. Ties go by name, so the order is the same on every run.
func topo(c *fixtures) ([]string, error) {
	in := map[string]bool{}
	for _, n := range c.tenant {
		in[n] = true
	}
	deps := map[string]map[string]bool{}
	for _, n := range c.tenant {
		deps[n] = map[string]bool{}
		for _, k := range c.fks[n] {
			if in[k.Parent] && k.Parent != n {
				deps[n][k.Parent] = true
			}
			if k.Parent == n {
				return nil, fmt.Errorf("tenant restore: %s has a key to itself, which one INSERT cannot order", n)
			}
		}
	}
	var out []string
	done := map[string]bool{}
	for len(out) < len(c.tenant) {
		var ready []string
		for _, n := range c.tenant {
			if done[n] {
				continue
			}
			ok := true
			for d := range deps[n] {
				if !done[d] {
					ok = false
				}
			}
			if ok {
				ready = append(ready, n)
			}
		}
		if len(ready) == 0 {
			return nil, fmt.Errorf("tenant restore: the foreign keys of the tenant tables have a cycle")
		}
		sort.Strings(ready)
		out = append(out, ready[0])
		done[ready[0]] = true
	}
	return out, nil
}

// Tables are the copied tables in the order of their insert.
func Tables() ([]string, error) {
	c, err := load()
	if err != nil {
		return nil, err
	}
	return append([]string(nil), c.order...), nil
}
