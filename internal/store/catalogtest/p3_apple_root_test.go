package catalogtest_test

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Migration 0135: endpoints.apple_profile_root (docs/specs/p3-endpoints.md 7.3, D106). Its grants are those of apple_profile_generated_at, its
// values are NULL, the empty string or a lowercase SHA-256 hex, and one tenant never reads or writes another's.
func TestEndpointAppleProfileRootColumn(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B
	a, b := A.Tenant.String(), B.Tenant.String()
	upd := `UPDATE ctrlz.endpoints SET apple_profile_root = $2 WHERE id = $1`

	// The three states the column holds are accepted, and a value of any other shape is refused by the CHECK.
	fp := strings.Repeat("ab12", 16)
	for _, ok := range []string{"", fp} {
		if code := h.try("tenant", &a, upd, A.Endpoint, ok); code != "" {
			t.Errorf("the tenant records %q: SQLSTATE %q", ok, code)
		}
	}
	if code := h.try("tenant", &a, `UPDATE ctrlz.endpoints SET apple_profile_root = NULL WHERE id = $1`, A.Endpoint); code != "" {
		t.Errorf("the tenant clears the record: %q", code)
	}
	for _, bad := range []string{"x", strings.ToUpper(fp), fp[:63], fp + "0", strings.Repeat("g", 64), " " + fp[:63]} {
		if code := h.try("tenant", &a, upd, A.Endpoint, bad); code != "23514" {
			t.Errorf("record %q: SQLSTATE %q, want 23514", bad, code)
		}
	}

	// Who reads it: the roles that read apple_profile_generated_at, and no other.
	for _, role := range []string{"compiler", "admin"} {
		if code := h.try(role, nil, `SELECT apple_profile_root FROM ctrlz.endpoints`); code != "" {
			t.Errorf("%s cannot read the record: %q", role, code)
		}
	}
	for _, role := range []string{"hub", "worker", "scoped", "auth"} {
		if code := h.try(role, nil, `SELECT apple_profile_root FROM ctrlz.endpoints`); code != "42501" {
			t.Errorf("%s reads the record: %q, want permission denied", role, code)
		}
	}
	// Nobody but the tenant writes it.
	for _, role := range []string{"compiler", "admin", "hub", "worker"} {
		if code := h.try(role, nil, `UPDATE ctrlz.endpoints SET apple_profile_root = ''`); code != "42501" {
			t.Errorf("%s writes the record: %q, want permission denied", role, code)
		}
	}

	// Two tenants. A's record is set from outside the tenant role; B reads none of it and writes none of it.
	if _, err := h.super.Exec(h.ctx, `UPDATE ctrlz.endpoints SET apple_profile_root = $2 WHERE id = $1`, A.Endpoint, fp); err != nil {
		t.Fatal(err)
	}
	s := h.tenantStore()
	err := s.WithTenant(h.ctx, B.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		var n int
		if err := tx.DB().QueryRow(tx.Context(), `SELECT count(*) FROM ctrlz.endpoints WHERE id = $1`, A.Endpoint).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("tenant B sees A's Endpoint row: %d", n)
		}
		if err := tx.DB().QueryRow(tx.Context(), `SELECT count(*) FROM ctrlz.endpoints WHERE apple_profile_root = $1`, fp).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("tenant B finds A's record by its value: %d rows", n)
		}
		tag, err := tx.DB().Exec(tx.Context(), `UPDATE ctrlz.endpoints SET apple_profile_root = '' WHERE id = $1`, A.Endpoint)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Errorf("tenant B's UPDATE reached %d row of A's record", tag.RowsAffected())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var got string
	if err := h.super.QueryRow(h.ctx, `SELECT apple_profile_root FROM ctrlz.endpoints WHERE id = $1`, A.Endpoint).Scan(&got); err != nil || got != fp {
		t.Errorf("A's record after B's attempts: %q %v, want it unchanged", got, err)
	}
	// And the tenant reads its own.
	if out, code := h.texts("tenant", &a, `SELECT apple_profile_root FROM ctrlz.endpoints WHERE id = $1`, A.Endpoint); code != "" || len(out) != 1 || out[0] != fp {
		t.Errorf("tenant A reads its record: %v %q", out, code)
	}
	if out, code := h.texts("tenant", &b, `SELECT apple_profile_root FROM ctrlz.endpoints WHERE id = $1`, A.Endpoint); code != "" || len(out) != 0 {
		t.Errorf("tenant B reads A's record: %v %q", out, code)
	}
}
