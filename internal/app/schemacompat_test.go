package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// TestEveryRolePoolCarriesTheCodeCheck holds that no role is opened without the start check of p7-admin-ops 10.9 item 2: the api,
// the admin, the worker and its compiler pool, the hub (all eight pools copy the base config), and the one-shots and consoles all go
// through storeConfig. Mutation: drop the CodeCheck line of storeConfig, or return early for one role, and the role named here fails.
func TestEveryRolePoolCarriesTheCodeCheck(t *testing.T) {
	roles := []store.Role{store.RoleTenant, store.RoleHub, store.RoleCompiler, store.RoleWorker, store.RoleAdmin, store.RoleKeytool, store.RoleDomainApply}
	for name, cfg := range map[string]Config{
		"a config that never went through Run (a console tool)": {},
		"a config Run prepared":                                 {codeCheck: codeCheck(nil)},
	} {
		for _, r := range roles {
			if cfg.storeConfig(r, secret.New("x")).CodeCheck == nil {
				t.Errorf("%s: the pool of role %s has no CodeCheck", name, r)
			}
		}
	}
}

// TestCodeCheckJudgesTheFloorAndLogsOnce holds the closure to migrate.CheckCode: a floor above this binary's code refuses with the
// two numbers, a missing table refuses (this build carries the migration that creates it), a floor at or below passes, and a lazy
// pool that asks again on every connection logs one line. Mutation: make the closure return nil, or drop the sync.Once.
func TestCodeCheckJudgesTheFloorAndLogsOnce(t *testing.T) {
	var buf bytes.Buffer
	check := codeCheck(slog.New(slog.NewJSONHandler(&buf, nil)))
	code := migrate.Code()
	ctx := context.Background()

	if err := check(ctx, code, true); err != nil {
		t.Fatalf("floor equal to the code must pass: %v", err)
	}
	if err := check(ctx, 1, true); err != nil {
		t.Fatalf("floor below the code must pass: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("a pass logged: %s", buf.String())
	}
	var old *schemacompat.TooOldError
	for i := 0; i < 3; i++ {
		err := check(ctx, code+1, true)
		if !errors.As(err, &old) || old.Code != code || old.MinCode != code+1 {
			t.Fatalf("a floor above the code must be a TooOldError naming both numbers: %v", err)
		}
	}
	if err := check(ctx, 0, false); !errors.Is(err, schemacompat.ErrNoFloor) {
		t.Fatalf("a missing table must refuse for a build that carries schema_compat: %v", err)
	}
	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Fatalf("four refusals must log one line, got %d: %s", n, buf.String())
	}
	if strings.Contains(buf.String(), "password") {
		t.Fatal("the line names a secret")
	}
}
