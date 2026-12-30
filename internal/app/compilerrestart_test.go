package app_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestRestartOnceCommand is `ctrlz worker --restart-once` (p7-admin-ops 9.13 item 17, check 9 of the rehearsal) on a migrated database, through its real entry
// point: with the flag of restore_state set it writes the log and exits 0 with the flag clear; with the flag clear it refuses (exit 1) so that "exit 0" always
// says a restart happened; without its credentials it exits 1 and says which variable is missing, never a password. It is a container test (GitHub, D69).
// Mutation: returning nil from RestartOnce when the flag is already clear makes the second case exit 0.
func TestRestartOnceCommand(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	vars := dbEnv(t, d, "ctrlz_worker")
	cpw := writeSecret(t, "cpw", d.Password("ctrlz_compiler").Reveal())
	vars["CTRLZ_DB_COMPILER_PASSWORD_FILE"] = cpw
	vars["CTRLZ_ARTIFACTS_DIR"] = t.TempDir()
	run := func(m map[string]string) (int, string) {
		var errb bytes.Buffer
		return app.RunCompilerRestartOnce(ctx, env(m), &errb), errb.String()
	}
	flag := func() bool {
		var on bool
		if err := d.Scan(ctx, "SELECT log_restart_wanted FROM ctrlz.restore_state WHERE singleton", nil, &on); err != nil {
			t.Fatal(err)
		}
		return on
	}

	if err := d.Exec(ctx, "UPDATE ctrlz.restore_state SET log_restart_wanted = false"); err != nil {
		t.Fatal(err)
	}
	if code, msg := run(vars); code == 0 || !strings.Contains(msg, "restart") {
		t.Errorf("a restart nobody asked for: exit %d, %q", code, msg)
	}

	if err := d.Exec(ctx, "UPDATE ctrlz.restore_state SET log_restart_wanted = true"); err != nil {
		t.Fatal(err)
	}
	if code, msg := run(vars); code != 0 || flag() {
		t.Errorf("the restart: exit %d, flag still set=%v, %q", code, flag(), msg)
	}

	// No compiler credentials: it says what is missing and names no password.
	bad := map[string]string{}
	for k, v := range vars {
		if k != "CTRLZ_DB_COMPILER_PASSWORD_FILE" {
			bad[k] = v
		}
	}
	code, msg := run(bad)
	if code == 0 || !strings.Contains(msg, "CTRLZ_DB_COMPILER_PASSWORD_FILE") || strings.Contains(msg, d.Password("ctrlz_compiler").Reveal()) {
		t.Errorf("without the compiler credentials: exit %d, %q", code, msg)
	}
}
