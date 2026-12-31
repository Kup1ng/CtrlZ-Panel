package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// RunCompilerRestartOnce is `ctrlz worker --restart-once` (p7-admin-ops 9.13 item 17, check 9 of the rehearsal): the worker's compiler alone, as a one-off on
// the compiler pool, which writes the new log of a restore and ends. It exits 0 once the flag of restore_state is clear and non-zero on any other end, within
// compiler.RestartOnceMax. It starts no other loop and opens no listener.
func RunCompilerRestartOnce(ctx context.Context, getenv Getenv, errOut io.Writer) int {
	if err := runCompilerRestartOnce(ctx, getenv); err != nil {
		fmt.Fprintln(errOut, "ctrlz worker --restart-once:", err)
		return 1
	}
	return 0
}

// RunCompilerRestartOnceMain is RunCompilerRestartOnce on the process's own environment.
func RunCompilerRestartOnceMain(ctx context.Context) int {
	return RunCompilerRestartOnce(ctx, os.Getenv, os.Stderr)
}

func runCompilerRestartOnce(ctx context.Context, getenv Getenv) error {
	cfg, err := LoadConfig(RoleWorker, getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if cfg.DBHost == "" || cfg.ArtifactsDir == "" || cfg.CompilerPassword.IsZero() {
		return errors.New("it needs CTRLZ_DB_HOST, CTRLZ_DB_COMPILER_PASSWORD_FILE and CTRLZ_ARTIFACTS_DIR")
	}
	cfg.DBMaxConns = 2
	st, err := store.Open(ctx, cfg.storeConfig(store.RoleCompiler, cfg.CompilerPassword))
	if err != nil {
		return fmt.Errorf("compiler database: %w", err)
	}
	defer st.Close()
	arts, err := compiler.NewDirArtifacts(cfg.ArtifactsDir)
	if err != nil {
		return err
	}
	comp, err := compiler.New(compiler.Config{Backend: compiler.NewDB(st), Artifacts: arts, Log: discardLog(), Holder: uuid.NewString()})
	if err != nil {
		return err
	}
	return comp.RestartOnce(ctx, 0)
}
