package hostcli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// wireRestoreSeams gives the real host the parts of `restore full` that live in package backup, which restore cannot import: the opening of a `secrets`
// object (step 4 and the key lines of step 8), the ClickHouse set that step 9 restores and the release name. Wired whatever this command line says: a
// resume follows the flags that restore.json holds, not its own (C1-r1-4).
func wireRestoreSeams(rh *restore.RealHost, be *backup.Env, bd BackupDeps, ids []age.Identity, lines []catalog.Line) {
	rh.Secrets = restore.SecretsConfig{
		Dir: bd.Paths.SecretsDir, ComposeEnv: bd.Paths.ComposeEnv, Trust: bd.Paths.TrustDir, Conf: bd.Paths.Conf,
		Release: be.Release,
		Open: func(context.Context) (*restore.SecretsSet, catalog.Line, error) {
			return backup.OpenNewestSecrets(be.Paths.Repo, ids, lines)
		},
		OpenLine: func(_ context.Context, l catalog.Line) (*restore.SecretsSet, error) {
			return backup.OpenSecretsLine(be.Paths.Repo, ids, l)
		},
	}
	rh.ClickHouse = func(ctx context.Context, l catalog.Line) error { return be.CHRestoreLine(ctx, ids, l) }
}

// secretsPreflight is step 1 for the secrets set (9.6, as built in 9.13 item 17): before restore.json is written and before anything stops, a live
// server without --secrets with a file that the Compose file names missing or empty is refused with the names; a placing (--secrets, or a new server)
// needs a `secrets` object that opens and is well-formed. The set is wiped at once; nothing is printed of it.
func secretsPreflight(ctx context.Context, rh *restore.RealHost, rf *restoreFlags, lines []catalog.Line, ids []age.Identity, repo string) error {
	st := restore.State{}
	if rf.secrets {
		st.Flags = []string{"secrets"}
	}
	mode, missing, err := rh.SecretsMode(ctx, st)
	if err != nil {
		return fmt.Errorf("the secret files cannot be judged: %w", err)
	}
	if mode == restore.SecretsLive {
		if len(missing) > 0 {
			return fmt.Errorf("secret files that the Compose file names are missing or empty: %s. Nothing was changed; run it again with --secrets to place them from the newest secrets object", strings.Join(missing, ", "))
		}
		return nil
	}
	// The object opens, and every refusal of the placing that can be known now is found now: a kek line with other bytes, a Compose or .env.example file that
	// does not read, a directory that cannot be written. In step 4 the data is already aside and `restore abort` is refused (R3-6).
	problems, err := rh.SecretsDryRun(ctx, mode)
	if err != nil {
		return errors.New("the newest secrets object cannot be used: " + err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("the placing of the secrets would be refused. Nothing was changed:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}
