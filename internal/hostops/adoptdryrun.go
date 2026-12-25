package hostops

// The dry run of the way back (P7 panel conversion 5.1 step 6, `adopt back --dry-run`): whether what the way back starts from is
// there, asked while the old panel runs and somebody is awake to repair it. It changes nothing and calls no Compose verb.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// adoptOldTag is the tag `prepare` gives the image of each running container: what the way back starts, whatever was pruned.
const adoptOldTag = ":pre-adopt"

// AdoptBackDryRun is nil when the way back could run: the copy of the tool is a program, systemd takes its units, every image of the
// old stack is held under its tag, and the old compose file, settings and secrets are where the old stack reads them.
func AdoptBackDryRun(ctx context.Context, env AdoptPrepareEnv) error {
	guard := AdoptGuard{Paths: env.Guard, Run: env.Run, State: AdoptStore{Dir: env.Paths.Ops}}
	if err := guard.toolThere(); err != nil {
		return err
	}
	units := []string{env.Guard.unit(AdoptJobUnit), env.Guard.unit(AdoptBackUnit), env.Guard.unit(AdoptDeadlineUnit)}
	if _, err := adoptVerb(ctx, env.Run, 90*time.Second, nil, append([]string{"verify-units"}, units...)...); err != nil {
		return fmt.Errorf("the units of the way back: %w", err)
	}
	for _, s := range adoptServices() {
		id, err := adoptVerb(ctx, env.Run, 90*time.Second, nil, "image-id", "ctrlz/"+s+adoptOldTag)
		if err != nil {
			return fmt.Errorf("asking for the old image of %s: %w", s, err)
		}
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("the image of the old %s is not held any more", s)
		}
	}
	compose := filepath.Join(env.Paths.Opt, "deploy", "compose")
	for _, f := range []string{filepath.Join(compose, "docker-compose.yml"), filepath.Join(compose, ".env")} {
		if fi, err := os.Lstat(f); err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("%s of the old panel is not there", f)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(env.Paths.Opt, "secrets")); err != nil || len(ents) == 0 {
		return errors.New("the secrets of the old panel are not there")
	}
	return nil
}
