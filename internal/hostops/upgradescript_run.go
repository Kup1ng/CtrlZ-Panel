package hostops

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
)

// UpgradeScript runs the verbs of host-upgrade.sh (p7-admin-ops 10.9 item 6). The script is the one this binary embeds, written under Dir
// before each call, so the tool of release N drives the files of release N-1 after a rollback with the verbs it knows.
type UpgradeScript struct {
	Run Runner
	Dir string // /var/lib/ctrlz-host
}

// Do writes the script and runs one verb on the release directory.
func (u UpgradeScript) Do(ctx context.Context, verb, releaseDir string, args ...string) error {
	_, err := u.Output(ctx, verb, releaseDir, args...)
	return err
}

// Output is Do that returns what the verb printed (the hub pin is read this way). The verbs print nothing secret.
func (u UpgradeScript) Output(ctx context.Context, verb, releaseDir string, args ...string) ([]byte, error) {
	if err := WriteAtomic(u.Dir, upgradescript.Name, upgradescript.Text(), 0o700, nil); err != nil {
		return nil, fmt.Errorf("the upgrade script could not be written: %w", err)
	}
	return u.Run.Run(ctx, "sh", append([]string{filepath.Join(u.Dir, upgradescript.Name), verb, releaseDir}, args...)...)
}
