package restore

import (
	"context"
	"errors"
	"fmt"
)

// ErrNotBuilt is what a seam answers until the package that owns it is built.
var ErrNotBuilt = errors.New("not built yet")

// ReleaseSwitcher is the version switch of `restore full --release N` (p7-admin-ops 9.6 step 4): it moves the link of the install tree to the kept
// release, so the placing of secrets and the rest of the restore read that release's Compose file. Package C3 builds it, because it uses the
// install tree (/opt/ctrlz/releases and current), and wires RealHost to it. Nothing is stopped or started by it; it is idempotent.
//
// C1R builds only the seam: Config calls it at the start of step 4 when restore.json holds a release, and a Host without it fails clearly,
// before the base is touched.
type ReleaseSwitcher interface {
	SwitchRelease(ctx context.Context, name string) error
}

func (c Config) switchRelease(ctx context.Context, name string) error {
	if name == "" {
		return nil
	}
	sw, ok := c.Host.(ReleaseSwitcher)
	if !ok {
		return fmt.Errorf("--release %s: the version switch: %w (package C3)", name, ErrNotBuilt)
	}
	return sw.SwitchRelease(ctx, name)
}
