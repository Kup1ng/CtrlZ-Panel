package hostcli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// `ctrlz-host bundle verify FILE` and `bundle import FILE` (p6-ops 6.2 item 1, 9.7). The work is hostops.BundleImportConfig; this file is
// the command line around it: the arguments, the lock and the words. Every identifier here starts with bundleImp or is runBundle, so the
// files of other packages of this directory cannot clash with it.
//
// `verify` reads and changes nothing, so it takes no lock and does not ask for root (the trust directory is world-readable). `import`
// changes the host, so it is a guarded command: root on Ubuntu 24.04, the host lock, and no open restore. Step 6 of `install` does not come
// here; it calls the same hostops function through bundleImpSeam, under the lock the install already holds.

const bundleImpUsage = "usage: ctrlz-host bundle verify FILE | bundle import FILE"

// bundleImpInboxDir is /srv/ctrlz/inbox, or the same below the Srv path a test or the lab gives.
func bundleImpInboxDir(srv string) string {
	if srv == "" {
		srv = hostops.DefaultInstallPaths().Srv
	}
	return filepath.Join(srv, "inbox")
}

// bundleImpConfig is the import of this run. e.Ops.Chown is the one seam of a test that does not run as root; it is a path-based chown
// that the real host never sets (the real one is the fchown on the open handle, which no name can redirect), so it is read here for
// the command and not for the install.
func bundleImpConfig(e Env) hostops.BundleImportConfig {
	c := hostops.BundleImportConfig{TrustDir: e.TrustDir, InboxDir: bundleImpInboxDir(e.Ops.Paths.Srv), Now: e.Now}
	if chown := e.Ops.Chown; chown != nil {
		c.ChownFile = func(f *os.File, uid, gid int) error { return chown(f.Name(), uid, gid) }
	}
	return c
}

// bundleImpSeam is the value of InstallEnv.ImportBundle for the real install (o has its paths and clock filled by opsEnv).
func bundleImpSeam(o hostops.InstallEnv) func(ctx context.Context, file string) error {
	return hostops.BundleImportConfig{TrustDir: o.Paths.Trust, InboxDir: bundleImpInboxDir(o.Paths.Srv), Now: o.Now}.InstallSeam()
}

func runBundle(ctx context.Context, e Env, args []string) int {
	if len(args) != 2 || (args[0] != "verify" && args[0] != "import") || args[1] == "" || strings.HasPrefix(args[1], "-") {
		fmt.Fprintln(e.Stderr, bundleImpUsage)
		return ExitUsage
	}
	file := args[1]
	if args[0] == "verify" {
		info, err := bundleImpConfig(e).Verify(ctx, file)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host bundle verify: %v\n", err)
			return ExitFailed
		}
		bundleImpPrint(e, info)
		return ExitOK
	}
	return guarded(ctx, e, "bundle import", true, func() int {
		res, err := bundleImpConfig(e).Import(ctx, file)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host bundle import: %v\n", err)
			return ExitFailed
		}
		bundleImpPrint(e, &res.BundleInfo)
		fmt.Fprintf(e.Stdout, "imported: in the inbox as %s\n", res.Name)
		fmt.Fprintln(e.Stdout, "the worker takes it within about 15 seconds; `ctrlz-admin bundles` shows its row")
		return ExitOK
	})
}

// bundleImpPrint writes what the signed manifest says. Nothing in it is a secret: key ids are public, and the tag is quoted so that it
// cannot carry an escape sequence to the terminal.
func bundleImpPrint(e Env, i *hostops.BundleInfo) {
	fmt.Fprintf(e.Stdout, "kind:      %s\n", i.Kind)
	fmt.Fprintf(e.Stdout, "version:   %d\n", i.Version)
	fmt.Fprintf(e.Stdout, "created:   %s\n", time.Unix(i.CreatedAt, 0).UTC().Format(time.RFC3339))
	fmt.Fprintf(e.Stdout, "tag:       %s\n", strconv.QuoteToASCII(i.Tag))
	fmt.Fprintf(e.Stdout, "files:     %d\n", i.Files)
	fmt.Fprintf(e.Stdout, "size:      %d bytes\n", i.Size)
	fmt.Fprintf(e.Stdout, "sha256:    %s\n", i.SHA256)
	fmt.Fprintf(e.Stdout, "signed by: %s\n", strings.Join(i.KeyIDs, ", "))
}
