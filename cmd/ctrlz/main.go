// Command ctrlz is the one binary of the Panel. The first argument picks the
// role it runs as:
//
//	ctrlz api        tenant-facing API and sessions   (database role ctrlz_tenant)
//	ctrlz admin      admin API                        (ctrlz_admin)
//	ctrlz worker     background jobs and sweeps       (ctrlz_worker, ctrlz_compiler)
//	ctrlz hub        node-facing hub                  (ctrlz_hub)
//	ctrlz worker --restart-once   the compiler alone: write the new log of a restore and end (rehearsal check 9, p7-admin-ops 9.10)
//	ctrlz migrate    apply database migrations, exit  (ctrlz_migrator)
//	ctrlz migrate-analytics   apply the ClickHouse migrations, exit (ClickHouse ctrlz_migrator)
//
//	ctrlz healthcheck URL   exit 0 if URL answers 200 (container healthchecks)
//	ctrlz keys derive       write the per-domain key files from kek_root (no database)
//	ctrlz rekey user_totp   re-encrypt TOTP seeds under the newest key (one-shot, worker role)
//	ctrlz unlock-user TENANT   clear the login throttle of a locked-out account (run in the api container by `sudo ctrlz unlock-user`, p7-admin-ops 5.8)
//	ctrlz rotate-endpoint TENANT ID...   give Endpoints that a restore brought back a working identity (run in the api container by the host tool, p7-admin-ops 9.6, 9.9)
//	ctrlz declare-lost user_totp --key-number N --yes   clear seeds of a lost key (one-shot, worker role)
//	ctrlz catalog load-fixture FILE   a catalog version from a fixture file of shared/vectors (lab and dev only, P4 6.3)
//	ctrlz catalog gate --base DIR --now DATE ...   the offline service gate over a base (p6-catalog.md 8.7, scripts/service-gate)
//	ctrlz domain-apply [--commit|--prune] apply a domain change on the server (one-shot, role ctrlz_domain_apply; scripts/domain-apply.sh)
//	ctrlz root keygen|init|rotate|sign-manifest   the offline root of trust (p6-ops 4; run on the offline machine, never on the panel server)
//	ctrlz ctrlz-admin ...   the admin command line (the same as running it as ctrlz-admin)
//
// One binary keeps the image small and the version of every role identical.
// The roles stay separate processes with separate credentials.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	_ "time/tzdata" // Asia/Tehran and friends, in an image with no zoneinfo

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/domainapply"
	"github.com/Kup1ng/CtrlZ-Panel/internal/rootcmd"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The image has one binary and a ctrlz-admin link to it (spec 17.1), so the
	// admin command line is chosen by the name it was started under.
	if adminName(os.Args[0]) {
		return admincli.Run(ctx, args)
	}
	if len(args) == 0 {
		return usage()
	}

	if args[0] == "healthcheck" {
		if len(args) != 2 {
			return usage()
		}
		if err := app.HealthCheck(ctx, args[1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	// The one-off compiler of the rehearsal (p7-admin-ops 9.13 item 17): `ctrlz worker --restart-once` writes the new log of a restore and ends.
	if len(args) == 2 && args[0] == "worker" && args[1] == "--restart-once" {
		return app.RunCompilerRestartOnceMain(ctx)
	}
	switch args[0] {
	case "ctrlz-admin":
		// The image's entrypoint is ctrlz, so `docker compose run admin ctrlz-admin ...`
		// arrives here.
		return admincli.Run(ctx, args[1:])
	case "keys":
		return admincli.RunKeys(ctx, args[1:], admincli.Env{})
	case "rekey":
		return admincli.RunRekey(ctx, args[1:], admincli.Env{})
	case "catalog":
		return app.RunCatalogMain(ctx, args[1:])
	case "root":
		return rootcmd.Run(ctx, args[1:], rootcmd.Env{})
	case "unlock-user":
		return admincli.RunUnlockUser(ctx, args[1:], admincli.Env{})
	case "rotate-endpoint":
		return admincli.RunRotateEndpoint(ctx, args[1:], admincli.Env{})
	case "declare-lost":
		return admincli.RunDeclareLost(ctx, args[1:], admincli.Env{})
	case "key-counts":
		return admincli.RunKeyCounts(ctx, args[1:], admincli.Env{})
	case "domain-apply":
		return domainapply.Run(ctx, args[1:], domainapply.Env{})
	case "migrate-analytics":
		// Not a role: it has no Postgres connection and no listener. Compose runs it as a one-shot that
		// no service waits for, so a ClickHouse that is down or a migration that fails stops no login.
		return runMigrateAnalytics(ctx)
	}
	role, err := app.ParseRole(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return usage()
	}
	if err := app.Run(ctx, role, app.Options{}); err != nil {
		// Errors never carry secrets: configuration errors name variables,
		// not values, and store errors drop driver detail.
		fmt.Fprintf(os.Stderr, "ctrlz %s: %v\n", role, err)
		return 1
	}
	return 0
}

// runMigrateAnalytics runs the ClickHouse migrations. app.MigrateAnalytics reads the environment: the lint
// lets only internal/app and internal/admincli do that.
func runMigrateAnalytics(ctx context.Context) int {
	if err := app.MigrateAnalytics(ctx, app.Options{}); err != nil {
		fmt.Fprintf(os.Stderr, "ctrlz migrate-analytics: %v\n", err)
		return 1
	}
	return 0
}

func usage() int {
	var names []string
	for _, r := range app.Roles() {
		names = append(names, string(r))
	}
	fmt.Fprintf(os.Stderr, "usage: ctrlz {%s}\n", strings.Join(names, "|"))
	fmt.Fprintln(os.Stderr, "       ctrlz healthcheck URL")
	fmt.Fprintln(os.Stderr, "       ctrlz migrate-analytics")
	fmt.Fprintln(os.Stderr, "       ctrlz keys derive [--dir DIR] [--rotate DOMAIN]")
	fmt.Fprintln(os.Stderr, "       ctrlz rekey <domain>")
	fmt.Fprintln(os.Stderr, "       ctrlz domain-apply [--commit|--prune]")
	fmt.Fprintln(os.Stderr, "       ctrlz unlock-user TENANT")
	fmt.Fprintln(os.Stderr, "       ctrlz rotate-endpoint TENANT ID...")
	fmt.Fprintln(os.Stderr, "       ctrlz declare-lost user_totp --key-number N --yes")
	fmt.Fprintln(os.Stderr, "       ctrlz key-counts user_totp")
	fmt.Fprintln(os.Stderr, "       ctrlz root keygen|init|rotate|sign-manifest ...")
	fmt.Fprintln(os.Stderr, "       ctrlz ctrlz-admin <command>")
	return 2
}

// adminName reports whether the binary was started as ctrlz-admin. On Windows
// the name carries .exe.
func adminName(argv0 string) bool {
	base := filepath.Base(argv0)
	return base == "ctrlz-admin" || base == "ctrlz-admin.exe"
}
