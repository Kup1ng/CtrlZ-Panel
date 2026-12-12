// Command genmig expands migrations/postgres/src into migrations/postgres and keeps the
// manifest of applied migrations (migrations/postgres/applied.sum).
//
//	go run ./tools/genmig                   write the expanded files, add the line of a new migration
//	go run ./tools/genmig -check            fail if the committed files or the manifest differ
//	go run ./tools/genmig -bump 0033_x.sql  accept an edit of a listed migration (a reviewed decision)
//	go run ./tools/genmig -against <earlier applied.sum> [-allow 0010_x.sql]   fail unless the manifest only adds lines to the earlier one
//	(every mode lints the migrations above the one that creates schema_compat: P7 spec 10.5)
//	go run ./tools/genmig -init             list every migration of a tree that has no manifest yet (first listing only)
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrategen"
)

func main() {
	check := flag.Bool("check", false, "verify instead of writing")
	src := flag.String("src", "migrations/postgres/src", "macro sources")
	out := flag.String("out", "migrations/postgres", "expanded migrations")
	sum := flag.String("sum", "migrations/postgres/applied.sum", "manifest of applied migrations")
	init := flag.Bool("init", false, "start a manifest that is missing or empty (first listing only; a deleted manifest is restored from version control, not started again)")
	against := flag.String("against", "", "an earlier applied.sum (the last published snapshot's): fail for a line that changed or went, or a newest line that moved back")
	allow := flag.String("allow", "", "with -against: comma separated migration files whose change was decided on purpose")
	ch := flag.String("clickhouse", "migrations/clickhouse", "ClickHouse migrations (header lint only)")
	bump := flag.String("bump", "", "comma separated migration files whose edit is accepted into the manifest")
	flag.Parse()
	if *against != "" {
		var allowed []string
		if *allow != "" {
			allowed = strings.Split(*allow, ",")
		}
		if err := migrategen.VerifyAppendOnly(*sum, *against, allowed); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	names, err := migrategen.Generate(*src, *out, *check)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Before the manifest, so a migration the lint refuses is never listed. Dormant until a migration creates schema_compat
	// (P7 spec 10.5): the published files are never read.
	if err := lintMigrations(*out, *ch); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *check {
		if err := migrategen.VerifyManifest(*out, *sum); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var bumps []string
	if *bump != "" {
		bumps = strings.Split(*bump, ",")
	}
	added, bumped, err := migrategen.UpdateManifest(*out, *sum, bumps, *init)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("expanded %d migration files, listed %d new, bumped %d\n", len(names), len(added), len(bumped))
}

// lintMigrations runs the expand/contract lint over the expanded Postgres files and, once the lint is live, over the
// ClickHouse ones.
func lintMigrations(pgDir, chDir string) error {
	res, err := migrategen.LintDir(pgDir)
	if err != nil {
		return err
	}
	problems := res.Problems
	if res.Floor > 0 {
		chProblems, err := migrategen.LintClickHouseDir(chDir, migrategen.ClickHouseLintFloor)
		if err != nil {
			return err
		}
		problems = append(problems, chProblems...)
	}
	if len(problems) == 0 {
		return nil
	}
	lines := make([]string, 0, len(problems))
	for _, p := range problems {
		lines = append(lines, "  "+p.String())
	}
	return errors.New("migrategen: the expand/contract lint refuses:\n" + strings.Join(lines, "\n"))
}
