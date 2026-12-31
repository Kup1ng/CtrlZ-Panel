package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// deps are the two things the data-bundle commands take from outside, so that a test gives them a registry with announced sources and a
// fake that serves bodies, and no test of this command can reach a network. The binary uses source.Load (the embedded registry, in which a
// source is fetched only after the owner was told, 5.6 item 3) and realGetter.
type deps struct {
	registry func() (*source.Registry, error)
	getter   func(reg *source.Registry) (fetch.Getter, error)
	// inActions says the process runs in a GitHub Actions job, the one place `catalog r1` may download. Nil says it does not.
	inActions func() bool
}

// realDeps is a function and not a package variable, so that nothing can swap the build machine's registry or getter at run time.
func realDeps() deps {
	return deps{registry: source.Load, getter: realGetter, inActions: func() bool { return os.Getenv("GITHUB_ACTIONS") == "true" }}
}

// realGetter is the panel's own fetch client (p6-ops 6.5) with the hosts of the registry, so the build machine asks the same hosts under the
// same rules as the worker does: HTTPS on 443, a public address, a redirect inside the list, a size cap, and a Date header within an hour of
// this machine's clock. It trusts the roots at smshttp.BundlePath only, so a build machine without that file fetches nothing (the client
// fails closed); that is a Linux build machine's /etc/ssl/certs/ca-certificates.crt.
func realGetter(reg *source.Registry) (fetch.Getter, error) {
	return fetch.New(fetch.Config{Class: fetch.ClassCatalog, Hosts: fetcher.Hosts(reg)})
}

// classOf maps a bundle kind of the catalog role's data classes to its class; the other kinds have none.
func classOf(kind string) (source.Class, bool) {
	for _, c := range offline.Classes() {
		if string(c) == kind {
			return c, true
		}
	}
	return "", false
}

// cmdCatalog is `catalog fetch` and `catalog check` (p6-catalog 13), and the real data run `catalog r1` (17.7).
func cmdCatalog(ctx context.Context, args []string, out io.Writer, now time.Time, d deps) error {
	if len(args) == 0 {
		return errors.New("usage: catalog fetch|check|r1|r1-pin ...")
	}
	switch args[0] {
	case "fetch":
		return catalogFetch(ctx, args[1:], out, now, d)
	case "check":
		return catalogCheck(args[1:], out, now, d)
	case "r1":
		return catalogR1(ctx, args[1:], out, now, d)
	case "r1-pin":
		return catalogR1Pin(args[1:], out, d)
	case "fixture":
		return catalogFixture(ctx, args[1:], out, now)
	}
	return errors.New("usage: catalog fetch|check|r1|r1-pin ...")
}

func catalogFetch(ctx context.Context, args []string, out io.Writer, now time.Time, d deps) error {
	fs0 := flags("catalog fetch")
	class := fs0.String("class", "", "")
	dst := fs0.String("out", "", "")
	baseDir := fs0.String("base", "", "")
	prev := fs0.String("previous-base", "", "")
	allow := fs0.Bool("allow-failed", false, "")
	baseOnly := fs0.Bool("base-only", false, "")
	const usage = "usage: catalog fetch --class filters|services|geoip --out NEWDIR [--base DIR (services only, required there) --previous-base DIR --allow-failed --base-only (services only, asks no source)]"
	if err := fs0.Parse(args); err != nil || *dst == "" || fs0.NArg() != 0 {
		return errors.New(usage)
	}
	c, ok := classOf(*class)
	if !ok {
		return errors.New(usage)
	}
	reg, err := d.registry()
	if err != nil {
		return err
	}
	f := offline.Fetch{
		Check: offline.Check{Class: c, Registry: reg, Now: func() time.Time { return now }, AllowFailed: *allow, BaseOnly: *baseOnly},
		Out:   *dst,
	}
	// With --base-only no client is made: nothing is asked, and the client trusts a file that only a Linux build machine has (13.1 item 1).
	if !*baseOnly {
		if f.Getter, err = d.getter(reg); err != nil {
			return fmt.Errorf("the fetch client: %w", err)
		}
	}
	if *baseDir != "" {
		f.Base = os.DirFS(*baseDir)
	}
	if *prev != "" {
		f.Previous = os.DirFS(*prev)
	}
	rep, err := f.Run(ctx)
	if err != nil {
		return err
	}
	printReport(out, rep)
	return nil
}

func catalogCheck(args []string, out io.Writer, now time.Time, d deps) error {
	fs0 := flags("catalog check")
	class := fs0.String("class", "", "")
	dir := fs0.String("dir", "", "")
	prev := fs0.String("previous-base", "", "")
	allow := fs0.Bool("allow-failed", false, "")
	baseOnly := fs0.Bool("base-only", false, "")
	const usage = "usage: catalog check --class filters|services|geoip --dir DIR [--previous-base DIR --allow-failed --base-only (services only)]"
	if err := fs0.Parse(args); err != nil || *dir == "" || fs0.NArg() != 0 {
		return errors.New(usage)
	}
	c, ok := classOf(*class)
	if !ok {
		return errors.New(usage)
	}
	chk := offline.Check{Class: c, Now: func() time.Time { return now }, AllowFailed: *allow, BaseOnly: *baseOnly}
	rep, err := checkDir(d, chk, *dir, *prev)
	if err != nil {
		return err
	}
	printReport(out, rep)
	return nil
}

// checkDir is the check that `catalog check` runs and that `build dir` runs on its input for these three kinds, so a directory that was
// not made by `catalog fetch`, or was changed after it, is never signed. chk is the caller's without the registry, which is taken here.
func checkDir(d deps, chk offline.Check, dir, prev string) (offline.Report, error) {
	var err error
	if chk.Registry, err = d.registry(); err != nil {
		return offline.Report{}, err
	}
	if prev != "" {
		chk.Previous = os.DirFS(prev)
	}
	return offline.Directory(os.DirFS(dir), chk)
}

// printReport prints one line a source: its id, its result and its files. Nothing else of a source (no URL, no header) is printed.
func printReport(out io.Writer, r offline.Report) {
	for _, s := range r.Sources {
		fmt.Fprintf(out, "%s\t%s\t%d\n", s.ID, s.Result, s.Files)
	}
	if r.Class == source.ClassServices {
		fmt.Fprintf(out, "base\t%d services\n", r.BaseServices)
	}
	fmt.Fprintf(out, "%s: %d sources, %d not ok\n", r.Class, len(r.Sources), len(r.Failed()))
}
