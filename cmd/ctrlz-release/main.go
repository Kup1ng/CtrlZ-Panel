// Command ctrlz-release is the release builder of p6-ops 9.1 and 9.2. It runs on the build machine, never on
// a server, holds no key, and starts no process: the container steps are scripts/release-images.sh and the Go builds of
// the release set scripts/release-set.sh.
//
//	ctrlz-release sources    --sources FILE                       list the inputs and what each still needs
//	ctrlz-release pin        --sources FILE --cache DIR NAME      first fetch of an announced input; prints size and sha256
//	ctrlz-release fetch      --sources FILE --cache DIR NAME      fetch an announced, pinned input; prints its path
//	ctrlz-release check      --sources FILE                       report inputs whose upstream has a newer release
//	ctrlz-release catalog fetch --class C --out NEWDIR [--base DIR]   the fetch functions of the worker, run here (p6-catalog 13)
//	ctrlz-release catalog check --class C --dir DIR                the check that `build dir` runs on a filters, services or geoip directory
//	     (fetch, check and `build dir` take --base-only for a services bundle of the base alone, for which no source is asked)
//	ctrlz-release catalog r1 [--pins F] [--mode M] [--base DIR --eval DIR]   the real data run of p6-catalog 17.7, in GitHub Actions only
//	ctrlz-release catalog r1-pin --log FILE [--pins F] [--accept ID=H] --out NEW   the run's pins file from the hashes a run printed
//	ctrlz-release build dir  --kind K --from DIR --out DIR ...    a bundle directory and its unsigned manifest
//	ctrlz-release build dnsroot --zone F --anchors-deb DEB --out DIR
//	ctrlz-release build panel --repo DIR --out DIR ...            the tree of p7-admin-ops 10.2
//	ctrlz-release pack       --dir DIR --root root.json --out FILE   the signed directory as a .ctrlz file, read back
//	ctrlz-release compose    --compose F --version V [--out F]    release.yml (to stdout without --out)
//	ctrlz-release images     --compose F --version V [--sources F]   the plan; with --sources a pull needs its announcement
//	ctrlz-release images     --compose F --release-yml F --images DIR   check S5 on a finished release
//	ctrlz-release set plan                                        the files of the release set, for scripts/release-set.sh
//	ctrlz-release set seal   --dir DIR                            hold DIR to that list, write each program's .sha256
package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, appclock.Now())) }

func run(args []string, out, errw io.Writer, now time.Time) int {
	return runWith(args, out, errw, now, realDeps())
}

func runWith(args []string, out, errw io.Writer, now time.Time, d deps) int {
	if len(args) == 0 {
		return usage(errw)
	}
	var err error
	switch args[0] {
	case "sources":
		err = cmdSources(args[1:], out, now)
	case "pin":
		err = cmdFetch(args[1:], out, now, true)
	case "fetch":
		err = cmdFetch(args[1:], out, now, false)
	case "check":
		err = cmdCheck(args[1:], out, now)
	case "catalog":
		err = cmdCatalog(context.Background(), args[1:], out, now, d)
	case "build":
		err = cmdBuild(args[1:], out, now, d)
	case "pack":
		err = cmdPack(args[1:], out, now)
	case "compose":
		err = cmdCompose(args[1:], out)
	case "images":
		err = cmdImages(args[1:], out, now)
	case "set":
		err = cmdSet(args[1:], out)
	default:
		return usage(errw)
	}
	if err != nil {
		fmt.Fprintf(errw, "ctrlz-release: %v\n", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) int {
	fmt.Fprintln(w, "usage: ctrlz-release sources|pin|fetch|check|catalog|build|pack|compose|images|set ... (see the package comment)")
	return 2
}

// flags makes a quiet flag set: a bad flag is an error return, not a usage dump on stderr.
func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func cmdSources(args []string, out io.Writer, now time.Time) error {
	fs := flags("sources")
	path := fs.String("sources", "", "")
	if err := fs.Parse(args); err != nil || *path == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: sources --sources FILE")
	}
	s, err := release.LoadSources(*path)
	if err != nil {
		return err
	}
	for _, in := range s.Inputs {
		state := "unannounced"
		if in.Announcement(now) == nil {
			state = "announced"
		}
		pin := "image-pin-in-compose"
		if in.Kind == release.KindFile {
			pin = "unpinned"
			if in.Pinned() {
				pin = "pinned"
			}
		}
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\n", in.Name, in.Kind, state, pin)
	}
	return nil
}

func cmdFetch(args []string, out io.Writer, now time.Time, pin bool) error {
	fs := flags("fetch")
	path := fs.String("sources", "", "")
	cache := fs.String("cache", "", "")
	if err := fs.Parse(args); err != nil || *path == "" || *cache == "" || fs.NArg() != 1 {
		return fmt.Errorf("usage: fetch|pin --sources FILE --cache DIR NAME")
	}
	s, err := release.LoadSources(*path)
	if err != nil {
		return err
	}
	in, ok := s.Find(fs.Arg(0))
	if !ok {
		return fmt.Errorf("no input of that name")
	}
	f := &release.Fetcher{Cache: *cache, Now: func() time.Time { return now }}
	ctx := context.Background()
	if pin {
		size, sum, err := f.Pin(ctx, in)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "size: %d\nsha256: %s\n", size, sum)
		return nil
	}
	p, err := f.Fetch(ctx, in)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, p)
	return nil
}

func cmdCheck(args []string, out io.Writer, now time.Time) error {
	fs := flags("check")
	path := fs.String("sources", "", "")
	if err := fs.Parse(args); err != nil || *path == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: check --sources FILE")
	}
	s, err := release.LoadSources(*path)
	if err != nil {
		return err
	}
	f := &release.Fetcher{Now: func() time.Time { return now }}
	newer, skipped, err := f.Check(context.Background(), s)
	for _, n := range newer {
		fmt.Fprintf(out, "newer\t%s\t%s\t%s\n", n.Name, n.Have, n.Latest)
	}
	for _, n := range skipped {
		fmt.Fprintf(out, "skipped\t%s\tnot announced\n", n)
	}
	return err
}

func cmdBuild(args []string, out io.Writer, now time.Time, d deps) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: build dir|dnsroot|panel ...")
	}
	switch args[0] {
	case "dir":
		return buildDir(args[1:], out, now, d)
	case "dnsroot":
		return buildDNSRoot(args[1:], out, now)
	case "panel":
		return buildPanel(args[1:], out, now)
	}
	return fmt.Errorf("usage: build dir|dnsroot|panel ...")
}

// kindNames is a function and not a variable: a table that code could change is no closed list.
func kindNames() map[string]signv1.Kind {
	return map[string]signv1.Kind{
		"filters": signv1.Kind_KIND_FILTERS, "services": signv1.Kind_KIND_SERVICES, "geoip": signv1.Kind_KIND_GEOIP,
		"xray": signv1.Kind_KIND_XRAY, "unbound": signv1.Kind_KIND_UNBOUND, "os_debs": signv1.Kind_KIND_OS_DEBS,
		"node": signv1.Kind_KIND_NODE, "dnsroot": signv1.Kind_KIND_DNSROOT, "panel": signv1.Kind_KIND_PANEL,
	}
}

func buildDir(args []string, out io.Writer, now time.Time, d deps) error {
	fs := flags("build dir")
	kind := fs.String("kind", "", "")
	from := fs.String("from", "", "")
	dst := fs.String("out", "", "")
	tag := fs.String("tag", "", "")
	highest := fs.Uint64("highest", 0, "")
	minv := fs.Uint64("min-version", 0, "")
	prev := fs.String("previous-base", "", "")
	allow := fs.Bool("allow-failed", false, "")
	baseOnly := fs.Bool("base-only", false, "")
	if err := fs.Parse(args); err != nil || *from == "" || *dst == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: build dir --kind K --from DIR --out DIR [--tag S --highest N --min-version N --previous-base DIR --allow-failed --base-only (kind services only)]")
	}
	k, ok := kindNames()[*kind]
	if !ok {
		return fmt.Errorf("an unknown kind")
	}
	// These two have a builder that proves what it builds (the root zone, the Compose set); the generic one proves
	// nothing, so it would sign an unproven zone or an unchecked tree.
	if k == signv1.Kind_KIND_DNSROOT || k == signv1.Kind_KIND_PANEL {
		return fmt.Errorf("a %s bundle is built by build %s, which checks it", *kind, *kind)
	}
	// --base-only is a claim about what is signed, so it is never dropped in silence for a kind that has no base. (filters and geoip are
	// refused by the check itself.)
	class, isData := classOf(*kind)
	if *baseOnly && !isData {
		return fmt.Errorf("--base-only is for the kind services alone")
	}
	chk := offline.Check{Class: class, Now: func() time.Time { return now }, AllowFailed: *allow, BaseOnly: *baseOnly}
	// The data classes of the catalogue are judged by the importer's own reader, hash by hash, before a manifest is made: a directory that
	// `catalog fetch` did not write, or that was changed after it, is not signed. (The other kinds have a builder or a package check of their own.)
	if isData {
		if _, err := checkDir(d, chk, *from, *prev); err != nil {
			return err
		}
	}
	in, err := release.CollectDir(*from)
	if err != nil {
		return err
	}
	v := release.NextVersion(now.Unix(), *highest)
	min := *minv
	if min == 0 {
		min = v
	}
	m, err := release.BuildDir(*dst, release.Params{
		Kind: k, Version: v, MinVersion: min, CreatedAt: now.Unix(),
		ExpiresAt: release.ExpiryFor(k, now.Unix()), Tag: *tag,
	}, in)
	if err != nil {
		return err
	}
	if isData {
		// The check above read --from, and BuildDir read it again to copy and hash it: bytes changed in between would be signed unseen. The
		// check is therefore run once more on the directory BuildDir wrote, which is exactly what the manifest hashes (CB1-r1-8).
		if _, err := checkDir(d, chk, *dst, *prev); err != nil {
			_ = os.RemoveAll(*dst)
			_ = os.Remove(release.UnsignedPath(*dst))
			return err
		}
	}
	fmt.Fprintf(out, "%d files, version %d, unsigned manifest %s\n", len(m.Files), m.Version, release.UnsignedPath(*dst))
	return printSum(out, release.UnsignedPath(*dst))
}

// printSum prints the SHA-256 of an unsigned manifest, which `ctrlz-root sign-manifest` prints too before it signs: the
// signer compares the two, so that a file changed on the way to the offline machine is seen.
func printSum(out io.Writer, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "sha256 of %s: %x\n", filepath.Base(path), sha256.Sum256(b))
	return nil
}

func buildDNSRoot(args []string, out io.Writer, now time.Time) error {
	fs := flags("build dnsroot")
	zone := fs.String("zone", "", "")
	deb := fs.String("anchors-deb", "", "")
	dst := fs.String("out", "", "")
	highest := fs.Uint64("highest", 0, "")
	if err := fs.Parse(args); err != nil || *zone == "" || *deb == "" || *dst == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: build dnsroot --zone FILE --anchors-deb dns-root-data.deb --out DIR [--highest N]")
	}
	anchors, err := release.AnchorsFromDeb(*deb)
	if err != nil {
		return err
	}
	m, res, err := release.BuildDNSRoot(release.DNSRootOptions{
		Zone: *zone, Anchors: anchors, Out: *dst, Now: now.Unix(), Highest: *highest,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "serial %d, version %d, unsigned manifest %s\n", res.Serial, m.Version, release.UnsignedPath(*dst))
	return printSum(out, release.UnsignedPath(*dst))
}

func buildPanel(args []string, out io.Writer, now time.Time) error {
	fs := flags("build panel")
	var o release.PanelInputs
	info := fs.String("info", "", "")
	sources := fs.String("sources", "", "")
	fs.StringVar(&o.Repo, "repo", "", "")
	fs.StringVar(&o.Units, "units", "", "")
	fs.StringVar(&o.HostTool, "host-tool", "", "")
	fs.StringVar(&o.Images, "images", "", "")
	fs.StringVar(&o.Debs, "debs", "", "")
	fs.StringVar(&o.Bundles, "bundles", "", "")
	fs.StringVar(&o.Notices, "notices", "", "")
	fs.StringVar(&o.RootPath, "root", "", "")
	fs.StringVar(&o.Out, "out", "", "")
	fs.Uint64Var(&o.Highest, "highest", 0, "")
	fs.Uint64Var(&o.MinVersion, "min-version", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *info == "" || *sources == "" || o.Repo == "" || o.Units == "" || o.HostTool == "" ||
		o.Images == "" || o.Debs == "" || o.Bundles == "" || o.Notices == "" || o.RootPath == "" || o.Out == "" {
		return fmt.Errorf("usage: build panel --info F --sources F --repo DIR --units DIR --host-tool F --images DIR --debs DIR --bundles DIR --notices F --root F --out DIR")
	}
	ri, err := release.LoadReleaseInfo(*info)
	if err != nil {
		return err
	}
	o.Info = ri
	if o.Sources, err = release.LoadSources(*sources); err != nil {
		return err
	}
	o.Now = now.Unix()
	m, err := release.BuildPanel(o)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d files, version %d, unsigned manifest %s\n", len(m.Files), m.Version, release.UnsignedPath(o.Out))
	return printSum(out, release.UnsignedPath(o.Out))
}

func cmdPack(args []string, out io.Writer, now time.Time) error {
	fs := flags("pack")
	var o release.PackOptions
	fs.StringVar(&o.Dir, "dir", "", "")
	fs.StringVar(&o.ManifestPath, "manifest", "", "")
	fs.StringVar(&o.RootPath, "root", "", "")
	fs.StringVar(&o.Out, "out", "", "")
	fs.Uint64Var(&o.Highest, "highest", 0, "")
	if err := fs.Parse(args); err != nil || o.Dir == "" || o.RootPath == "" || o.Out == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: pack --dir DIR --root root.json --out FILE [--manifest F --highest N]")
	}
	o.Now = now.Unix()
	p, err := release.Pack(o)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s\t%d\t%s\n", p.SHA256, p.Size, o.Out)
	return nil
}

func cmdCompose(args []string, out io.Writer) error {
	fs := flags("compose")
	compose := fs.String("compose", "", "")
	version := fs.String("version", "", "")
	dst := fs.String("out", "", "")
	if err := fs.Parse(args); err != nil || *compose == "" || *version == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: compose --compose FILE --version V [--out FILE]")
	}
	b, err := os.ReadFile(*compose)
	if err != nil {
		return err
	}
	p, err := release.ImagePlan(b)
	if err != nil {
		return err
	}
	yml, err := release.RenderReleaseYML(p, *version)
	if err != nil {
		return err
	}
	if *dst == "" {
		_, err = out.Write(yml)
		return err
	}
	f, err := os.OpenFile(*dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(yml)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// cmdImages prints the plan the script follows ("pull REF TAG" for a third-party image, "built TAG" for one
// this tree builds), or with --release-yml and --images runs check S5 on a finished release.
func cmdImages(args []string, out io.Writer, now time.Time) error {
	fs := flags("images")
	compose := fs.String("compose", "", "")
	version := fs.String("version", "", "")
	rel := fs.String("release-yml", "", "")
	images := fs.String("images", "", "")
	sources := fs.String("sources", "", "")
	if err := fs.Parse(args); err != nil || *compose == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: images --compose FILE (--version V | --release-yml FILE --images DIR)")
	}
	b, err := os.ReadFile(*compose)
	if err != nil {
		return err
	}
	if *rel != "" {
		ry, err := os.ReadFile(*rel)
		if err != nil {
			return err
		}
		if err := release.CheckRelease(b, ry, *images); err != nil {
			return err
		}
		fmt.Fprintln(out, "ok")
		return nil
	}
	p, err := release.ImagePlan(b)
	if err != nil {
		return err
	}
	if *version == "" {
		return fmt.Errorf("a version is required")
	}
	var reg *release.Sources
	if *sources != "" {
		if reg, err = release.LoadSources(*sources); err != nil {
			return err
		}
	}
	// The whole plan is judged before one line is printed, so a script that reads it never starts on a plan it
	// would have to stop half way through.
	var lines []string
	for _, im := range p.Images {
		if im.Source == "" {
			lines = append(lines, "built "+im.Tag(*version))
			continue
		}
		// A pull is a fetch: with a registry given, the owner must have been told about this image first.
		if reg != nil {
			if err := announced(reg, im, now); err != nil {
				return err
			}
		}
		lines = append(lines, "pull "+im.Source+" "+im.Tag(*version))
	}
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
	return nil
}

// announced is nil when the registry entry of one of the image's services has been announced.
func announced(reg *release.Sources, im release.ImageSpec, now time.Time) error {
	for _, in := range reg.Inputs {
		for _, svc := range im.Services {
			if in.Kind == release.KindImage && in.Service == svc {
				return in.Announcement(now)
			}
		}
	}
	return fmt.Errorf("%s has no image entry in the registry", im.Name)
}
