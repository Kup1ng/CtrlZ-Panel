// Command mkstub makes the stand-ins of the six bundles a panel release carries (release.PanelKinds), for the lab release of
// the adopt job (p7-panel-convert 11): `ctrlz adopt` unpacks and verifies a release and imports none of its bundles, so the
// job needs files that the release builder accepts and not their real contents, which would have to be fetched.
//
//	mkstub --out DIR
//
// It writes DIR/<kind>/ and the unsigned manifest beside it for each kind and prints "<kind> <version>" lines;
// scripts/adoptlab/run.sh signs and packs them with the product tools. It lives in the lab harness: a release holds nothing
// built from it.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, appclock.Now())) }

func run(args []string, out, errw io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("mkstub", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var dir string
	fs.StringVar(&dir, "out", "", "")
	if err := fs.Parse(args); err != nil || dir == "" || fs.NArg() != 0 {
		fmt.Fprintln(errw, "usage: mkstub --out DIR")
		return 2
	}
	made, err := Make(dir, now)
	if err != nil {
		fmt.Fprintf(errw, "mkstub: %v\n", err)
		return 1
	}
	for _, s := range made {
		fmt.Fprintf(out, "%s %d\n", s.Name, s.Version)
	}
	return 0
}

// Stub is one bundle directory that was made.
type Stub struct {
	Name    string
	Kind    signv1.Kind
	Version uint64
}

// kindName is the name `build panel` demands of a bundle's file, <kind>-<version>.ctrlz; a kind without one here fails the
// run, so a seventh kind of a panel release can not go missing without a word.
func kindName(k signv1.Kind) (string, bool) {
	name, ok := map[signv1.Kind]string{
		signv1.Kind_KIND_NODE: "node", signv1.Kind_KIND_XRAY: "xray", signv1.Kind_KIND_DNSROOT: "dnsroot",
		signv1.Kind_KIND_GEOIP: "geoip", signv1.Kind_KIND_SERVICES: "services", signv1.Kind_KIND_FILTERS: "filters",
	}[k]
	return name, ok
}

// Make writes one directory for each kind of a panel release, under dir.
func Make(dir string, now time.Time) ([]Stub, error) {
	var made []Stub
	for _, k := range release.PanelKinds() {
		name, ok := kindName(k)
		if !ok {
			return nil, fmt.Errorf("no name for the kind %v", k)
		}
		// pack asks a dnsroot bundle for its root.zone and nothing of the others.
		file := "stub.txt"
		if k == signv1.Kind_KIND_DNSROOT {
			file = "root.zone"
		}
		v := release.NextVersion(now.Unix(), 0)
		_, err := release.BuildDir(filepath.Join(dir, name), release.Params{
			Kind: k, Version: v, MinVersion: v, CreatedAt: now.Unix(), ExpiresAt: release.ExpiryFor(k, now.Unix()),
		}, []release.Input{{Path: file, Data: []byte("adoptlab: a stand-in of a " + name + " bundle\n")}})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		made = append(made, Stub{Name: name, Kind: k, Version: v})
	}
	return made, nil
}
