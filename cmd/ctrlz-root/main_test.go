package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/toolcmd"
)

// TestMain lets a test run this test binary as the program itself (ceremony_test.go): the environment variable is read
// before the testing package parses a flag, so the arguments are the program's own.
func TestMain(m *testing.M) {
	if os.Getenv("CTRLZ_AS_ROOT") == "1" {
		os.Exit(run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// TestItRefusesAPanelServer: the refusal marks of a panel server hold for this program as for `ctrlz root` (p4-nodes 3.3).
// Mutations caught: a main that hands rootcmd an Env whose Exists says no, and an override that is on by default; both write
// a root key beside the .env of a running panel.
func TestItRefusesAPanelServer(t *testing.T) {
	t.Chdir(t.TempDir())
	// On a machine with a Docker socket, as GitHub's runner is, the real socket is a mark by itself: judged before the
	// .env is planted, so the refusal can have no other cause.
	for _, sock := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if _, err := os.Stat(sock); err == nil {
			if got := run([]string{"keygen", "--out", "with-socket"}); got != 1 {
				t.Errorf("keygen beside %s exited %d, want 1", sock, got)
			}
			if _, err := os.Stat("with-socket"); !os.IsNotExist(err) {
				t.Errorf("a key was written beside %s", sock)
			}
			break
		}
	}
	if err := os.MkdirAll(filepath.Join("deploy", "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("deploy", "compose", ".env"), []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"keygen", "--out", "k"},
		{"init", "--out-dir", "root", "--policy-pub", "p"},
		{"rotate", "--root", "r", "--key", "k1", "--out", "o"},
		{"sign-manifest", "--root", "r", "--kind", "node", "--key", "k1", "--out", "o", "unsigned"},
	} {
		if got := run(args); got != 1 {
			t.Errorf("%s beside deploy/compose/.env exited %d, want 1", args[0], got)
		}
	}
	for _, p := range []string{"k", "k.pub", "root", "o"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was written by a refused command", p)
		}
	}
	if got := run([]string{"keygen", "--out", "k", "--i-understand-online"}); got != 0 {
		t.Errorf("the override exited %d, want 0", got)
	}
}

// goPackage is one package of the program's import graph, as `go list` reports it.
type goPackage struct {
	path     string
	standard bool
	imports  []string
}

// The program that holds the root keys runs on a machine with no network and must be able to do nothing on one. ownPackages
// and the protobuf runtime are all it may link beside the standard library: a closed list, so a new dependency of
// internal/rootcmd or internal/trust is a line a reviewer reads here. A list of banned libraries would pass the next one.
const protobufModule = "google.golang.org/protobuf/"

func ownPackages() []string {
	const panel, shared = "github.com/Kup1ng/CtrlZ-Panel/", "github.com/Kup1ng/CtrlZ-Shared/"
	return []string{
		panel + "cmd/ctrlz-root", panel + "internal/rootcmd", panel + "internal/trust", panel + "internal/appclock",
		shared + "manifest", shared + "gen/ctrlz/common/v1", shared + "gen/ctrlz/policy/v1", shared + "gen/ctrlz/sign/v1",
	}
}

// graphProblems judges an import graph: no server, database or network client package.
//
// The standard package net is in the graph all the same, and it cannot leave: crypto/x509, which writes and reads the PEM
// form of the keys, imports it for the address types of certificates. So net is allowed as crypto/x509's import and no
// one else's, which keeps any code here from dialling or listening.
func graphProblems(pkgs []goPackage) []string {
	var out []string
	own := ownPackages()
	for _, p := range pkgs {
		switch {
		case !p.standard && !slices.Contains(own, p.path) && !strings.HasPrefix(p.path, protobufModule):
			out = append(out, p.path+" is linked and is not on the closed list")
		case p.standard:
			for _, banned := range []string{"net/http", "net/rpc", "net/smtp", "net/textproto", "crypto/tls", "database", "os/exec", "plugin", "log/syslog"} {
				if p.path == banned || strings.HasPrefix(p.path, banned+"/") {
					out = append(out, p.path+" is linked: a server, database or network client package")
				}
			}
		}
		if p.path != "crypto/x509" && slices.Contains(p.imports, "net") {
			out = append(out, p.path+" imports net")
		}
	}
	return out
}

// The release ships ctrlz-root.exe, and no push job compiles this program for Windows: the lab that builds the release set
// is started by hand. Mutations caught: a compile error in a Windows file of the program or of what it links, and a call
// that only Unix has.
func TestTheProgramBuildsForWindows(t *testing.T) {
	out, err := toolcmd.Go(t.Context(), []string{"GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off"},
		"build", "-o", filepath.Join(t.TempDir(), "ctrlz-root.exe"), ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build for windows: %v\n%s", err, out)
	}
}

func TestTheProgramHoldsNoServerDatabaseOrNetworkClient(t *testing.T) {
	// Both systems the release is built for: a file for one of them can import what the other never sees.
	for _, goos := range []string{"linux", "windows"} {
		raw, err := toolcmd.Go(t.Context(), []string{"GOOS=" + goos, "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off"},
			"list", "-deps", "-f", "{{.ImportPath}}|{{.Standard}}|{{range .Imports}}{{.}} {{end}}", ".").Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", goos, err)
		}
		var pkgs []goPackage
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			f := strings.Split(strings.TrimSpace(line), "|")
			if len(f) != 3 {
				t.Fatalf("go list printed %q", line)
			}
			pkgs = append(pkgs, goPackage{path: f[0], standard: f[1] == "true", imports: strings.Fields(f[2])})
		}
		// A list that lost the program would pass with nothing in it.
		for _, want := range ownPackages() {
			if !slices.ContainsFunc(pkgs, func(p goPackage) bool { return p.path == want }) {
				t.Errorf("%s: %s is not in the graph: the list is read wrongly, or the package left and its line must go", goos, want)
			}
		}
		for _, p := range graphProblems(pkgs) {
			t.Errorf("%s: %s", goos, p)
		}
	}
}

// The check of the graph can fail, on each kind of package it is there to keep out.
func TestGraphCheckRefusesEachKind(t *testing.T) {
	root := ownPackages()[1]
	clean := []goPackage{{path: root, imports: []string{"crypto/x509"}}, {path: "crypto/x509", standard: true, imports: []string{"net"}}, {path: "net", standard: true}}
	if p := graphProblems(clean); len(p) != 0 {
		t.Fatalf("the graph of today was refused: %v", p)
	}
	for name, extra := range map[string]goPackage{
		"the server code of the Panel": {path: "github.com/Kup1ng/CtrlZ-Panel/internal/app"},
		"the store":                    {path: "github.com/Kup1ng/CtrlZ-Panel/internal/store"},
		"a database driver":            {path: "github.com/jackc/pgx/v5"},
		"an HTTP server":               {path: "net/http", standard: true},
		"a TLS client":                 {path: "crypto/tls", standard: true},
		"database/sql":                 {path: "database/sql", standard: true},
		"a program started":            {path: "os/exec", standard: true},
		"a dial of our own":            {path: root, imports: []string{"net"}},
	} {
		if len(graphProblems(append(slices.Clone(clean), extra))) == 0 {
			t.Errorf("%s passed", name)
		}
	}
}
