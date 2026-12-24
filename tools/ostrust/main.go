// Command ostrust is the program of the operating system checks of the block page root (docs/specs/p4b-proxy.md 15.9,
// Plan.md T-208). On a GitHub runner it makes an account's root, intermediate and leaves with the product code, writes the
// files a user downloads, serves a small block page over HTTPS on 127.0.0.1 and judges what the system's own clients did
// with it. The scripts beside it (linux.sh, macos.sh, windows.ps1) install the root the way the certificate guide says.
//
// Why the server judges. The clients (curl on three TLS libraries, a browser with no window) report a refused certificate
// each in its own words or not at all, so what counts is what reached the server: a request means the client accepted the
// certificate, and a handshake that ended with no request means it did not. The client's own words are only supporting
// evidence (judge.go).
//
//	ostrust serve -dir D              make the certificates, write the files into the new directory D, serve until killed
//	ostrust mark -dir D               print how many events the server has seen
//	ostrust record -dir D ...         judge one client run and keep the result
//	ostrust verdict -dir D -os NAME   print one line for each case, exit 1 if any failed
//	ostrust guide -screen F -what W   print a command of the certificate guide as the panel shows it
//	ostrust clean -dir D              remove D
//
// Every command refuses anywhere but on a GitHub-hosted runner: the scripts install a test root, and nobody must do that
// on their own machine by accident. No private key is ever written: they live in the memory of serve alone.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
)

// The exit codes. A refusal has one of its own, so a test cannot take a usage error for it.
const (
	exitOK      = 0
	exitFail    = 1
	exitUsage   = 2
	exitRefused = 3
)

// env is what a command takes from the world, so that a test gives its own.
type env struct {
	getenv         func(string) string
	stdout, stderr io.Writer
	now            appclock.Func
}

func main() {
	os.Exit(run(os.Args[1:], env{getenv: os.Getenv, stdout: os.Stdout, stderr: os.Stderr, now: appclock.Now}))
}

// onRunner says the environment is that of a job on a runner GitHub hosts. All three are set by the runner itself; CI alone
// is set by many a developer's shell, and a self-hosted runner is somebody's machine that lives on after the job.
func onRunner(getenv func(string) string) error {
	if getenv("CI") != "true" || getenv("GITHUB_ACTIONS") != "true" || getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		return errors.New("refused: this tool makes a test root certificate and runs only on a GitHub-hosted runner (CI, GITHUB_ACTIONS and RUNNER_ENVIRONMENT=github-hosted)")
	}
	return nil
}

func run(args []string, e env) int {
	// First of all, before a flag is read or a file made.
	if err := onRunner(e.getenv); err != nil {
		fmt.Fprintln(e.stderr, "ostrust:", err)
		return exitRefused
	}
	commands := map[string]func([]string, env) error{
		"serve": cmdServe, "mark": cmdMark, "record": cmdRecord, "verdict": cmdVerdict, "guide": cmdGuide, "clean": cmdClean,
	}
	if len(args) == 0 || commands[args[0]] == nil {
		fmt.Fprintln(e.stderr, "usage: ostrust serve|mark|record|verdict|guide|clean [flags]")
		return exitUsage
	}
	err := commands[args[0]](args[1:], e)
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errUsage):
		fmt.Fprintln(e.stderr, "ostrust:", err)
		return exitUsage
	}
	fmt.Fprintln(e.stderr, "ostrust:", err)
	return exitFail
}

var errUsage = errors.New("usage")

// parse reads the flags of one command. Every command needs the ones it names in required.
func parse(fs *flag.FlagSet, args []string, e env, required ...*string) error {
	fs.SetOutput(e.stderr)
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %s", errUsage, fs.Name())
	}
	for _, r := range required {
		if *r == "" {
			return fmt.Errorf("%w: %s needs all of its flags", errUsage, fs.Name())
		}
	}
	return nil
}
