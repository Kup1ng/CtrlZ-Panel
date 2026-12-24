package hostcli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// `ctrlz-host adopt ...` moves the hand-made panel to the release layout (p7-panel-convert). This file is the command line; the work is
// hostops'. Both commands are guarded like the ones that change the host: `check` reads a state another command must not be changing
// under it, and an open restore or adopt run is a refusal of its own (precondition 16).

const adoptUsage = "usage: ctrlz-host adopt check FILE\n       ctrlz-host adopt prepare FILE [--accept-drift SHA256]"

// AdoptDeps are the seams of `adopt`. The zero value is the real host; Adjust edits the real set after it is built, so a test replaces one
// seam and keeps the rest. Rehearsal does the same for what only `prepare` has.
type AdoptDeps struct {
	Adjust    func(*hostops.AdoptCheckEnv)
	Rehearsal func(*hostops.AdoptPrepareEnv)
}

func adoptSeams(e Env) hostops.AdoptCheckEnv {
	o := opsEnv(e)
	paths := hostops.DefaultAdoptHostPaths()
	paths.Secrets, paths.Trust, paths.Ops = e.SecretsDir, e.TrustDir, filepath.Dir(e.RestorePath)
	seams := hostops.AdoptCheckEnv{
		Run: o.Run, Paths: paths, Now: o.Now, MemKiB: o.MemKiB, Disk: hostops.DiskUsage, Interfaces: o.Interfaces,
		SecretsPublic: o.SecretsPublic, AllowLab: o.AllowLab,
	}
	if e.Adopt.Adjust != nil {
		e.Adopt.Adjust(&seams)
	}
	return seams
}

// adoptPrepareArgs reads FILE and the one flag `prepare` has.
func adoptPrepareArgs(args []string) (file, accept string, ok bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", "", false
	}
	switch {
	case len(args) == 1:
		return args[0], "", true
	case len(args) == 3 && args[1] == "--accept-drift" && regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(args[2]):
		return args[0], args[2], true
	}
	return "", "", false
}

func runAdopt(ctx context.Context, e Env, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(e.Stderr, adoptUsage)
		return ExitUsage
	}
	switch args[0] {
	case "check":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		return guarded(ctx, e, "adopt check", true, func() int {
			return printAdopt(e, hostops.AdoptCheck(ctx, adoptSeams(e), args[1]))
		})
	case "prepare":
		file, accept, ok := adoptPrepareArgs(args[1:])
		if !ok {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		return guarded(ctx, e, "adopt prepare", true, func() int {
			seams := hostops.AdoptPrepareEnv{AdoptCheckEnv: adoptSeams(e), Guard: hostops.DefaultAdoptPaths(), Out: e.Stdout}
			if e.Adopt.Rehearsal != nil {
				e.Adopt.Rehearsal(&seams)
			}
			return printAdoptPrepare(e.Stdout, hostops.AdoptPrepare(ctx, seams, file, accept))
		})
	case "start", "status", "back", "cleanup":
		fmt.Fprintf(e.Stderr, "ctrlz-host adopt %s: not built yet\n", args[0])
		return ExitNotBuilt
	}
	fmt.Fprintln(e.Stderr, adoptUsage)
	return ExitUsage
}

// adoptPrintable is a line for root's terminal. Notes and refusals carry names that others wrote (nodes, database objects, files), and
// an escape sequence or a line break in one could hide or forge the lines around it.
func adoptPrintable(line string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, line)
}

// printAdoptBody writes what both commands say first: a line a note, and what was derived from the host.
func printAdoptBody(w io.Writer, r *hostops.AdoptReport) {
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", adoptPrintable(n))
	}
	if r.HostFile != "" {
		fmt.Fprintf(w, "firewall.conf derived from this host:\n%s", r.HostFile)
	}
	if len(r.Peers) > 0 {
		fmt.Fprintf(w, "node connections come from: %s\n", strings.Join(r.Peers, ", "))
	}
}

// printAdoptRefusals writes a line a refusal with its word first.
func printAdoptRefusals(w io.Writer, r *hostops.AdoptReport) {
	for _, x := range r.Refused {
		fmt.Fprintf(w, "refused %s: %s\n", x.Word, adoptPrintable(x.Detail))
	}
}

// printAdopt writes the report of `check` and ends it with one line that says how it ended.
func printAdopt(e Env, r *hostops.AdoptReport) int {
	if r.Adopted {
		fmt.Fprintf(e.Stdout, "adopt check: already_adopted: the panel runs a release (%s %s); nothing to do\n", r.Release, r.AdoptedAt)
		return ExitOK
	}
	printAdoptBody(e.Stdout, r)
	printAdoptRefusals(e.Stdout, r)
	if len(r.Refused) > 0 {
		fmt.Fprintf(e.Stdout, "adopt check: refused (%d); nothing was changed\n", len(r.Refused))
		return hostops.AdoptRefused
	}
	fmt.Fprintf(e.Stdout, "adopt check: ok: release %s, archive sha256 %s; the schema is judged by the rehearsal of prepare\n", r.Release, r.ArchiveSHA256)
	return ExitOK
}

// printAdoptPrepare writes the report of `prepare`. The list of lacking rights is printed whether it was accepted or not: it is what
// the night keeps.
func printAdoptPrepare(w io.Writer, r *hostops.AdoptPrepareReport) int {
	if r.Adopted && len(r.Refused) == 0 {
		fmt.Fprintf(w, "adopt prepare: already_adopted: the panel runs a release (%s %s); nothing to do\n", r.Release, r.AdoptedAt)
		return ExitOK
	}
	printAdoptBody(w, &r.AdoptReport)
	if r.Netplan != "" {
		fmt.Fprintf(w, "netplan override of the new layout (not applied: adopt leaves the network alone):\n%s", r.Netplan)
	}
	if len(r.Drift) > 0 {
		fmt.Fprintln(w, "rights a clean database gives and the live one lacks (role | object | column | right):")
		for _, line := range r.Drift {
			fmt.Fprintf(w, "  %s\n", adoptPrintable(line))
		}
		fmt.Fprintf(w, "drift sha256: %s\n", r.DriftSHA256)
	}
	printAdoptRefusals(w, &r.AdoptReport)
	if len(r.Refused) > 0 || r.Prepared == nil {
		fmt.Fprintf(w, "adopt prepare: refused (%d); no service was stopped or restarted, and there is no prepared.json of this run\n", len(r.Refused))
		return hostops.AdoptRefused
	}
	fmt.Fprintf(w, "adopt prepare: ok: release %s, archive sha256 %s; bootstrap-repair and migrate took %d s on the copy; rehearsed at %s, start within 6 hours\n",
		r.Prepared.Release, r.Prepared.ArchiveSHA256, r.Prepared.MigrateSeconds, r.Prepared.RehearsedAt)
	return ExitOK
}
