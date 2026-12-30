package hostcli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminname"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// ExitNoSuchAdmin is the answer of `ctrlz admin ...` when no admin has the name; it is the 11 of the container, passed on.
const ExitNoSuchAdmin = 11

// `sudo ctrlz admin <command>` is the host's door to the commands of ctrlz-admin that the running admin container cannot run: the
// container is read-only, with the worker's inbox as its only writable path (O10-r2-4), so a command that writes a one-time password
// has no place to write there. Each command runs one verb of the release's host-compose.sh, which runs one ctrlz-admin command in a
// one-off admin container (p7-admin-ops 10.10.2, 10.10.3).
//
// The username is not a secret and travels as one argument word. The one-time password is the only secret: it is written by the
// container into a directory of root's on /run, copied by the script to a root-only file, and never reaches this process: nothing here
// opens that file, sets an environment variable or gives a program a standard input (a source test of internal/lint holds this).

// runAdmin dispatches the group.
func runAdmin(ctx context.Context, e Env, args []string) int {
	if len(args) == 0 {
		return adminUsage(e)
	}
	// `admin --user NAME reset-password` is the same as `admin reset-password --user NAME`: flags and the command word in any order, as in
	// ctrlz-admin. Only --user can come first; the rest is the command's own.
	if strings.HasPrefix(args[0], "-") {
		fs := flag.NewFlagSet("admin", flag.ContinueOnError)
		user := fs.String("user", "", "")
		pos, ok := adminParse(fs, args)
		if !ok || len(pos) == 0 {
			return adminUsage(e)
		}
		args = append([]string{pos[0], "--user=" + *user}, pos[1:]...)
	}
	switch args[0] {
	case "reset-password", "reset-totp", "unlock":
		return runAdminUser(ctx, e, args[0], args[1:])
	case "sms":
		return runAdminSMS(ctx, e, args[1:])
	}
	return adminUsage(e)
}

func adminUsage(e Env) int {
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host admin reset-password|reset-totp|unlock --user NAME")
	fmt.Fprintln(e.Stderr, "       ctrlz-host admin sms pending | sms confirm PROVIDER --hint H --fingerprint F | sms discard PROVIDER")
	return ExitUsage
}

// adminParse is parseAny with the flag package's own error text kept out of the output: it can quote what the operator typed.
func adminParse(fs *flag.FlagSet, args []string) ([]string, bool) {
	fs.SetOutput(io.Discard)
	pos, err := parseAny(fs, args)
	return pos, err == nil
}

// parseAny is the copy of `parse` of internal/admincli: flags and positionals in any order. The standard flag package stops at the
// first word that is not a flag, but the line the console copies puts PROVIDER before its flags (`sms confirm P --hint H ...`). A
// string flag takes the next word as its value whatever it starts with, so `--hint -ab` is the hint `-ab` and `--hint=` the empty one.
func parseAny(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// usernameRefusal is the text of a name that adminname.Valid refuses. It never prints the name.
const usernameRefusal = "the username must be 1 to 64 characters with no spaces or control characters"

func runAdminUser(ctx context.Context, e Env, cmd string, args []string) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	user := fs.String("user", "", "")
	pos, ok := adminParse(fs, args)
	if !ok || len(pos) != 0 || *user == "" {
		fmt.Fprintf(e.Stderr, "ctrlz-host admin %s: --user NAME is required (the admin's username)\n", cmd)
		return ExitUsage
	}
	if !adminname.Valid(*user) {
		fmt.Fprintf(e.Stderr, "ctrlz-host admin %s: %s\n", cmd, usernameRefusal)
		return ExitUsage
	}
	verb := []string{"admin-unlock", *user}
	if cmd != "unlock" {
		verb = nil // made below: the verb needs the drop file
	}
	return guarded(ctx, e, "admin", true, func() int {
		o := opsEnv(e)
		a := o.AdminOTP()
		var file string
		if cmd != "unlock" {
			// Step 3: the drop directory is made and checked before anything runs. A refusal is exit 1 and nothing has changed.
			if err := a.Prepare(true); err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz admin %s: %v\n", cmd, err)
				return ExitFailed
			}
			f, err := dropFile(e, a.Drop, cmd)
			if err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz admin %s: no file name could be made\n", cmd)
				return ExitFailed
			}
			file = f
			verb = []string{"admin-otp", cmd, file, *user}
		}
		// Step 4: the reap and both sweeps, under the lock. No failure of theirs changes the exit code.
		a.Clean(ctx, func(w string) { fmt.Fprintf(e.Stderr, "ctrlz admin %s: warning: %s\n", cmd, w) })
		if ctx.Err() != nil {
			return stoppedBeforeVerb(e, cmd)
		}
		out, err := o.Compose.Do(ctx, verb[0], verb[1:]...)
		return adminResult(e, cmd, file, out, err)
	})
}

// stoppedBeforeVerb answers a Ctrl-C that came during the reap or the sweeps. No verb has run, and the text adminResult gives for a
// stopped verb would tell the operator that the change may have been made and to run the command again: after a wrong name, noticed
// just in time, that would reset the wrong admin.
func stoppedBeforeVerb(e Env, cmd string) int {
	fmt.Fprintf(e.Stderr, "ctrlz admin %s: stopped before anything ran; nothing was changed\n", cmd)
	return ExitFailed
}

// dropFile is the name of the password file: <command>-<UTC time>-<8 hex digits from crypto/rand>, in the drop. It holds no username,
// because a name may be any Unicode text and a file name is listed by `ls`; and there is no --out, because a file anywhere else would
// escape the sweep and the doctor row.
func dropFile(e Env, drop, cmd string) (string, error) {
	var r [4]byte
	src := e.Rand
	if src == nil {
		src = rand.Reader
	}
	if _, err := io.ReadFull(src, r[:]); err != nil {
		return "", err
	}
	return filepath.Join(drop, cmd+"-"+e.Now().UTC().Format("20060102T150405Z")+"-"+hex.EncodeToString(r[:])), nil
}

// adminResult turns the end of a verb into the text and the exit code of 10.10.2. The name is never printed, and neither is anything the
// container wrote to the file.
func adminResult(e Env, cmd, file string, out []byte, err error) int {
	label := "ctrlz admin " + cmd
	switch code := hostops.ExitCode(err); {
	case err == nil:
		if file != "" {
			fmt.Fprintf(e.Stdout, "the one-time password of that admin is in %s (root only, valid 24 hours, gone after a reboot): give it to them by hand, and delete the file\n", file)
			return ExitOK
		}
		// unlock and sms: the container's own output, bounded by the runner.
		if len(out) > 0 {
			fmt.Fprint(e.Stdout, string(out))
		}
		return ExitOK
	case code == ExitNoSuchAdmin:
		fmt.Fprintf(e.Stderr, "%s: no admin has that name\n", label)
		return ExitNoSuchAdmin
	case code == 2:
		// The new script never answers 2 from these verbs, so a 2 is the unknown-verb branch of an older script (10.10.5).
		fmt.Fprintf(e.Stderr, "%s: %s\n", label, skewText(cmd))
		return ExitUsage
	case code == 12:
		fmt.Fprintf(e.Stderr, "%s: the release's host-compose.sh refused an argument this tool accepted: this is a bug; nothing was changed\n", label)
		return ExitFailed
	}
	// 1, a signal (143 and the others), a script that was killed (-1): failed.
	if file != "" {
		msg := fmt.Sprintf("%s: failed; the reset may have been made (the old password and that admin's sessions may already be dead): run the same command again", label)
		// An Lstat and never an open: a signal can arrive after the copy has written the file, and this process never reads it.
		if _, lerr := os.Lstat(file); lerr == nil {
			msg += fmt.Sprintf("; %s was written and may hold the new password: use it or delete it", file)
		}
		fmt.Fprintln(e.Stderr, msg)
		return ExitFailed
	}
	// Only the container's own 1 comes with a message. A signal or a killed script says nothing, and the change may have been committed
	// before the container was removed: a plain "failed" would tell the operator that the old SMS gateway is still the one in use.
	// A 1 can follow a commit too (the client lost dockerd, or the container was killed after it), so the two verbs that change the
	// gateway say how to look in both cases.
	changesSMS := cmd == "sms confirm" || cmd == "sms discard"
	const look = "run sudo ctrlz admin sms pending to see what still waits"
	switch {
	case hostops.ExitCode(err) == 1 && changesSMS:
		fmt.Fprintf(e.Stderr, "%s: failed (its message is above); %s\n", label, look)
	case hostops.ExitCode(err) == 1:
		fmt.Fprintf(e.Stderr, "%s: failed (its message is above)\n", label)
	case changesSMS:
		fmt.Fprintf(e.Stderr, "%s: stopped; the change may have been made: %s\n", label, look)
	default:
		fmt.Fprintf(e.Stderr, "%s: stopped; run the same command again\n", label)
	}
	return ExitFailed
}

// skewText is what a rollback to a release before ADMINVERBS gets: that release's script has no such verb. It names the one-off form of
// the tech page and never `sudo ctrlz admin`, which is the command that just failed (AV3-2). The text is run as it is written, by an
// operator who is locked out: the directory of a reset belongs to the container's user (a directory of root's would refuse the new file),
// and "..." stands only where the command takes more words. The directory's name is one the sweep and the doctor row know (ABS1-2): a
// password left there is counted, and the first `ctrlz admin` command after the upgrade removes it. The service is `admin` and not
// `admin-cli`: this text is read on a release that is older than both the verbs and that service, so its Compose file has no admin-cli.
func skewText(cmd string) string {
	form, before, mount := "ctrlz-admin "+cmd, "", ""
	switch cmd {
	case "reset-password", "reset-totp":
		form += " --user NAME --out-file /out/otp"
		before = " (first set DIR=/run/ctrlz-otp.manual and run install -d -m 700 -o 65532 -g 65532 $DIR; afterwards read the one-time password in $DIR/otp and run rm -rf $DIR)"
		mount = " -v \"$DIR:/out\""
	case "unlock":
		form += " --user NAME"
	case "sms confirm", "sms discard":
		form += " ..."
	}
	return "this release has no host verb for it (a rollback keeps this tool with an older release's script). In /opt/ctrlz/current/deploy/compose, as root, run the one-off form" +
		before + ": docker compose -f docker-compose.yml -f release.yml --env-file /etc/ctrlz/compose.env run --rm --no-deps -T" + mount + " admin " + form
}

// ----- sms

const (
	providerSMSIR   = "sms_ir"
	providerMelipay = "melipayamak"
	maxHintBytes    = 64
)

func providerOK(p string) bool { return p == providerSMSIR || p == providerMelipay }

// fingerprintOK is 16 lower-case hexadecimal digits (store.SMSCredentialsFingerprint). It is a check value and not a credential.
func fingerprintOK(f string) bool {
	if len(f) != 16 {
		return false
	}
	for i := 0; i < len(f); i++ {
		if c := f[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// hintOK is the H rule of 10.10.2: valid UTF-8 of at most 64 bytes with no byte from 0x00 to 0x1F and no 0x7F, and, the tool's alone, no
// rune that is not unicode.IsGraphic and none in \p{Cf} (the C1 controls such as U+009B, the bidi overrides such as U+202E, the zero-width
// marks such as U+200B). An empty hint is valid: a short key shows no hint. The script judges bytes only, because it cannot judge runes
// under LC_ALL=C; `sms pending` of ctrlz-admin prints a template only for a hint that passes this, so every template it prints passes.
func hintOK(h string) bool {
	if len(h) > maxHintBytes || !utf8.ValidString(h) {
		return false
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; c < 0x20 || c == 0x7f {
			return false
		}
	}
	for _, r := range h {
		if !unicode.IsGraphic(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func runAdminSMS(ctx context.Context, e Env, args []string) int {
	if len(args) == 0 {
		return adminUsage(e)
	}
	sub, rest := args[0], args[1:]
	var verb []string
	switch sub {
	case "pending":
		fs := flag.NewFlagSet("sms pending", flag.ContinueOnError)
		if pos, ok := adminParse(fs, rest); !ok || len(pos) != 0 {
			return adminUsage(e)
		}
		verb = []string{"admin-sms", "pending"}
	case "confirm":
		fs := flag.NewFlagSet("sms confirm", flag.ContinueOnError)
		hint := fs.String("hint", "", "")
		fp := fs.String("fingerprint", "", "")
		pos, ok := adminParse(fs, rest)
		hintGiven := false
		fs.Visit(func(f *flag.Flag) { hintGiven = hintGiven || f.Name == "hint" })
		if !ok || len(pos) != 1 || !providerOK(pos[0]) {
			fmt.Fprintln(e.Stderr, "ctrlz admin sms confirm: takes a provider (sms_ir or melipayamak), --hint and --fingerprint")
			return ExitUsage
		}
		// --hint must be given even when it is empty (a short key shows no hint), as in ctrlz-admin.
		if !hintGiven {
			fmt.Fprintln(e.Stderr, "ctrlz admin sms confirm: --hint is required, the hint `sms pending` shows (it may be empty)")
			return ExitUsage
		}
		if !hintOK(*hint) {
			fmt.Fprintln(e.Stderr, "ctrlz admin sms confirm: the hint is at most 64 bytes of characters that can be typed safely; a hint with another character can only be discarded")
			return ExitUsage
		}
		if !fingerprintOK(*fp) {
			fmt.Fprintln(e.Stderr, "ctrlz admin sms confirm: --fingerprint is 16 lower-case hexadecimal digits, the one the PUT that staged these credentials returned")
			return ExitUsage
		}
		verb = []string{"admin-sms", "confirm", pos[0], *hint, *fp}
	case "discard":
		fs := flag.NewFlagSet("sms discard", flag.ContinueOnError)
		pos, ok := adminParse(fs, rest)
		if !ok || len(pos) != 1 || !providerOK(pos[0]) {
			fmt.Fprintln(e.Stderr, "ctrlz admin sms discard: takes a provider (sms_ir or melipayamak)")
			return ExitUsage
		}
		verb = []string{"admin-sms", "discard", pos[0]}
	default:
		return adminUsage(e)
	}
	return guarded(ctx, e, "admin", true, func() int {
		o := opsEnv(e)
		a := o.AdminOTP()
		a.Clean(ctx, func(w string) { fmt.Fprintf(e.Stderr, "ctrlz admin sms %s: warning: %s\n", sub, w) })
		if ctx.Err() != nil {
			return stoppedBeforeVerb(e, "sms "+sub)
		}
		out, err := o.Compose.Do(ctx, verb[0], verb[1:]...)
		return adminResult(e, "sms "+sub, "", out, err)
	})
}
