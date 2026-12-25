package lint_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminname"
)

// The verbs admin-unlock, admin-sms and admin-reap of scripts/host-compose.sh, and the static checks of the four verbs of the admin console
// (p7-admin-ops 10.10.3, 10.10.4 items 1 and 2). The harness is the stub docker of hostcompose_bootstrap_test.go.

const fingerprint = "0123456789abcdef"

// scriptHints is the one table of hints for the script and for the host tool (10.10.4 item 1); the tool reads it in
// hostcompose_adminverbs_tool_test.go. `ok` is the byte rule of both: the script refuses the others with 12. `toolRefuses` marks what the
// host tool alone refuses (a rune rule the script cannot judge under LC_ALL=C): the script accepts it.
var scriptHints = []struct {
	label, hint string
	ok          bool
	toolRefuses bool
}{
	{"empty", "", true, false},
	{"leading dash", "-ab", true, false},
	{"a space", "a b", true, false},
	{"a command substitution", "$(w)", true, false},
	{"a backtick", "`", true, false},
	{"a quote", "it's", true, false},
	{"a tab", "a\tb", false, false},
	{"DEL", "a\x7fb", false, false},
	{"65 bytes", strings.Repeat("a", 65), false, false},
	{"64 bytes", strings.Repeat("a", 64), true, false},
	{"U+009B (the tool refuses it, the script accepts it)", "12\u009b8m", true, true},
	{"U+202E (the tool refuses it, the script accepts it)", "12\u202e34", true, true},
	{"U+200B (the tool refuses it, the script accepts it)", "12\u200b34", true, true},
}

func TestAdminUnlockShapeAndCodes(t *testing.T) {
	for mode, want := range map[string]int{"out": 0, "ok": 0, "nosuch": 11, "fail": 1, "usage": 1, "exists": 1, "killed": 143} {
		t.Run(mode, func(t *testing.T) {
			if mode == "killed" && runtime.GOOS == "windows" {
				t.Skip("signals need a Unix host")
			}
			start := time.Now()
			r := runScript(t, scriptSpec{args: []string{"admin-unlock", "-ops"}, mode: mode})
			if r.code != want {
				t.Fatalf("exit %d, want %d\n%s", r.code, want, r.stderr)
			}
			if mode == "out" && !strings.Contains(r.stdout, "unlocked") {
				t.Errorf("the container's output was not passed on: %q", r.stdout)
			}
			if mode == "killed" {
				if time.Since(start) > 25*time.Second || !r.has("marker") || !strings.Contains(r.read("calls"), "rm -f ctrlz-admin-run-") {
					t.Errorf("the TERM was not passed on: %v, marker %v, calls %q", time.Since(start), r.has("marker"), r.read("calls"))
				}
			}
			before, after := splitComposeArgs(t, r.read("args"))
			checkBefore(t, before, false)
			if got := strings.Join(after, "\x00"); got != "ctrlz-admin\x00unlock\x00--user=-ops" {
				t.Errorf("the container's command is %q", after)
			}
			if r.read("stdinrec") != "" {
				t.Errorf("the container read %q on standard input", r.read("stdinrec"))
			}
			noCanary(t, "the argument record", r.read("args"))
		})
	}
	for _, n := range scriptNames {
		if n.ok {
			continue
		}
		if r := runScript(t, scriptSpec{args: []string{"admin-unlock", n.name}, mode: "ok"}); r.code != 12 || r.has("ran") {
			t.Errorf("name %q: exit %d, ran %v, want 12 and no container", n.label, r.code, r.has("ran"))
		}
	}
	if r := runScript(t, scriptSpec{args: []string{"admin-unlock"}, mode: "ok"}); r.code != 12 || r.has("ran") {
		t.Errorf("no name: exit %d", r.code)
	}
}

func TestAdminSMSShapesAndRefusals(t *testing.T) {
	type tc struct {
		label string
		args  []string
		code  int
		after []string // the container's command, when it runs
	}
	var cases []tc
	cases = append(cases,
		tc{"pending", []string{"admin-sms", "pending"}, 0, []string{"ctrlz-admin", "sms", "pending"}},
		tc{"discard", []string{"admin-sms", "discard", "melipayamak"}, 0, []string{"ctrlz-admin", "sms", "discard", "melipayamak"}},
		tc{"unknown sub", []string{"admin-sms", "frobnicate"}, 12, nil},
		tc{"no sub", []string{"admin-sms"}, 12, nil},
		tc{"pending with an argument", []string{"admin-sms", "pending", "x"}, 12, nil},
		tc{"discard of an unknown provider", []string{"admin-sms", "discard", "other"}, 12, nil},
		tc{"discard with no provider", []string{"admin-sms", "discard"}, 12, nil},
		tc{"unknown provider", []string{"admin-sms", "confirm", "other", "x", fingerprint}, 12, nil},
		tc{"15 hex digits", []string{"admin-sms", "confirm", "sms_ir", "x", fingerprint[:15]}, 12, nil},
		tc{"17 hex digits", []string{"admin-sms", "confirm", "sms_ir", "x", fingerprint + "0"}, 12, nil},
		tc{"upper-case hex", []string{"admin-sms", "confirm", "sms_ir", "x", "0123456789ABCDEF"}, 12, nil},
		tc{"a non-hex digit", []string{"admin-sms", "confirm", "sms_ir", "x", "0123456789abcdeg"}, 12, nil},
		tc{"too few arguments", []string{"admin-sms", "confirm", "sms_ir", "x"}, 12, nil},
	)
	for _, h := range scriptHints {
		c := tc{"hint: " + h.label, []string{"admin-sms", "confirm", "sms_ir", h.hint, fingerprint}, 12, nil}
		if h.ok {
			c.code = 0
			c.after = []string{"ctrlz-admin", "sms", "confirm", "sms_ir", "--hint=" + h.hint, "--fingerprint=" + fingerprint}
		}
		cases = append(cases, c)
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			// The MSYS runtime of Git Bash re-parses a quote of its own command line, so a lone quote reaches the script split; a Linux host does not.
			if runtime.GOOS == "windows" && strings.Contains(strings.Join(c.args, " "), "'") {
				t.Skip("the Windows shell parses a quote of its command line")
			}
			r := runScript(t, scriptSpec{args: c.args, mode: "out"})
			if r.code != c.code {
				t.Fatalf("exit %d, want %d\n%s", r.code, c.code, r.stderr)
			}
			if c.code == 12 {
				if r.has("ran") {
					t.Error("the container was started after a refusal")
				}
				return
			}
			before, after := splitComposeArgs(t, r.read("args"))
			checkBefore(t, before, false)
			if strings.Join(after, "\x00") != strings.Join(c.after, "\x00") {
				t.Errorf("the container's command is %q, want %q", after, c.after)
			}
		})
	}
	// A container that fails is 1, whatever its code; and 2 of the container is not passed on, because 2 is the answer of an older script.
	for mode, want := range map[string]int{"fail": 1, "usage": 1, "nosuch": 1, "exists": 1, "ok": 0} {
		if r := runScript(t, scriptSpec{args: []string{"admin-sms", "pending"}, mode: mode}); r.code != want {
			t.Errorf("mode %s: exit %d, want %d", mode, r.code, want)
		}
	}
}

// reapListings are the two `docker ps` calls of admin-reap: the one-offs of this release's admin-cli and those of `admin`, which a release
// before admin-cli and the by-hand form of the tech page leave. Mutations caught: either listing dropped, or both services in one call
// (docker takes two filters of one label as "and", so it would list nothing).
var reapListings = []string{
	"ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin --filter label=com.docker.compose.oneoff=True",
	"ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin-cli --filter label=com.docker.compose.oneoff=True",
}

func TestAdminReap(t *testing.T) {
	t.Run("nothing left", func(t *testing.T) {
		r := runScript(t, scriptSpec{args: []string{"admin-reap"}, mode: "ok", noEnv: true})
		if r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		if got := strings.Split(strings.TrimSpace(r.read("calls")), "\n"); !slices.Equal(got, reapListings) {
			t.Errorf("calls %q, want only the two listings with the three labels", got)
		}
		if r.has("ran") {
			t.Error("a compose command ran: reap names no compose file")
		}
	})
	t.Run("two left", func(t *testing.T) {
		r := runScript(t, scriptSpec{args: []string{"admin-reap"}, mode: "ok", psOut: "abc123\ndef456\n", psCli: "789fff\n"})
		if r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		calls := strings.Split(strings.TrimSpace(r.read("calls")), "\n")
		if want := append(slices.Clone(reapListings), "rm -f abc123 def456 789fff"); !slices.Equal(calls, want) {
			t.Errorf("calls %q, want %q", calls, want)
		}
		if !strings.Contains(r.stderr, "removed 3 one-off admin container") {
			t.Errorf("the number removed is not said: %q", r.stderr)
		}
	})
	// A failing docker is 1 whatever its code is: under set -e a script that forgot `|| exit 1` would pass docker's own 2, 125 or 127 on,
	// and a 2 from this verb is the unknown-verb answer of an older script (AV3-4).
	for _, rc := range []string{"1", "2", "125", "126", "127"} {
		t.Run("ps fails with "+rc, func(t *testing.T) {
			if r := runScript(t, scriptSpec{args: []string{"admin-reap"}, mode: "ok", psRC: rc, psOut: "abc123\n"}); r.code != 1 {
				t.Errorf("exit %d, want 1", r.code)
			}
		})
		t.Run("rm fails with "+rc, func(t *testing.T) {
			r := runScript(t, scriptSpec{args: []string{"admin-reap"}, mode: "ok", rmRC: rc, psOut: "abc123\n"})
			if r.code != 1 {
				t.Errorf("exit %d, want 1", r.code)
			}
			if !strings.Contains(r.read("calls"), "rm -f abc123") {
				t.Errorf("the container was not removed: %q", r.read("calls"))
			}
		})
	}
	if r := runScript(t, scriptSpec{args: []string{"admin-reap", "x"}, mode: "ok"}); r.code != 12 || r.has("calls") {
		t.Errorf("an argument: exit %d, calls %q", r.code, r.read("calls"))
	}
}

// ----- the rule of a name, held against adminname.Valid

// TestValidImpliesTheScriptsNameRule walks every code point: a name that adminname.Valid accepts has no byte from 0x00 to 0x20 and no 0x7F,
// so the script's name_ok never refuses a name the host tool and the console took (10.10.4 item 1). The longest name is 256 bytes.
func TestValidImpliesTheScriptsNameRule(t *testing.T) {
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		s := string(r)
		if !adminname.Valid(s) {
			continue
		}
		for i := 0; i < len(s); i++ {
			if c := s[i]; c <= 0x20 || c == 0x7f {
				t.Fatalf("Valid accepts U+%04X, which has the byte %#x that name_ok refuses", r, c)
			}
		}
	}
	longest := strings.Repeat("\U0001F600", 64)
	if !adminname.Valid(longest) || len(longest) != 256 {
		t.Fatalf("64 runes of U+1F600: Valid %v, %d bytes", adminname.Valid(longest), len(longest))
	}
	// The table is the one the script tests read: a name it calls good is a name Valid accepts, and the refused ones are refused by Valid too.
	for _, n := range scriptNames {
		if adminname.Valid(n.name) != n.ok {
			t.Errorf("the name %q of the table: Valid says %v, the table says %v", n.label, adminname.Valid(n.name), n.ok)
		}
	}
}

// ----- static checks of the script (10.10.4 item 2)

func hostCompose(t *testing.T) string {
	return slurp(t, filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
}

var topVerb = regexp.MustCompile(`\n  [a-z*|-]+\)\n`)

// verbBlock is the text of one verb of the script's case: from its line to the next verb at the same indent.
func verbBlock(t *testing.T, src, verb string) string {
	t.Helper()
	i := strings.Index(src, "\n  "+verb+")\n")
	if i < 0 {
		t.Fatalf("the script has no verb %s", verb)
	}
	rest := src[i+1:]
	j := topVerb.FindStringIndex(rest[1:])
	if j == nil {
		return rest
	}
	return rest[:1+j[0]]
}

func funcBody(t *testing.T, src, name string) string {
	t.Helper()
	i := strings.Index(src, "\n"+name+"() {\n")
	if i < 0 {
		t.Fatalf("the script has no function %s", name)
	}
	rest := src[i+1:]
	j := strings.Index(rest, "\n}\n")
	if j < 0 {
		t.Fatalf("function %s has no end", name)
	}
	return rest[:j+2]
}

// The last is the one block of the key commands (10.10.9): the same traps, no mount of its own and no exit 2.
var adminOneOffVerbs = []string{"admin-otp", "admin-unlock", "admin-sms", "admin-rekey|admin-declare-lost|keytool-rekey|keytool-declare-lost|admin-key-counts|keytool-counts"}

func TestScriptOnlyRunOneoffStartsAContainerAndEveryBranchSetsTheTraps(t *testing.T) {
	src := hostCompose(t)
	body := funcBody(t, src, "run_oneoff")
	var composeLines []string
	for _, l := range strings.Split(body, "\n") {
		if strings.Contains(l, "docker compose") {
			composeLines = append(composeLines, strings.TrimSpace(l))
		}
	}
	if len(composeLines) != 1 {
		t.Fatalf("run_oneoff has %d docker compose lines", len(composeLines))
	}
	l := composeLines[0]
	for _, want := range []string{" run --rm --no-deps -T ", `--name "$cname"`, "</dev/null"} {
		if !strings.Contains(l, want) {
			t.Errorf("the run line lacks %q: %s", want, l)
		}
	}
	if !strings.HasSuffix(l, " &") {
		t.Errorf("the run line does not end in the background marker: %s", l)
	}
	// on_signal cleans up by the marker and not by `child`, which is set only after the client was started (ABS2-2). The window is
	// too short to hit in a run, so the order is pinned here.
	if i, j := strings.Index(body, "\n  started=1\n"), strings.Index(body, l); i < 0 || i > j {
		t.Errorf("run_oneoff does not set started=1 before the run line")
	}
	if sig := funcBody(t, src, "on_signal"); !strings.Contains(sig, `if [ -n "${started:-}" ]; then`) || !strings.Contains(sig, `child=${child:-${!:-}}`) {
		t.Errorf("on_signal does not decide by the marker, or does not take the pid from $!: %s", sig)
	}
	for _, v := range append(append([]string{}, adminOneOffVerbs...), "admin-reap") {
		if blk := verbBlock(t, src, v); strings.Contains(blk, "docker compose") || strings.Contains(blk, "exec ") {
			t.Errorf("%s names docker compose or execs: the container is started by run_oneoff alone", v)
		}
	}
	// run_oneoff is called in these blocks only, and each sets the three traps before its first call.
	for _, v := range adminOneOffVerbs {
		blk := verbBlock(t, src, v)
		call := strings.Index(blk, "run_oneoff ")
		if call < 0 {
			t.Fatalf("%s never calls run_oneoff", v)
		}
		for _, trap := range []string{"trap 'on_signal 129' HUP", "trap 'on_signal 130' INT", "trap 'on_signal 143' TERM"} {
			if i := strings.Index(blk, trap); i < 0 || i > call {
				t.Errorf("%s: %q is missing or comes after the call of run_oneoff", v, trap)
			}
		}
	}
	rest := src
	for _, v := range adminOneOffVerbs {
		rest = strings.Replace(rest, verbBlock(t, src, v), "", 1)
	}
	rest = strings.Replace(rest, body, "", 1)
	for _, l := range strings.Split(rest, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") && strings.Contains(l, "run_oneoff ") {
			t.Errorf("run_oneoff is called outside the one-off verbs: %s", strings.TrimSpace(l))
		}
	}
}

func TestScriptTheOnlyMountIsTheRunDirectoryOfAdminOTP(t *testing.T) {
	src := hostCompose(t)
	mounts := regexp.MustCompile(`(^|\s)-v\s`)
	n := 0
	for _, v := range append(append([]string{}, adminOneOffVerbs...), "admin-reap") {
		blk := verbBlock(t, src, v)
		for _, l := range strings.Split(blk, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "#") || !mounts.MatchString(l) {
				continue
			}
			n++
			if v != "admin-otp" || !strings.Contains(l, `run_oneoff -v "$tmp:/out" admin-cli ctrlz-admin`) {
				t.Errorf("a mount in %s: %s", v, l)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d mounts in the four verbs, want the one of admin-otp", n)
	}
	if mounts.MatchString(funcBody(t, src, "run_oneoff")) {
		t.Error("run_oneoff adds a mount of its own")
	}
}

func TestScriptHandsTheDirectoryBackBeforeTheCopyAndReadsTheFileOnce(t *testing.T) {
	blk := verbBlock(t, hostCompose(t), "admin-otp")
	call := strings.Index(blk, "run_oneoff -v")
	back := strings.Index(blk, `chown "$(id -u):$(id -g)" "$tmp"`)
	cp := strings.Index(blk, "head -c 4096")
	if call < 0 || back < 0 || cp < 0 || !(call < back && back < cp) {
		t.Fatalf("the order is wrong: call %d, hand-back %d, copy %d", call, back, cp)
	}
	var readers []string
	for _, l := range strings.Split(blk, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if strings.Contains(l, `< "$src"`) || strings.Contains(l, `<"$src"`) || regexp.MustCompile(`\b(cat|head|tail|tr|sed|awk|od|xxd|cp|mv|read)\b[^|;]*(\$src|\$tmp/otp|\$\{tmp\})`).MatchString(l) {
			readers = append(readers, strings.TrimSpace(l))
		}
	}
	if len(readers) != 1 || !strings.Contains(readers[0], "head -c 4096") {
		t.Errorf("the file is read by %q, want the one head -c 4096 line", readers)
	}
}

func TestScriptNoExecOfTheOneOffCommandsAndNoExitTwo(t *testing.T) {
	src := hostCompose(t)
	for _, l := range strings.Split(src, "\n") {
		if strings.Contains(l, "exec") && strings.Contains(l, "ctrlz-admin") {
			for _, w := range []string{"reset-password", "reset-totp", "unlock", "sms", "bootstrap"} {
				if strings.Contains(l, w) {
					t.Errorf("a line runs %s in the running admin container: %s", w, strings.TrimSpace(l))
				}
			}
		}
	}
	// A 2 comes only from the unknown-verb branch, which is also what an older script answers; the tool reads it as skew.
	exitTwo := regexp.MustCompile(`\bexit 2\b`)
	for _, v := range append(append([]string{}, adminOneOffVerbs...), "admin-reap") {
		if exitTwo.MatchString(verbBlock(t, src, v)) {
			t.Errorf("%s has an exit 2", v)
		}
	}
	for _, f := range []string{"name_ok", "hint_ok", "fingerprint_ok", "run_oneoff", "on_signal"} {
		if exitTwo.MatchString(funcBody(t, src, f)) {
			t.Errorf("function %s has an exit 2", f)
		}
	}
	if !strings.Contains(src, "\n  *)\n    echo \"usage: host-compose.sh") || !exitTwo.MatchString(src[strings.LastIndex(src, "\n  *)\n"):]) {
		t.Error("the unknown-verb branch no longer answers 2")
	}
}

func TestScriptAdminVerbListIsPinned(t *testing.T) {
	const want = `case "${1:-}" in bundles|acme|trust|ops-record|audit-verify|audit-note|nodes|node-target) ;; *)`
	if !strings.Contains(verbBlock(t, hostCompose(t), "admin"), want) {
		t.Errorf("the list of the admin verb changed: a verb of ctrlz-admin that writes a secret must not run in the running container")
	}
}

func TestScriptReapNamesTheProjectOfTheComposeFile(t *testing.T) {
	compose := slurp(t, filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	m := regexp.MustCompile(`(?m)^name:\s*(\S+)\s*$`).FindStringSubmatch(compose)
	if m == nil {
		t.Fatal("docker-compose.yml has no name:")
	}
	blk := verbBlock(t, hostCompose(t), "admin-reap")
	for _, want := range []string{"label=com.docker.compose.project=" + m[1], "for svc in admin admin-cli; do", "label=com.docker.compose.service=$svc", "label=com.docker.compose.oneoff=True"} {
		if !strings.Contains(blk, want) {
			t.Errorf("admin-reap lacks the filter %s", want)
		}
	}
	if strings.Contains(blk, "need_env") || strings.Contains(blk, "--env-file") {
		t.Error("admin-reap reads the environment file: it names no compose file")
	}
}

// The case patterns of name_ok and hint_ok are what the walk above tests.
func TestScriptByteRulesArePinned(t *testing.T) {
	src := hostCompose(t)
	name := funcBody(t, src, "name_ok")
	for _, want := range []string{`[ "${#1}" -le 256 ]`, `*[[:cntrl:]]*|*' '*`} {
		if !strings.Contains(name, want) {
			t.Errorf("name_ok lacks %q", want)
		}
	}
	hint := funcBody(t, src, "hint_ok")
	for _, want := range []string{`[ "${#1}" -le 64 ]`, `*[[:cntrl:]]*)`} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint_ok lacks %q", want)
		}
	}
	if strings.Contains(hint, "' '") {
		t.Error("hint_ok refuses a space: a hint may hold one")
	}
}

// No end-to-end or rehearsal path may remove the one-off admin containers of the live project: admin-reap names project ctrlz, and a
// stack of a test has its own name (decision of the orchestrator for the designer's open question).
func TestNoRehearsalOrE2EPathCallsAdminReapAgainstTheLiveProject(t *testing.T) {
	root := repoRoot(t)
	// The end-to-end helpers of the web apps drive real stacks too.
	dirs := []string{"scripts", "internal/vmlab", "internal/hostops", "internal/hostcli", "packages/ui/src/testing"}
	e2e, err := filepath.Glob(filepath.Join(root, "apps", "*", "e2e"))
	if err != nil || len(e2e) == 0 {
		t.Fatalf("no apps/*/e2e directory found: %v", err)
	}
	for _, d := range e2e {
		rel, err := filepath.Rel(root, d)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, filepath.ToSlash(rel))
	}
	// The calls of the host tool that end in the reap, by name: a rehearsal that made them would not spell admin-reap.
	reapCall := regexp.MustCompile(`\.(Reap|CleanRun)\(|\.Clean\(ctx\b`)
	var hits, callers []string
	for _, dir := range dirs {
		seen := 0
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			seen++
			rel := filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
			if strings.HasSuffix(rel, "_test.go") || rel == "scripts/host-compose.sh" || !(strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, ".mjs") || strings.HasSuffix(rel, ".ts")) {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return nil
			}
			if strings.Contains(string(b), "admin-reap") {
				hits = append(hits, rel)
			}
			if strings.HasSuffix(rel, ".go") && reapCall.Match(b) {
				callers = append(callers, rel)
			}
			return nil
		})
		if err != nil || seen == 0 {
			t.Fatalf("%s was not read (%d files): %v", dir, seen, err)
		}
	}
	// The only callers are the host tool's own: the commands of admin.go and install step 7 through hostops.AdminOTP.Reap.
	allowed := map[string]bool{"internal/hostops/adminotp.go": true}
	for _, h := range hits {
		if !allowed[h] {
			t.Errorf("%s names admin-reap: a rehearsal or an e2e path must not call it against project ctrlz", h)
		}
	}
	slices.Sort(callers)
	if want := []string{"internal/hostcli/admin.go", "internal/hostops/adminotp.go", "internal/hostops/install.go"}; !slices.Equal(callers, want) {
		t.Errorf("the reap is reached from %v, want %v: the commands of admin.go and install step 7 only", callers, want)
	}
}
