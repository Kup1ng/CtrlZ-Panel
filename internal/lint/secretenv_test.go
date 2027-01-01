package lint_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Round 14, admin-r14-8; rebuilt in round 16 (admin-r16-5). The Compose header says no password is an
// environment variable of a long-running process, and round 13 made the valkey start line hand the maintenance
// password to maintain.sh in REDISCLI_AUTH for the life of the container. Nothing compared the claim with the
// file. Round 14 wrote a lint that looked for a credential NAME (AUTH, PASS, PASSWORD, SECRET, TOKEN) in front of
// a command, and round 15 widened that list; `PW=$pw valkey-cli`, `MAINT=$pw sh x.sh &`, `API_KEY=$k curl`,
// `DBCRED=$c psql`, `KEY=$(cat /run/secrets/x) cmd` and `export pw=$x` all passed it. A guess at what a
// credential is called cannot end, so this is the other way round.
//
// The rule is about the shape that puts a value into a process's environment, whatever the variable is called
// and whatever it holds. Every word is unquoted first (`"PW=x"`, `'PW=x'` and `P"W"=x` are one word). In a line
// of any file under deploy/ or scripts/ (comments excepted; *.example, *.conf, *.lua, *.env and *.go are data
// and are not read; any other file is, HTML and XML included), these are problems unless the line is one of
// allowedEnvironmentAssignments, character for character, in its file, with the reason:
//
//  1. a command preceded by an assignment (`NAME=value cmd`);
//  2. an assignment in front of another word of a command, whoever the wrapper is (`command PW=1 cmd`,
//     `nohup env PW=x cmd`, `sudo PW=x cmd`, `xargs PW=x cmd`): the position is judged and not the name of the
//     wrapper, because a list of wrappers cannot be closed. An assignment whose previous word is a flag on
//     assignmentFlags (awk -v, --build-arg, --label) is that flag's value, and one that ends a command is data
//     (`echo X=1`); after any other flag it is an environment (`command -p PW=1 cmd`, `env -i PW=1 cmd`);
//  3. the words `export` and `env` anywhere in a command (`go env` excepted), `declare -x`, `typeset -x`,
//     `local -x`, `readonly -x`, `set -a` and `set -o allexport`;
//  4. the container flags `--env`, `--env-file` (also with an equals sign) in any command, and `-e` (alone or
//     with its value attached) in EVERY command whose first word is not on dashENeutral (test, [, grep, sed,
//     set, echo, printf, awk and the shells, where `-e` means something else), so a runtime reached through a
//     variable, a wrapper or a name nobody listed fails closed (round 17, admin-r17-9), and `sudo -E`;
//  5. the script given to `sh|bash|dash|ash|zsh|ksh -c` and the arguments of `eval`, when they are literals:
//     each is read as shell text of its own, nested as deep as it goes.
//
// A plain `name=value` on a line of its own is a shell variable and not an environment, so it is not examined;
// a command substitution inside a word is examined as a command of its own.
//
// What it judges: the text of those files as shell. What it does not: a script built at run time (`eval "$cmd"`,
// `sh -c "$cmd"`), where the assignment is not in the file; a variable exported by a sourced file; and YAML that is not shell (a Compose `environment:` map is data, judged by the secret lint of
// compose_test.go). The Compose header has to name each file under deploy/ that holds an allowed line.

// envWord is one shell word of a command text, with where it stood.
type envWord struct {
	text string
	sep  bool // a command separator (; & && | || ( ) newline), not a word
}

// shellWords splits text into words and separators. Single and double quotes, `${...}`, `$(...)` and backticks
// keep what they contain inside one word, so a space inside them splits nothing.
func shellWords(text string) []envWord {
	var out []envWord
	var cur strings.Builder
	has := false
	flush := func() {
		if has {
			out = append(out, envWord{text: cur.String()})
			cur.Reset()
			has = false
		}
	}
	rs := []rune(text)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\'':
			cur.WriteRune(c)
			has = true
			for i++; i < len(rs) && rs[i] != '\''; i++ {
				cur.WriteRune(rs[i])
			}
			if i < len(rs) {
				cur.WriteRune(rs[i])
			}
		case c == '"':
			cur.WriteRune(c)
			has = true
			depth := 0
			for i++; i < len(rs); i++ {
				if rs[i] == '\\' && i+1 < len(rs) {
					cur.WriteRune(rs[i])
					i++
					cur.WriteRune(rs[i])
					continue
				}
				if rs[i] == '$' && i+1 < len(rs) && rs[i+1] == '(' {
					depth++
				}
				if rs[i] == ')' && depth > 0 {
					depth--
				}
				if rs[i] == '"' && depth == 0 {
					break
				}
				cur.WriteRune(rs[i])
			}
			if i < len(rs) {
				cur.WriteRune(rs[i])
			}
		case c == '\\' && i+1 == len(rs):
			// A backslash that ends the text is a line continuation nobody joined: it is no word, so that a
			// command split over two lines is judged only by the joining of logicalLines.
		case c == '\\' && i+1 < len(rs):
			cur.WriteRune(c)
			i++
			cur.WriteRune(rs[i])
			has = true
		case c == '$' && i+1 < len(rs) && (rs[i+1] == '(' || rs[i+1] == '{'):
			open, shut := rs[i+1], ')'
			if open == '{' {
				shut = '}'
			}
			cur.WriteRune(c)
			has = true
			depth := 0
			for i++; i < len(rs); i++ {
				cur.WriteRune(rs[i])
				if rs[i] == open {
					depth++
				}
				if rs[i] == shut {
					depth--
					if depth == 0 {
						break
					}
				}
			}
		case c == '`':
			cur.WriteRune(c)
			has = true
			for i++; i < len(rs) && rs[i] != '`'; i++ {
				cur.WriteRune(rs[i])
			}
			if i < len(rs) {
				cur.WriteRune(rs[i])
			}
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case c == '\n' || c == ';' || c == '(' || c == ')':
			flush()
			out = append(out, envWord{sep: true, text: string(c)})
		case c == '&' || c == '|':
			flush()
			// && and || and | and & are all separators.
			for i+1 < len(rs) && (rs[i+1] == '&' || rs[i+1] == '|') {
				i++
			}
			out = append(out, envWord{sep: true, text: string(c)})
		case c == '#' && !has:
			// A comment runs to the end of the line.
			for i < len(rs) && rs[i] != '\n' {
				i++
			}
			i--
		default:
			cur.WriteRune(c)
			has = true
		}
	}
	flush()
	return out
}

var (
	assignmentWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)
	// unitEnvironmentKey is a systemd key that gives the unit's processes an environment or a credential from the unit file itself.
	unitEnvironmentKey = regexp.MustCompile(`^[ \t]*(Environment|EnvironmentFile|PassEnvironment|SetCredential|SetCredentialEncrypted)=`)
	// beforeCommand are the words after which a command starts.
	beforeCommand = map[string]bool{"{": true, "then": true, "do": true, "else": true, "elif": true, "if": true, "while": true, "until": true, "!": true, "time": true, "exec": true}
	// dashENeutral are the commands whose `-e` is known NOT to be a container's environment: test's file check,
	// grep's and sed's pattern or script, echo and printf's escapes, set and the shells' own flag. Round 17
	// (admin-r17-9) turned the judgement round: the list used to name the container runtimes (docker, podman,
	// nerdctl) and so failed open for a runtime reached through a variable (`"$docker" run -e PW=x`), a wrapper
	// (`exec`, `nohup`, `xargs`) or a tool nobody listed. `-e` now counts in every command that is not on this
	// list, so a command word that is unknown, a variable or new fails closed; a false hit is a line on
	// allowedEnvironmentAssignments with its reason, or a name added here with the reason it is not a runtime.
	dashENeutral = map[string]bool{"test": true, "[": true, "[[": true, "grep": true, "egrep": true, "fgrep": true, "sed": true,
		"set": true, "echo": true, "printf": true, "awk": true, "gawk": true, "sh": true, "bash": true, "dash": true, "ash": true,
		"zsh": true, "ksh": true}
	// assignmentFlags are the flags whose value is a NAME=value that is no environment: awk's variable, a build
	// argument, a label. An assignment after any other flag is an environment for what follows (`command -p
	// PW=1 cmd`, `env -i PW=1 cmd`), which the first version read as that flag's value and passed.
	assignmentFlags = map[string]bool{"-v": true, "--build-arg": true, "--label": true, "-l": true, "--annotation": true, "--set": true,
		"--sysctl": true, "--opt": true, "--driver-opt": true, "-o": true, "-c": true, "-F": true}
	// shellNames are the commands that run a script given as an argument (`sh -c '...'`).
	shellNames = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true}
	// privilegeWrappers are the commands whose `-E` keeps the caller's environment.
	privilegeWrappers = map[string]bool{"sudo": true, "doas": true}
	// attachedEnvName is `-eNAME`, the container flag with the name of a host variable attached. Upper case
	// only: `sh -ec` and `bash -eu` are shell flags.
	attachedEnvName   = regexp.MustCompile(`^-e[A-Z_][A-Z0-9_]*$`)
	attachedEnvAssign = regexp.MustCompile(`^-e[A-Za-z_][A-Za-z0-9_]*=`)
)

// unquote removes the quotes and backslashes of a shell word and keeps what they protect, so `"PW=x"`, `'PW=x'`
// and `P"W"=x` are all the word PW=x. A substitution is kept as written (innerCommands reads it from the raw
// word). It does not expand anything: a variable stays `$x`.
func unquote(w string) string {
	var b strings.Builder
	rs := []rune(w)
	for i := 0; i < len(rs); i++ {
		switch c := rs[i]; {
		case c == '\'':
			for i++; i < len(rs) && rs[i] != '\''; i++ {
				b.WriteRune(rs[i])
			}
		case c == '"':
			for i++; i < len(rs) && rs[i] != '"'; i++ {
				if rs[i] == '\x5c' && i+1 < len(rs) {
					i++
				}
				b.WriteRune(rs[i])
			}
		case c == '\x5c' && i+1 < len(rs):
			i++
			b.WriteRune(rs[i])
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// innerCommands returns the text of every `$(...)` and backtick substitution of a word, outermost only (the
// recursion in environmentProblems finds the rest).
func innerCommands(w string) []string {
	var out []string
	rs := []rune(w)
	for i := 0; i < len(rs); i++ {
		if rs[i] == '\'' {
			for i++; i < len(rs) && rs[i] != '\''; i++ {
			}
			continue
		}
		if rs[i] == '$' && i+1 < len(rs) && rs[i+1] == '(' {
			depth, start := 0, i+2
			for j := i + 1; j < len(rs); j++ {
				if rs[j] == '(' {
					depth++
				}
				if rs[j] == ')' {
					depth--
					if depth == 0 {
						out = append(out, string(rs[start:j]))
						i = j
						break
					}
				}
			}
		} else if rs[i] == '`' {
			j := i + 1
			for ; j < len(rs) && rs[j] != '`'; j++ {
			}
			out = append(out, string(rs[i+1:j]))
			i = j
		}
	}
	return out
}

// baseName is the command a path word names: /usr/bin/docker is docker.
func baseName(w string) string {
	if i := strings.LastIndex(w, "/"); i >= 0 {
		return w[i+1:]
	}
	return w
}

// environmentProblems reports each way a text gives a command an environment of its own.
func environmentProblems(text string) []string {
	words := shellWords(text)
	var out []string
	for i := 0; i < len(words); {
		// At the start of a command: skip the words that only say a command follows.
		for i < len(words) && (words[i].sep || beforeCommand[words[i].text]) {
			i++
		}
		if i >= len(words) {
			break
		}
		start := i
		// The words of this command, unquoted, up to the next separator.
		end := i
		for end < len(words) && !words[end].sep {
			end++
		}
		cmdWords := words[start:end]
		un := make([]string, len(cmdWords))
		for k, w := range cmdWords {
			un[k] = unquote(w.text)
		}
		// An assignment before the command (`NAME=value cmd`) is the environment of that command; a line of
		// assignments and nothing else is the shell's own variables.
		lead := 0
		for lead < len(un) && assignmentWord.MatchString(un[lead]) {
			lead++
		}
		if lead > 0 && lead < len(un) {
			out = append(out, "an assignment before a command ("+un[0][:strings.Index(un[0], "=")]+"=... "+un[lead]+")")
		}
		// An assignment that stands directly in front of another word of the command is an environment for
		// whatever runs next, whoever the wrapper is: `command PW=1 cmd`, `nohup env PW=x cmd`, `sudo PW=x cmd`,
		// `xargs PW=x cmd`. A list of wrappers cannot be closed, so the position is judged and not the name.
		// An assignment whose previous word is a flag is that flag's value (`awk -v n=1 prog`,
		// `docker build --build-arg X=1 .`) and one that ends the command is data (`ARG X=1`, `echo X=1`).
		for k := lead + 1; k < len(un); k++ {
			if !assignmentWord.MatchString(un[k]) {
				continue
			}
			j := k
			for j < len(un) && assignmentWord.MatchString(un[j]) {
				j++
			}
			if j < len(un) && !strings.HasPrefix(un[j], "-") && !assignmentFlags[un[k-1]] {
				out = append(out, "an assignment in front of another word ("+un[k][:strings.Index(un[k], "=")]+"=... "+un[j]+") is an environment for what runs next")
			}
			k = j - 1
		}
		// `-e` counts in every command whose first word is not known to give it another meaning.
		dashE := lead >= len(un) || !dashENeutral[baseName(un[lead])]
		for k, w := range un {
			if k < lead {
				continue
			}
			switch {
			case w == "export" || (w == "env" && !(k > 0 && un[k-1] == "go")):
				// `go env` prints the toolchain's settings and is no environment, so it is the one command
				// the word is read around.
				out = append(out, w+" gives the commands after it an environment")
			case w == "declare" || w == "typeset" || w == "local" || w == "readonly":
				for _, f := range un[k+1:] {
					if strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.Contains(f, "x") {
						out = append(out, w+" -x exports a variable")
					}
				}
			case w == "set":
				for j, f := range un[k+1:] {
					if (strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.Contains(f, "a")) ||
						(f == "-o" && k+j+2 < len(un) && un[k+j+2] == "allexport") {
						out = append(out, "set -a exports every variable that is assigned after it")
					}
				}
			case w == "--env" || w == "--env-file" || strings.HasPrefix(w, "--env=") || strings.HasPrefix(w, "--env-file="):
				out = append(out, w+" puts values in a container's environment")
			case dashE && (w == "-e" || attachedEnvName.MatchString(w) || attachedEnvAssign.MatchString(w)):
				out = append(out, w+" puts a value in a container's environment")
			case (w == "-E" || w == "--preserve-env" || strings.HasPrefix(w, "--preserve-env=")) && anyWord(un, privilegeWrappers):
				out = append(out, w+" keeps the caller's environment through a privilege wrapper")
			case w == "eval":
				// The arguments of eval are shell text of their own.
				out = append(out, environmentProblems(strings.Join(un[k+1:], " "))...)
			case shellNames[baseName(w)]:
				// A script given to a shell is shell text of its own: `sh -c 'PW=$x cmd'`, `bash -ec "..."`.
				for j := k + 1; j+1 < len(un); j++ {
					if un[j] == "-c" || (strings.HasPrefix(un[j], "-") && !strings.HasPrefix(un[j], "--") && strings.HasSuffix(un[j], "c")) {
						out = append(out, environmentProblems(un[j+1])...)
						break
					}
				}
			}
		}
		for _, w := range cmdWords {
			for _, inner := range innerCommands(w.text) {
				out = append(out, environmentProblems(inner)...)
			}
		}
		i = end
	}
	return out
}

func anyWord(words []string, set map[string]bool) bool {
	for _, w := range words {
		if set[baseName(w)] {
			return true
		}
	}
	return false
}

// allowedEnvironmentAssignments maps a file, relative to the repository root, to the lines of it that may give
// a command an environment, each with the reason it is safe. A file under deploy/ that is listed has to be
// named in the Compose header. Scripts under scripts/ run on the host or in CI for the length of one command; they
// are listed too, so a new line is a reviewed line.
var allowedEnvironmentAssignments = map[string]map[string]string{
	"deploy/host/test/acme-test-lib.sh": {
		`env CTRLZ_TEST=1 "${vars[@]}" bash "$RENEW" "$@"`: "the one place the tests of the host script give it an environment: test paths, a test CA address and switches, never a credential; it runs against a scratch volume",
	},
	"deploy/host/ctrlz-acme-renew": {
		`export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`: "the search path of a host script that runs from a systemd unit, a list of directories",
		`export LC_ALL=C`: "the locale of the host script, so that grep, sort and date read bytes the same way on every host; no credential",
	},
	"tools/ostrust/macos.sh": {
		`sudo /usr/bin/perl -e 'alarm shift; exec @ARGV' "$TRUST_SECONDS" /usr/bin/security "$@" </dev/null || rc=$?`: "-e is perl's program text and no environment: an alarm around the system's security tool, on a GitHub runner only, with no credential",
	},
	"internal/hub/hubingest/serverlab/lab.sh": {
		`IFS=: read -r kind span max <<<"$want"`: "IFS is a colon for one read, to cut a word of the script's own list into a page, a range and a limit",
		`( cd "$SRC" && GOPROXY=off GOFLAGS=-mod=mod GOTOOLCHAIN=go$GOV GOMAXPROCS=4 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -p 4 -c -trimpath -gcflags="github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubingest=-trimpath \"$SRCW=>$LABSRC\"" -o "$BIN" ./internal/hub/hubingest ) >"$BUILD/build.log" 2>&1`: "the offline cross build of the test binary of the server lab, on the developer machine: the module proxy off, the toolchain and the target; no credential",
	},
	// The host layer of the live panel, kept byte for byte (scripts/adoptlab/old-host): the lines are the server's own.
	"scripts/adoptlab/old-host/fw-load": {
		`CZFW_LOCKED=1 exec /usr/bin/flock -w 45 -E 75 -o "$LOCK" /usr/bin/timeout -k 5 30 "$0" "$@"`: "a mark that tells the second run of the loader that it holds the lock; no credential",
	},
	"scripts/adoptlab/old-host/ctrlz-firewall-check": {
		`CZFW_LOCKED=1 /usr/bin/flock -w 45 -E 75 -o /run/ctrlz-firewall.lock /usr/bin/timeout -k 5 30 "$0" "$@"`: "the same mark for the second run of the drift check; no credential",
		`helper() { CZFW_LOCKED=1 CZFW_LIVE=$LIVE CZFW_GOOD=$GOOD "$HELPER" "$@"; }`:                              "the lock mark and two file paths given to one run of the loader; no credential",
	},
	"scripts/adoptlab/old-host/README-firewall": {
		`every nft and systemctl call has its own limit (10 to 20 s); the units have TimeoutStartSec=90. fw-tools.sh limits its calls the same way.`: "prose of the server's notes file, not a script; it has no extension, so it is read as one",
	},
	// The off-site pull's transport (package A5): rsync's `-e` is the remote shell command, not a container's environment. The line holds
	// no credential: the key is a file path, passed to ssh with -i.
	"internal/hostops/pull/pull.sh": {
		`exec rsync -d $common --max-size=256M --include='catalog-*.jsonl' --exclude='*' -e "$ssh_cmd" "$remote:./" "$dest/"`: "rsync's -e names the remote shell, ssh with a key file; it is no environment of a container",
		`exec rsync --files-from=- --ignore-existing $common --max-size="$max" -e "$ssh_cmd" "$remote:./" "$dest/"`:           "rsync's -e names the remote shell, ssh with a key file; it is no environment of a container",
	},
	"deploy/compose/valkey/maintain.sh": {
		`cli() { REDISCLI_AUTH=$pw valkey-cli -h 127.0.0.1 -p "$port" --user "$user" --no-auth-warning "$@"; }`: "the password is a variable of the " +
			"loop's shell and is never exported; it is in the environment of one valkey-cli for the length of one command, which is no " +
			"long-running process",
	},
	"deploy/compose/valkey/start.sh": {
		`MAINT_USER=maint sh /etc/valkey/maintain.sh &`: "the value is the name of the maintenance user, not a credential; the password " +
			"is handed over in a file that maintain.sh reads once and deletes",
	},
	// The scripts run on the host or in CI, one command at a time. None of these values is a credential: a toolchain
	// switch, a flag for Git Bash, a path, a list of names, or the name of the image under test.
	// The real data run of the catalogue (p6-catalog 17.7), a manual GitHub job: two commands, one after the other.
	"scripts/catalog-r1.sh": {
		`GOTOOLCHAIN=local go build -o "$work/ctrlz-release" ./cmd/ctrlz-release`:                       "a toolchain switch of one build, no credential",
		`TMPDIR="$work" "$work/ctrlz-release" catalog r1 --pins "$here/scripts/catalog-r1-pins.yaml" &`: "the run's temporary directory, a path, for one command that the script waits for and stops; no credential",
	},
	// The run of the catalogue build at the size of D31 (T-158), one `go test` that needs no container; the delay run the script
	// ends with (scripts/delay-scale.sh, below) does.
	"scripts/catalog-scale.sh": {
		`CTRLZ_SCALE=1 go test -count=1 -v -timeout 45m -run "^$name\$" ./internal/catalog/importer >"$log" 2>&1 || status=$?`: "the size switch of the scale test, a number; no credential",
	},
	// The delay of a change to the node at full size (T-081), one `go test` in the same CI job.
	"scripts/delay-scale.sh": {
		`TESTCONTAINERS_RYUK_DISABLED=true CTRLZ_SCALE=1 go test -count=1 -v -timeout 20m -run "^$name\$" ./internal/hub/hubfault >"$log" 2>&1 || status=$?`: "a switch of the test containers and the size switch of the test; no credential",
	},
	"scripts/ci.sh": {
		`export PATH="$gobin:$PATH"`:                               "the tool directory of the Go install, a path",
		`GOOS=linux go vet ./...`:                                  "the target of a vet run",
		`export CTRLZ_IMAGE="$image"`:                              "the name of the image under test",
		`export CTRLZ_CI=1`:                                        "a switch for the tests of this run",
		`CTRLZ_IMAGE="$image" sh "$here/scripts/compose-smoke.sh"`: "the name of the image under test",
	},
	// The web gate (P1 web merge): one script on the host or the CI runner that builds the web images, brings the e2e
	// stack up and runs Playwright against it, a command at a time. Nothing here is a long-running process: a toolchain
	// switch, a test flag, a path, or the name of the image. The one credential-like value is the login of the e2e user,
	// which the seed made for a throw-away stack whose SMS driver is `noop` and whose database is removed at the end of
	// the run (ci-web.sh traps it); it reaches the short-lived browser test and no container.
	"scripts/ci-web.sh": {
		`export MSYS_NO_PATHCONV=1`:        "a Git Bash path-conversion switch",
		`export NEXT_TELEMETRY_DISABLED=1`: "a switch that turns Next's telemetry off, which the run must not send",
		`export NODE_OPTIONS`:              "the heap size of the build, exported under a name set a few lines above; a number",
		`(cd "apps/$app" && E2E_START_SERVER=1 pnpm exec playwright test) || soft_fail`: "a flag for the test run: start `next start` on its own port",
		`(cd apps/admin && E2E_PART_REPORT="$3" E2E_START_SERVER=1 pnpm exec playwright test ${1:+--shard="$1"}) >"$admin_log" 2>&1 &`: "the same flag, for the admin when the two run side by side, and the file (or nothing) " +
			"that the part reporter of Playwright writes its case ids to",
		`(cd apps/panel && E2E_PART_REPORT="$2" E2E_START_SERVER=1 pnpm exec playwright test ${1:+--shard="$1"}) || soft_fail`: "the same two, for the panel when the two run side by side",
		`(cd "apps/$1" && E2E_PART_REPORT="$2" pnpm exec playwright test --list ${3:+--shard="$3"}) >"$2.log" 2>&1 ||`:         "the file that the part reporter writes the listed case ids to; a list starts no server and no browser",
		`(cd "apps/$app" && CTRLZ_VERIFY_ORIGIN="$origin" E2E_START_SERVER=1 pnpm exec playwright test headers.spec.ts --project=functional) || soft_fail`: "an origin list " +
			"(one or two host patterns on a reserved name, from the loop above it) for the header spec of the web proxy; no credential",
		`CTRLZ_WEB_DEPS_IMAGE="$deps_image" sh scripts/web-deps-stamp.sh`: "the name of a local image",
		`{ grep -hv '^#' deploy/compose/.env.example deploy/compose/profiles/small.env | grep -v '^$' \`: "the substitution file of the throw-away e2e project: the path " +
			"of its secrets directory, which the line writes into a file and no container's environment",
		`docker compose -p "$project" $files --env-file "$work/env" down -v --remove-orphans >/dev/null 2>&1 || true`: "Compose's own --env-file: the substitution file of the e2e project (names, ports, a path)",
		`docker compose -p "$project" -f deploy/compose/docker-compose.yml -f deploy/compose/e2e.yml -f deploy/compose/e2e-offline.yml --env-file "$work/env" "$@"`: "Compose's own " +
			"--env-file: the substitution file of the e2e project",
		`docker compose -p "$project" $files --env-file "$work/env" "$@"`:                                                                                                     "Compose's own --env-file: the substitution file of the e2e project",
		`(cd apps/panel && E2E_CTRLZ_VERSION="$web_version" E2E_BASE_URL=https://panel.localhost pnpm exec playwright test --project=w1280-fa-light)`:                         "the version the image was built with, and the address the browser test opens",
		`(cd "apps/$app" && E2E_CTRLZ_VERSION="$web_version" E2E_STANDALONE_IMAGE="ctrlz/web-$app:e2e" E2E_BASE_URL="https://$app.localhost" pnpm exec playwright test "$@")`: "the version the image was built with, the name of that image for the cases that start a server of their own, and the address the browser test opens",
		`(cd "apps/$app" && E2E_STALLED_POST=1 E2E_BASE_URL="https://$app.localhost" pnpm exec playwright test headers.spec.ts --project=functional -g "never finished")`: "two switches " +
			"of one spec, and the address",
		`(cd "apps/$app" && E2E_UPSTREAM_STOPPED=1 E2E_BASE_URL="https://$app.localhost" pnpm exec playwright test headers.spec.ts --project=functional -g "own 502 or 504")`: "two switches " +
			"of one spec, and the address",
		`CTRLZ_VERIFY_ORIGIN='https://not-a-verify-host.example' web_compose up -d --force-recreate --no-deps web-panel`: "a host name on a reserved domain, set to prove the web healthcheck goes unhealthy",
		`node scripts/e2e-seed.mjs --env-file "$work/env" --out "$work/seed" > /dev/null`: "Compose's --env-file handed to the seed script: " +
			"a file of names, ports and a path",
		`E2E_PHONE=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).user.phone)' "$E2E_SEED_FILE")`: "node's -e is its eval flag; this reads the " +
			"phone number of the throw-away e2e user from the seed file",
		`E2E_PASSWORD=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).user.password)' "$E2E_SEED_FILE")`: "node's -e is its eval flag; this reads the " +
			"login password of the throw-away e2e user from the seed file, a value that exists for the length of one run on a stack that is removed at its end",
		`export E2E_SEED_FILE E2E_PHONE E2E_PASSWORD`:                  "hands the e2e user's login to the short-lived browser test (not a container), see the note above",
		`export E2E_COMPOSE_ENV="$work/env"`:                           "the path of the substitution file of the throw-away e2e project (names, ports, a directory), which the admin stack spec hands to docker compose to move the TOTP stamp of its session (D88); no credential",
		`(cd "apps/$app" && E2E_MODE=stack pnpm exec playwright test)`: "a switch for the test run",
	},
	// The host tool's verbs (p6-ops 9.2 to 9.5): run as root by `ctrlz` for the length of one command, never a long-running process.
	"scripts/host-compose.sh": {
		`docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@" &`:                                                                     "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the two calls of the verb up go through this line, which runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" stop`:                                                                  "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" up -d --no-deps --force-recreate "$@"`:                                 "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" up -d --no-deps --force-recreate --wait --wait-timeout 300 "$1"`:       "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`id=$(docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" ps --status running -q worker 2>/dev/null | head -n 1)`:                "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T --name "$cname" "$@" </dev/null &`:                    "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" ps --all --format '{{.Service}} {{.State}} {{.Health}} {{.ExitCode}}'`: "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" exec -T admin ctrlz-admin "$@"`:                                        "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" exec -T api ctrlz unlock-user "$1"`:                                    "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T admin-cli ctrlz-admin "$@"`:                      "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" exec -T api ctrlz rotate-endpoint "$@"`:                                "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verb runs as root for the length of one command",
		`CTRLZ_IMAGE="ctrlz/panel:$1" exec sh "$here/scripts/gen-secrets.sh" /srv/ctrlz/secrets`:                                                               "the name of the image gen-secrets.sh runs to prove the keys, a tag; the script is the one the release ships and sets no credential",
	},
	"scripts/host-backup.sh": {
		`compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }`:             "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verbs run as root for the length of one command",
		`become_compose() { exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }`: "the same line as compose() above, for a verb whose last act is one compose call: it replaces the shell with the client",
	},
	// The rehearsal's database and one-offs (p7-admin-ops 9.10, 9.13 item 17). Every --env-file below is a file that the host tool or this script wrote below
	// /run/ctrlz-rehearsal and holds names, paths and numbers: the passwords reach the containers as files (pw/, secrets/<service>/) and psql's backtick, as set-passwords does.
	"scripts/host-rehearsal.sh": {
		`compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }`:                                                                         "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env the operator keeps (hosts, ports, profile and the resolver lines), which holds no secret and sets no container's environment; the verbs run as root for the length of one command",
		`docker run -d --pull never --name "$db" --user 999:999 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \`:                                   "the connection limits and timeouts of the live database (pg.env, written above by this script from names of the CTRLZ_PG family), which repair.sh reads; no password is in the file and the database has no network",
		`timeout 600 docker run --rm --pull never --name "$oneoff" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \`:                                "an environment file that the host tool wrote (the socket directory of the database, names of secret files, directories): no value that is a secret, since every password is a file mounted read-only; the container has no network and lives for one command",
		`docker run -d --pull never --name "$chname" --network none --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add FOWNER --cap-add DAC_OVERRIDE \`: "an environment file that the host tool wrote (ch.env: the sizes of the ClickHouse service, the defaults of its Compose environment and CLICKHOUSE_SKIP_USER_SETUP): numbers and one switch, no secret, since the six passwords are files mounted read-only; the container has no network and lives for check 7 (J4)",
	},
	"internal/hostops/upgradescript/host-upgrade.sh": {
		`c=$(timeout 10 docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" ps -q admin)`: "Compose's own --env-file, as on the line below: the substitution " +
			"file /etc/ctrlz/compose.env, which holds no secret and sets no container's environment; the hub-pin verb reads the admin container's id with it, under `timeout 10` (C3-W22R3-2)",
		`compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }`: "Compose's own --env-file, as in scripts/host-backup.sh: the substitution file /etc/ctrlz/compose.env, which holds no secret and sets no container's environment; the script is the host tool's embedded copy, run as root for one command",
		`docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T --name "$cname" migrate-analytics </dev/null &`: "the same line as compose(), for the one call of the verb migrate-analytics that must be a child the script can name and end: " +
			"Compose's own --env-file, which holds no secret and sets no container's environment",
	},
	// The scratch of `adopt prepare` (p7-panel-convert 5.2). Both files are written by the script below /run/ctrlz-adopt-scratch and hold names,
	// numbers, paths and tenant ids: every password reaches the containers as a file.
	"internal/hostops/adoptscript/host-adopt.sh": {
		`printf '%s\n' "$list" | while IFS='|' read -r service image; do`: "IFS is one bar for one read, to cut a line of `docker inspect` into a service and an image id",
		`timeout 120 docker run -d --pull never --name "$scratch" --network none --memory 512m --log-driver none \`: "the names, connection " +
			"limits and timeouts of the release's database service and the path of the superuser's password file; no password, no network, and the container is removed by the run or by its timer",
		`if out=$(timeout 300 docker run --rm --pull never --name "$scratch_job" --network none --memory 128m --read-only --cap-drop ALL --log-driver none \`: "the socket directory, the database's name, the path of the password file and the tenant ids of D82_ACK_TENANTS; " +
			"no value that is a secret, no network, and the one-off lives for one command",
		`timeout "$secs" docker compose -p "$project" -f docker-compose.yml --env-file .env up -d --pull never --no-build "$@" >/dev/null`: "Compose's own --env-file: the old panel's own settings file, which its stack was always started with (names, hosts, numbers; its secrets are files)",
	},
	// A line of the timer drop-in that the fixture writes by a heredoc: a setting of a systemd unit, not a command with an environment.
	"scripts/adoptlab/old-layout.sh": {`OnCalendar=2099-01-01 00:00:00`: "a setting in the drop-in of ctrlz-acme-renew.timer, written by a heredoc; a date, no credential and no process"},
	// The substitution file of a release install, as in host-compose.sh: hosts, ports, profile and the resolver lines, which holds no secret and
	// sets no container's environment. domain-apply.sh runs as root, typed or from the hourly certificate unit.
	"scripts/adoptlab/run.sh": {
		`export CGO_ENABLED=0 GOOS=linux GOARCH=amd64`:                                                                                                  "the cross-compile switches of the four Go programs of the adopt job, in a shell that ends with the builds; no credential",
		`printf 'NODE1_PRV4=%s\nNODE2_PRV4=%s\n' "$node1" "$node2" > "$state/lab-values"`:                                                               "two addresses of documentation written to the values file of the fixture; no credential and no process",
		`if [ "$(stat -c %s "$s")" -le 256 ] && [ "$(wc -l < "$s")" -le 1 ] && LC_ALL=C grep -qI . "$s"; then`:                                          "the locale of one grep that asks whether a secret file is text; the value is an argument of nothing",
		`printf 'F_PROG=%s\nF_UNIT=%s\nF_STEP=%s\nF_RESULT=%s\nF_ARG=%s\nF_ACTION=%s\n' "$1" "$2" "$3" "$4" "$5" "$6" > "$rundir/arm.$((100 + armed))"`: "the settings file of the fault shim, written by printf; no credential and no process",
		`local n=0 rc`: "two shell locals",
		`break_env() { cp -p /opt/ctrlz/deploy/compose/.env "$lab/held-env" && echo 'CTRLZ_ADOPTLAB_UNKNOWN=1' >> /opt/ctrlz/deploy/compose/.env; }`: "a made-up setting with no value of use, appended to the old .env so that start refuses it",
		`CZFW_LOCKED=1 /usr/local/lib/ctrlz/fw-load main`: "the mark that tells the old host's firewall loader that its caller holds the lock; no credential",
		`f.write("probe_old=%s\n" % answer)`:              "a line of the Python probe, written to a fact file",
	},
	"scripts/domain-apply.sh": {
		`dc() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }`: "Compose's own --env-file: the substitution file /etc/ctrlz/compose.env of a release install",
	},
	"scripts/host-debs.sh": {
		`export PATH`:                           "the search path of an offline package install the host tool starts as root, a list of directories",
		`export DEBIAN_FRONTEND=noninteractive`: "tells apt and dpkg not to ask a question; a switch and no credential",
	},
	"scripts/night/firstcat.sh": {
		`db() { docker exec -u postgres -e PGOPTIONS='-c default_transaction_read_only=on' \`:                                                                                                        "the read-outs of the night: the session is read-only by this switch; no credential, and it ends with the one psql",
		`probe_start() { mkdir -p $P; n=0; for h in "$D1" "$D2"; do n=$((n+1)); H=$h nohup timeout 7200 sh -c 'while :; do`:                                                                          "the night's probe: H is a node's DNS address for one loop that ends by itself after two hours; no credential",
		`union all select 'rule', action, coalesce(target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.rules where enabled and action='redirect' group by 2,3`:                          "SQL in a here-document, read as shell text: a condition of a query and no assignment",
		`union all select 'folder', action, coalesce(target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.rule_folders where action='redirect' group by 2,3`:                             "SQL in a here-document, read as shell text: a condition of a query and no assignment",
		`union all select 'default', default_action, coalesce(default_target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.profile_options where default_action='redirect' group by 2,3`: "SQL in a here-document, read as shell text: a condition of a query and no assignment",
		`printf '%s %s\n' "${m:-UNKNOWN}" "$(printf %s "$n" | LC_ALL=C tr -c '[:print:]' '?')"; done`:                                                                                                "the byte locale of one tr, which prints a file name of the inbox harmless; no credential",
	},
	"scripts/release-set.sh": {
		`build) CGO_ENABLED=0 GOOS="$a" GOARCH="$b" GOAMD64=v1 go build -trimpath -tags= -o "$out/$d" "$c" </dev/null ;;`: "the cross-compile switches of one program of the release set, for the length of that build on the build machine; no credential",
	},
	"scripts/rotate-spool-key.sh": {
		`docker compose -f "$here/deploy/compose/docker-compose.yml" --env-file "$CTRLZ_ENV_FILE" restart hub`: "Compose's own --env-file: the substitution file the operator already " +
			"gives every compose command of this host (image names, ports, a directory path); the line restarts the hub and sets no container's environment",
	},
	"scripts/web-deps-stamp.sh":    {`export MSYS_NO_PATHCONV=1`: "a Git Bash path-conversion switch"},
	"scripts/vmlab/lab-release.sh": {`export CGO_ENABLED=0 GOOS=linux GOARCH=amd64`: "the cross-compile switches of the Go tools of the lab release, built on the test machine; no credential, and the subshell that holds them ends with the builds"},
	"scripts/vmlab/adopt-guest.sh": {
		`DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \`:                                        "a setting of one package install in a lab machine; no credential",
		`ADOPTLAB_VERB_CHECKS=no sh "$pack/repo/scripts/adoptlab/old-layout.sh" old "$2"`:                                        "a switch of one run of the old-layout script in a lab machine; no credential",
		`if [ "$(stat -c %s "$s")" -le 256 ] && [ "$(wc -l <"$s")" -le 1 ] && LC_ALL=C grep -qI . "$s"; then cat "$s"; echo; fi`: "the locale of one grep; no credential",
	},
	"scripts/vmlab/adoptnodes.sh": {
		`while IFS= read -r code; do`: "the field separator of one read, over the recovery codes of the lab's own customer; it sets no environment of a later command",
	},
	"scripts/vmlab/adoptlib.sh": {
		`if $SUDO ctr -n vmadopt images export "$@" --platform linux/amd64 "$file" "$full" && adopt_tar_whole "$file"; then`: "the word export is a subcommand of ctr, not the shell's",
		`help=$($SUDO ctr -n vmadopt images export --help 2>&1) || help=`:                                                    "the word export is a subcommand of ctr, not the shell's",
	},
	"scripts/vmlab/lib.sh": {`while IFS= read -r v; do`: "the field separator of one read, over the lab's own values; it sets no environment of a later command"},
	"scripts/vmlab/basesteps.sh": {
		`VMLAB_CONTROL=$c sh -c 'sleep 3; :' ctrlz-vmlab-control "$c"`: "the positive control of the search for passwords: a random marker of the run, never a credential, in the environment of one short shell that the search must find",
	},
	"scripts/vmlab/steps-osupgrade.sh": {
		`DEBIAN_FRONTEND=noninteractive dpkg --force-confold --configure -a </dev/null >&2 || true`: "tells dpkg not to ask a question while a lab machine is mended; a switch and no credential",
	},
	"scripts/vmlab/steps-standard.sh": {
		`while IFS= read -r v; do`: "the field separator of one read, over the values that go on the judge's list; it sets no environment of a later command",
		"elif [ \"$(LC_ALL=C tr -d '[:print:][:space:]' <\"$f\" | wc -c)\" -eq 0 ]; then": "the locale of one tr, which counts the bytes of a raw key",
	},
	"scripts/vmlab/steps-secrecy.sh": {
		`while IFS=$'\t' read -r _t client proto _s question outcome answer _f; do`:                                      "the field separator of one read, over the rows of the lab's clients",
		`IFS=, read -ra list <<<"$files"`:                                                                                "the field separator of one read, over the Compose files of the lab's panel; no credential",
		`COMPOSE_FILE=${files//,/:} COMPOSE_ENV_FILES=$envs docker compose -p ctrlz up -d --no-deps worker >&2`:          "the paths of the Compose files and of the substitution file that the running worker of the lab's panel was made from, as its labels name them; no credential",
		"printf 'journal-cores\\t%s\\n' \"$(journalctl -o export --no-pager | grep -a -c -E '^COREDUMP(_FILENAME)?=')\"": "journalctl's output format is named export; it sets nothing",
		`journalctl -o export --no-pager >"$c/journal" || bad="$bad journal"`:                                            "journalctl's output format is named export; it sets nothing",
		`while IFS=$'\t' read -r name how back limit; do`:                                                                "the field separator of one read, over counts and unit names; no credential",
		`elif [ "$(LC_ALL=C tr -d '[:print:][:space:]' <"$1" | wc -c)" -eq 0 ]; then`:                                    "the byte rules of one tr; no credential",
		`while IFS= read -r -d '' f; do add_patterns key "$f"; done < <(find "$fsroot$dir" -type f -print0)`:             "the field separator of one read, over file names",
		`while IFS= read -r -d '' f; do`:                                                                                 "the field separator of one read, over file names",
		`while IFS=$'\t' read -r source lines n a c s k e; do`:                                                           "the field separator of one read, over the counts of the search, never a line of it",
	},
	"scripts/vmlab/lab-inputs.sh": {
		`export CGO_ENABLED=0 GOOS=linux GOARCH=amd64`: "the cross-compile switches of the four Go tools built from the Node checkout (static linux/amd64, as the node ships them), set in a subshell that ends with the build; no credential",
		`export RELEASE_APT_IMAGE=${RELEASE_APT_IMAGE:-ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18}`: "the public image reference, by digest, that release-debs.sh runs apt in",
		`export RELEASE_OS_HELD_ACCEPTED=${RELEASE_OS_HELD_ACCEPTED:-all}`:                                                                    "package names that release-debs.sh may leave out of the lab's os set; no credential",
		`export RELEASE_OS_MANIFEST_URL=${VMLAB_IMAGE_URL%.img}.manifest`:                                                                     "the public address of the package list beside the cloud image, read by release-debs.sh",
	},
	"scripts/compose-net-test.sh": {
		`export MSYS_NO_PATHCONV=1`: "a Git Bash path-conversion switch",
		`if [ -n "$envfile" ]; then docker compose -p "$project" -f "$file" --env-file "$envfile" "$@"`: "Compose's own --env-file: the " +
			"substitution file of a throw-away project (image names, ports, a directory path), which sets no container's environment",
		`dc exec -T "$1" node -e "const s=require('net').connect({host:'$2',port:$3,timeout:2000});s.on('connect',()=>process.exit(0));s.on('error',()=>process.exit(1));s.on('timeout',()=>process.exit(1))"`: "node's -e is its eval flag: " +
			"the probe script runs in the web container and sets no environment (the command word is a function, which the lint cannot know)",
	},
	"deploy/docker/web.Dockerfile": {
		`RUN NEXT_PUBLIC_CTRLZ_VERSION="$CTRLZ_VERSION" pnpm --filter "@ctrlz/$APP" build`: "the version string of the build, which a NEXT_PUBLIC name " +
			"puts into the browser bundle on purpose, so it can never be a credential; the build stage is not the image that ships",
	},
	"deploy/docker/Dockerfile": {
		`RUN CGO_ENABLED=0 GOFLAGS=-trimpath go build -ldflags="-s -w" -o /out/ctrlz ./cmd/ctrlz \`: "toolchain switches of the build " +
			"stage, no credential, and the stage is not in the image that ships",
	},
	// The upgrade and rollback run on a real Compose stack (T-354), for the length of one CI job on a throw-away project.
	"scripts/compose-domainapply-e2e.sh": {
		`da_dc() { timeout 300 docker compose -f "$rdir/deploy/compose/docker-compose.yml" -f "$rdir/deploy/compose/release.yml" --env-file "$envfile" "$@"; }`: "Compose's own --env-file: the substitution file of the throw-away project of compose-upgrade-smoke.sh, which sources this file; the dc of that script with a bound of 300 s",
	},
	"scripts/compose-upgrade-smoke.sh": {
		`dc() { docker compose -f "$rdir/deploy/compose/docker-compose.yml" -f "$rdir/deploy/compose/release.yml" --env-file "$envfile" "$@"; }`: "Compose's own --env-file: the substitution file of the throw-away project, made by this script from names, ports and a directory path",
		`export COMPOSE_PROJECT_NAME="$project"`: "the name of the throw-away project, which host-upgrade.sh takes no flag for",
		`export CTRLZ_COMPOSE_ENV="$envfile"`:    "the path of that substitution file, read by host-upgrade.sh and host-compose.sh in place of /etc/ctrlz/compose.env; no credential",
		`export CTRLZ_RELEASES="$releases"`:      "the directory of the two release trees of the run, read by host-upgrade.sh in place of /opt/ctrlz/releases; no credential",
	},
	"scripts/compose-restore-e2e.sh": {
		`CGO_ENABLED=0 go build -trimpath -o "$built/" ./cmd/ctrlz-host ./cmd/ctrlz ./internal/vmlab/mkpanelfile`: "a build switch of the tools the harness builds; no credential",
		`exec sudo env CTRLZ_CI=1 CTRLZ_E2E_BIN="$built" CTRLZ_IMAGE="${CTRLZ_IMAGE:-ctrlz/panel:dev}" PATH="$PATH" sh "$here/scripts/compose-restore-e2e.sh"`: "the harness " +
			"running itself as root: a switch, two names of what was built and the search path; no credential",
		`dc() { docker compose -f "$cur/deploy/compose/docker-compose.yml" -f "$cur/deploy/compose/release.yml" --env-file /etc/ctrlz/compose.env "$@"; }`: "Compose's own " +
			"--env-file: the substitution file of the throw-away stack, made by this script from .env.example, image names and a directory path",
		`CTRLZ_IMAGE="$image" sh "$cur/scripts/gen-secrets.sh" /srv/ctrlz/secrets >/dev/null || fail "gen-secrets failed"`: "the name of the image the generator runs",
	},
	"scripts/compose-smoke.sh": {
		`dc() { docker compose -p "$project" -f deploy/compose/docker-compose.yml -f deploy/compose/ci-placeholder.yml --env-file "$(host_path "$envfile")" "$@"; }`: "Compose's own " +
			"--env-file: the substitution file of the throw-away project, made by this script from image names, ports and a directory path; " +
			"ci-placeholder.yml is a static override of the two web services (no credential), which the file's own header explains",
		`export MSYS_NO_PATHCONV=1`:                  "a Git Bash path-conversion switch",
		`export CTRLZ_CANARY_RUNTIME_DIR="$runtime"`: "a directory path read by secret-canary.sh, which holds the values it looks for",
		`export CTRLZ_CANARY_CONSUMERS="$consumers"`: "the path of the list of logs the canary reads",
		`export CTRLZ_CANARY_UNCONSUMED="kek_root kek_cert_wrap policy_key_pub catalog_key_pub web_intake_key spool_key_prev.at"`: "the names of secrets no container may hold, not their values",
		`export CTRLZ_COMPOSE_ENV="$(host_path "$envfile")"`:                                                                      "the path of the environment file of the run",
	},
	"scripts/compose-host-dirs.sh": {`export MSYS_NO_PATHCONV=1`: "a Git Bash path-conversion switch"},
	"scripts/gen-secrets.sh":       {`MSYS_NO_PATHCONV=1 docker run --pull never --rm --network none --read-only --cap-drop ALL \`: "a Git Bash path-conversion switch for one docker run"},
	"scripts/go-pin-check.sh":      {`have=$(GOTOOLCHAIN=local go env GOVERSION)`: "asks the host compiler, not a downloaded one"},
	"scripts/image-smoke.sh": {
		`export MSYS_NO_PATHCONV=1   # Git Bash on Windows rewrites /usr/... arguments otherwise`: "a Git Bash path-conversion switch",
		`built=$(GOTOOLCHAIN=local go version "$native" 2>/dev/null | awk '{print $2}')`:          "asks the host compiler, not a downloaded one",
	},
	"scripts/proto-baseline/move.sh": {`export PATH="$(go env GOPATH)/bin:$PATH"`: "the tool directory of the Go install, a path"},
	// The client script runs on a user machine as root, one command at a time. The one export is the locale of the tools
	// it calls, so a character range in a pattern means ASCII; it is no credential.
	"scripts/client/ctrlz-linux.sh": {`export LC_ALL`: "the locale of the tools the script calls, a switch and no credential"},
	// The server script runs as root, one command at a time. Its one export is the locale of the tools it calls.
	"scripts/install/server.sh": {`export LC_ALL`: "the locale of the tools the script calls, a switch and no credential"},
	"scripts/secret-canary.sh": {
		`tr -d '\r' < "$f" | while IFS= read -r line || [ -n "$line" ]; do`: "IFS is emptied for one read, so a line keeps its blanks",
		`while IFS= read -r line; do`:                                       "IFS is emptied for one read, so a line keeps its blanks",
	},
}

// logicalLines joins a line that ends in a backslash with the next one, as the shell does, and returns each
// logical line with the number and the text of its first physical line (what the allow list names).
func logicalLines(text string) (nums []int, firsts, joined []string) {
	phys := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(phys); i++ {
		first := strings.TrimSpace(phys[i])
		all := phys[i]
		for strings.HasSuffix(strings.TrimRight(all, " \t"), "\\") && i+1 < len(phys) {
			all = strings.TrimSuffix(strings.TrimRight(all, " \t"), "\\") + " " + phys[i+1]
			i++
		}
		nums = append(nums, i+1)
		firsts = append(firsts, first)
		joined = append(joined, all)
	}
	return nums, firsts, joined
}

// environmentLineProblems returns the lines of one file that give a command an environment and are not allowed.
func environmentLineProblems(rel, text string) []string {
	var out []string
	nums, firsts, joined := logicalLines(text)
	for k := range joined {
		trim := strings.TrimSpace(joined[k])
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		// Compose writes a literal dollar as two.
		probs := environmentProblems(strings.ReplaceAll(trim, "$$", "$"))
		if len(probs) == 0 {
			continue
		}
		if _, ok := allowedEnvironmentAssignments[rel][firsts[k]]; ok {
			continue
		}
		sort.Strings(probs)
		out = append(out, rel+":"+itoa(nums[k])+": "+strings.Join(probs, "; ")+" in a line that is not on the list")
	}
	return out
}

func TestNoPasswordIsAnEnvironmentOfALongRunningProcess(t *testing.T) {
	root := repoRoot(t)
	seen := map[string]map[string]bool{}
	for _, dir := range []string{"deploy", "scripts"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if strings.HasSuffix(p, ".example") || strings.HasSuffix(p, ".conf") || strings.HasSuffix(p, ".lua") || strings.HasSuffix(p, ".env") || strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".html") {
				return nil // a template or a file of values is data, not a command; a page is markup, and its class=... and id=... are attributes, not assignments (the claim page)
			}
			// A systemd unit (a .service, .timer or .path) is settings, not a shell line: `Description=Ctrl Z renewal` or `ExecStopPost=/x --recover` would
			// read as an assignment before a command. What the rule is about, an environment for a process, has its own keys in a
			// unit, and none of them may be set in a unit of this tree (a password goes through a credential file, never here).
			if strings.HasSuffix(p, ".service") || strings.HasSuffix(p, ".timer") || strings.HasSuffix(p, ".path") {
				b, rerr := os.ReadFile(p)
				if rerr != nil {
					return rerr
				}
				for n, ln := range strings.Split(string(b), "\n") {
					if unitEnvironmentKey.MatchString(ln) {
						rel, _ := filepath.Rel(root, p)
						t.Errorf("%s:%d: a systemd unit gives its process an environment (%s)", filepath.ToSlash(rel), n+1, strings.TrimSpace(ln))
					}
				}
				return nil
			}
			// A Node script is not shell: its `export` is the ES module keyword (the .d.mts files declare exports in
			// nearly every line) and this lint reads a line as the shell would. What a Node script puts in a child's
			// environment is not judged here.
			if strings.HasSuffix(p, ".mjs") || strings.HasSuffix(p, ".mts") || strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".ts") {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			for _, problem := range environmentLineProblems(rel, string(b)) {
				t.Error(problem)
			}
			for _, ln := range strings.Split(string(b), "\n") {
				if _, ok := allowedEnvironmentAssignments[rel][strings.TrimSpace(ln)]; ok {
					if seen[rel] == nil {
						seen[rel] = map[string]bool{}
					}
					seen[rel][strings.TrimSpace(ln)] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Every other shell file of the tree (round 17 fix gate, admin-r17-24): the two directories above were a guess
	// at where shell lives, and migrations/postgres/bootstrap/*.sh and .githooks/pre-commit were outside it, so a
	// `PGPASSWORD=$pw psql` added to a repair script that runs in the postgres container was never read. A shell
	// file is one that is named .sh or starts with a shell shebang, found by walking the tree.
	skip := map[string]bool{".git": true, "node_modules": true, "docs": true, "apps": true, "packages": true, ".claude": true, ".codegraph": true, "testdata": true}
	shellFiles := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// unreadRel is the one list of the places of the tree that are other people's files (gotree_test.go):
			// the published tree carries the CI overlay .github/ci, whose scripts run on the runner with no
			// password in any environment and which the publish gate judges. Reading it here failed the
			// published tree on the runner (run 44855288724) although the workspace tree passed.
			if skip[d.Name()] || unreadRel(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(rel, "deploy/") || strings.HasPrefix(rel, "scripts/") {
			return nil // judged above
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		first, _, _ := strings.Cut(string(b), "\n")
		if !strings.HasSuffix(p, ".sh") && !(strings.HasPrefix(first, "#!") && (strings.Contains(first, "sh") || strings.Contains(first, "bash"))) {
			return nil
		}
		shellFiles++
		for _, problem := range environmentLineProblems(rel, string(b)) {
			t.Error(problem)
		}
		for _, ln := range strings.Split(string(b), "\n") {
			if _, ok := allowedEnvironmentAssignments[rel][strings.TrimSpace(ln)]; ok {
				if seen[rel] == nil {
					seen[rel] = map[string]bool{}
				}
				seen[rel][strings.TrimSpace(ln)] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if shellFiles < 3 {
		t.Fatalf("only %d shell files were found outside deploy/ and scripts/: the walk no longer sees migrations/postgres/bootstrap and .githooks", shellFiles)
	}
	// A listed line that no file has is an exception someone may bring back without the lint noticing.
	for rel, lines := range allowedEnvironmentAssignments {
		for ln := range lines {
			if !seen[rel][ln] {
				t.Errorf("%s: the allowed line %q is not in the file; remove it from the list", rel, ln)
			}
		}
	}
	// Every line of the list has its reason.
	for rel, lines := range allowedEnvironmentAssignments {
		for ln, why := range lines {
			if strings.TrimSpace(why) == "" {
				t.Errorf("%s: the allowed line %q has no reason", rel, ln)
			}
		}
	}
	// The header states the rule and has to name the exception of every file under deploy/.
	b, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(string(b), "\nname: ctrlz")
	for rel := range allowedEnvironmentAssignments {
		if strings.HasPrefix(rel, "deploy/") && !strings.Contains(header, filepath.Base(rel)) {
			t.Errorf("the Compose header does not name %s, which holds an allowed environment assignment", rel)
		}
	}
}

// TestCredentialAssignmentCheckCanFail plants every shape the rule must refuse, whatever the variable is
// called and whatever it holds, and the shapes that are no environment at all.
func TestCredentialAssignmentCheckCanFail(t *testing.T) {
	allowedLine := `cli() { REDISCLI_AUTH=$pw valkey-cli -h 127.0.0.1 -p "$port" --user "$user" --no-auth-warning "$@"; }`
	for _, tc := range []struct {
		name, file, text string
		bad              bool
	}{
		{"the round 13 start line", "deploy/compose/docker-compose.yml", `REDISCLI_AUTH="$$maint_pw" VALKEYCLI_AUTH="$$maint_pw" MAINT_USER=maint sh /etc/valkey/maintain.sh &`, true},
		{"the same line in its file", "deploy/compose/valkey/maintain.sh", allowedLine, false},
		{"the same line in another file", "scripts/x.sh", allowedLine, true},
		{"a line like it with a flag more", "deploy/compose/valkey/maintain.sh", `cli() { REDISCLI_AUTH=$pw valkey-cli -a x "$@"; }`, true},
		{"export of a password", "scripts/x.sh", `export PGPASSWORD=x`, true},
		// The names round 15 still let through: none of them has one of the five words.
		{"PW", "scripts/x.sh", `PW=$maint_pw valkey-cli ping`, true},
		{"MAINT", "scripts/x.sh", `MAINT=$pw sh x.sh &`, true},
		{"API_KEY", "scripts/x.sh", `API_KEY=$k curl -s http://127.0.0.1/x`, true},
		{"DBCRED", "scripts/x.sh", `DBCRED=$c psql`, true},
		{"KEY from a secret file", "scripts/x.sh", `KEY=$(cat /run/secrets/x) cmd`, true},
		{"a lower case export with a value", "scripts/x.sh", `export pw=$x`, true},
		{"a lower case export by name", "scripts/x.sh", `export pw`, true},
		{"a name that says nothing", "scripts/x.sh", `A=$(cat /run/secrets/x) tool &`, true},
		{"a lower case prefix", "scripts/x.sh", `pw=$x valkey-cli ping`, true},
		{"a harmless looking name", "scripts/x.sh", `PORT=8080 app`, true},
		{"several assignments", "scripts/x.sh", `A=1 B=2 C=3 tool`, true},
		{"after a semicolon", "scripts/x.sh", `cd /tmp; X=1 psql`, true},
		{"after &&", "scripts/x.sh", `true && X=1 psql`, true},
		{"after a pipe", "scripts/x.sh", `echo | X=1 cmd`, true},
		{"after then", "scripts/x.sh", `if true; then X=1 cmd; fi`, true},
		{"in a function body", "scripts/x.sh", `f() { X=1 cmd; }`, true},
		{"inside a command substitution", "scripts/x.sh", `out=$(X=1 cmd arg)`, true},
		{"inside a quoted command substitution", "scripts/x.sh", `echo "$(X=1 cmd arg)"`, true},
		{"inside backticks", "scripts/x.sh", "out=`X=1 cmd`", true},
		{"nested substitutions", "scripts/x.sh", `a=$(b=$(X=1 cmd) other)`, true},
		{"env", "scripts/x.sh", `env X=1 cmd`, true},
		{"env with no assignment", "scripts/x.sh", `env -i cmd`, true},
		{"declare -x", "scripts/x.sh", `declare -x X=1`, true},
		{"typeset -x", "scripts/x.sh", `typeset -ix X=1`, true},
		{"docker run -e", "scripts/x.sh", `docker run --rm -e PW=$x img`, true},
		{"docker run --env", "scripts/x.sh", `docker run --env PW=$x img`, true},
		{"docker run --env=", "scripts/x.sh", `docker run --env=PW=$x img`, true},
		{"a quoted value with spaces", "scripts/x.sh", `X="a b c" cmd`, true},
		{"a line continuation does not hide the command", "scripts/x.sh", "X=1 \\\ncmd", true},
		// Not an environment.
		{"a comment", "scripts/x.sh", `# REDISCLI_AUTH=x valkey-cli`, false},
		{"a plain variable", "scripts/x.sh", `pw=$(cat f)`, false},
		{"several plain variables", "scripts/x.sh", `a=1 b=2 c=3`, false},
		{"a substitution result", "scripts/x.sh", `r=$(cli ping 2>&1)`, false},
		{"an assignment in a case arm", "scripts/x.sh", `*[!0-9]*) ok=0; bad="$bad x" ;;`, false},
		// An assignment in front of another word is an environment whoever the wrapper is, so the one position
		// that looks like data (`echo FOO=bar baz`) is judged too: it is `command FOO=bar baz` by another name.
		{"an assignment in front of an argument of echo", "scripts/x.sh", `echo FOO=bar baz`, true},
		{"an assignment that ends the command is data", "scripts/x.sh", `echo FOO=bar`, false},
		// Round 16, admin-r16-16: the shapes the first rebuild still let through.
		{"-e with a quoted assignment", "scripts/x.sh", `docker run -e "PW=x" img`, true},
		{"-e with a single quoted assignment", "scripts/x.sh", `docker run -e 'PW=x' img`, true},
		{"-e with the assignment attached", "scripts/x.sh", `docker run -ePW=x img`, true},
		{"-e that passes a host variable by name", "scripts/x.sh", `docker run -e PW img`, true},
		{"-e attached that passes a host variable", "scripts/x.sh", `docker run -ePW img`, true},
		{"--env-file", "scripts/x.sh", `docker run --env-file /run/secrets/x img`, true},
		{"--env-file with an equals sign", "scripts/x.sh", `docker run --env-file=/x img`, true},
		{"--env with a quoted assignment", "scripts/x.sh", `docker run --env "PW=x" img`, true},
		{"podman -e", "scripts/x.sh", `podman run -e PW=x img`, true},
		{"a runtime by its path", "scripts/x.sh", `/usr/bin/docker run -e PW=x img`, true},
		{"sh -c with an assignment", "scripts/x.sh", `sh -c 'PW=$x valkey-cli ping'`, true},
		{"bash -c in double quotes", "scripts/x.sh", `bash -c "PW=$x cmd"`, true},
		{"bash -ec", "scripts/x.sh", `bash -ec 'PW=x cmd'`, true},
		{"sh -c inside a container command", "scripts/x.sh", `docker run --rm img sh -c 'PW=x valkey-cli ping'`, true},
		{"sh -c with a nested export", "scripts/x.sh", `sh -c 'export PW=x; cmd'`, true},
		{"sh -c with a nested sh -c", "scripts/x.sh", `sh -c "sh -c 'PW=x cmd'"`, true},
		{"eval of a literal", "scripts/x.sh", `eval "PW=x cmd"`, true},
		{"a wrapper before env", "scripts/x.sh", `nohup env PW=x cmd &`, true},
		{"env after a wrapper with no assignment", "scripts/x.sh", `nohup env -i cmd &`, true},
		{"command with an assignment", "scripts/x.sh", `command PW=1 cmd`, true},
		{"sudo with an assignment", "scripts/x.sh", `sudo PW=x cmd`, true},
		{"xargs with an assignment", "scripts/x.sh", `xargs PW=x cmd`, true},
		{"sudo -E", "scripts/x.sh", `sudo -E cmd`, true},
		{"sudo --preserve-env", "scripts/x.sh", `sudo --preserve-env=PW cmd`, true},
		{"set -a", "scripts/x.sh", `set -a`, true},
		{"set -ea", "scripts/x.sh", `set -ea`, true},
		{"set -o allexport", "scripts/x.sh", `set -o allexport`, true},
		{"declare -x in a function", "scripts/x.sh", `f() { declare -x X=1; }`, true},
		{"typeset -x", "scripts/x.sh", `typeset -x X=1`, true},
		// Round 17, admin-r17-9: the shapes the round 16 rebuild still let through.
		{"a runtime reached through a variable", "scripts/x.sh", `"$docker" run -d -e VALKEY_PASSWORD="$(cat secrets/valkey_password_admin)" img`, true},
		{"a runtime reached through a variable, name only", "scripts/x.sh", `$engine run -e PW img`, true},
		{"a runtime nobody listed", "scripts/x.sh", `buildah run -e PW=x ctr cmd`, true},
		{"a runtime behind a wrapper", "scripts/x.sh", `nohup docker run -e PW=x img &`, true},
		{"-e after an assignment prefix of the command", "scripts/x.sh", `DOCKER_HOST=x docker run -e PW=x img`, true},
		{"command -p with an assignment", "scripts/x.sh", `command -p CTRLZ_PW=$pw ctrlz serve`, true},
		{"env -i with an assignment", "scripts/x.sh", `env -i PW=x cmd`, true},
		{"local -x", "scripts/x.sh", `f() { local -x PW=$x; long_running & }`, true},
		{"readonly -x", "scripts/x.sh", `readonly -x PW=$x`, true},
		{"test -e is a file check", "scripts/x.sh", `test -e /tmp/x`, false},
		{"[ -e is a file check", "scripts/x.sh", `if [ -e /tmp/x ]; then echo a; fi`, false},
		{"sed -e is a script", "scripts/x.sh", `sed -e s/a/b/ f`, false},
		{"echo -e is an escape switch", "scripts/x.sh", `echo -e "a\nb"`, false},
		{"sh -e is the shell flag", "scripts/x.sh", `sh -e script.sh`, false},
		{"a backtick substitution", "scripts/x.sh", "out=`PW=x cmd`", true},
		// What the shapes above must not catch.
		{"go env", "scripts/x.sh", `gobin=$(go env GOPATH)/bin`, false},
		{"sh -c with no assignment", "scripts/x.sh", `sh -c 'echo hi'`, false},
		{"sh -ec with no assignment", "scripts/x.sh", `sh -ec 'cd /tmp'`, false},
		{"set -eu", "scripts/x.sh", `set -eu`, false},
		{"grep -E", "scripts/x.sh", `grep -E 'a|b' f`, false},
		{"sudo without -E", "scripts/x.sh", `sudo cmd`, false},
		{"a flag whose value is an assignment", "scripts/x.sh", `awk -v n=1 'prog' f`, false},
		{"a build argument", "scripts/x.sh", `docker build --build-arg X=1 .`, false},
		{"set -o pipefail", "scripts/x.sh", `set -o pipefail`, false},
		{"docker with no environment flag", "scripts/x.sh", `docker run --rm -v a:b img`, false},
		{"a flag with an equals sign", "scripts/x.sh", `cmd --password=x --user=y`, false},
		{"a variable with a default", "scripts/x.sh", `x=${Y:-z}`, false},
		{"grep -e of a word", "scripts/x.sh", `grep -e foo bar`, false},
		{"a Compose line", "deploy/compose/docker-compose.yml", `      CTRLZ_DB_HOST: postgres`, false},
		{"a quoted assignment is no assignment", "scripts/x.sh", `echo "X=1 cmd"`, false},
	} {
		got := environmentLineProblems(tc.file, tc.text)
		if (len(got) > 0) != tc.bad {
			t.Errorf("%s: problems %q, want a problem: %v", tc.name, got, tc.bad)
		}
	}
}
