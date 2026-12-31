package lint_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every verb of host-backup.sh, run under sh against a stub docker: docker is reached with the calls of the design, standard input
// arrives where a statement is read from it, and the code of the last call is the code of the verb. The Go tests of the backup and the
// restore use a fake Runner that only records the arguments of `sh`, so this is where the text of the script is run. Four of its verbs
// ended with 127 before docker was called (`exec` of a shell function), and every backup, upgrade and rollback was refused by it.
//
// Mutations: `exec compose ...` in a verb, a verb that drops `-T` or the standard input, and a verb that hides the code of its call, each
// fails a case; a new verb with no case fails the list.
func TestHostBackupScriptVerbsReachDocker(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	src := slurp(t, filepath.Join(repoRoot(t), "scripts", "host-backup.sh"))
	bin, work := t.TempDir(), t.TempDir()
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls, stdin := filepath.Join(work, "calls"), filepath.Join(work, "stdin")
	// The calls go to a file: several verbs send what docker prints to /dev/null.
	stub := "#!/bin/sh\necho \"$*\" >> \"$STUB_CALLS\"\ncat >> \"$STUB_STDIN\"\n" +
		"case \"$*\" in *'ps --services --status running') printf 'api\\npostgres\\nworker\\n' ;; inspect*) echo 'running 0' ;; esac\n" +
		"exit ${STUB_RC:-0}\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	// scratch-dump writes only below /var/lib/ctrlz-ops, which a test cannot make, so it runs from a copy of the script whose stage
	// files are below the copy's own compose directory. Nothing else of the copy differs, and only this verb uses it.
	const stage = "/var/lib/ctrlz-ops/tenant-stage-"
	if !strings.Contains(src, stage) {
		t.Fatalf("the script no longer names %s", stage)
	}
	copied := filepath.Join(work, "copy")
	for _, d := range []string{filepath.Join(copied, "scripts"), filepath.Join(copied, "deploy", "compose", "stage")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dumpScript := filepath.Join(copied, "scripts", "host-backup.sh")
	if err := os.WriteFile(dumpScript, []byte(strings.ReplaceAll(src, stage, "stage/tenant-stage-")), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-backup.sh"))

	base := "compose -f docker-compose.yml -f release.yml --env-file " + filepath.ToSlash(envFile)
	pg := base + " exec -T postgres gosu postgres "
	const statement = "SELECT 1;"
	type verbCase struct {
		args []string
		// want is one substring per call of docker, in order; there is no other call.
		want []string
		// stdin is what docker must read on its standard input, if anything.
		stdin string
		// code says that the last call of docker is the verb's answer, so its failure is the verb's.
		code bool
	}
	cases := []verbCase{
		{[]string{"psql"}, []string{pg + "psql -U postgres -d ctrlz --no-psqlrc -X -At -F | -v ON_ERROR_STOP=1 -f -"}, statement, true},
		{[]string{"basebackup", "b1"}, []string{pg + "pg_basebackup -U postgres -D /backup-staging/b1 -F t -X stream --manifest-checksums=SHA256 -c fast"}, "", true},
		{[]string{"verifybackup", "b1"}, []string{pg + "pg_verifybackup -F tar -n /backup-staging/b1"}, "", true},
		{[]string{"chclient", "backup"}, []string{base + " exec -T clickhouse sh /ctrlz-clickhouse/client.sh backup"}, statement, true},
		{[]string{"chclient", "migrator"}, []string{base + " exec -T clickhouse sh /ctrlz-clickhouse/client.sh migrator"}, statement, true},
		{[]string{"recover-start", "some-image", "/srv/data", "/srv/feed"}, []string{"run -d --pull never --name ctrlz-restore "}, "", true},
		{[]string{"recover-state"}, []string{"inspect --format {{.State.Status}} {{.State.ExitCode}} ctrlz-restore"}, "", false},
		{[]string{"recover-promoted"}, []string{"exec ctrlz-restore psql -U postgres -d postgres "}, "", false},
		{[]string{"recover-stop"}, []string{"rm -f ctrlz-restore"}, "", false},
		{[]string{"scratch-start", "some-image", "/srv/data"}, []string{"rm -f ctrlz-scratch", "run -d --pull never --name ctrlz-scratch ", "exec ctrlz-scratch pg_isready "}, "", false},
		{[]string{"scratch-psql"}, []string{"exec -i ctrlz-scratch psql -U postgres -d ctrlz "}, statement, true},
		{[]string{"scratch-dump", "stage/tenant-stage-1.sql"}, []string{"exec ctrlz-scratch pg_dump -U postgres -d ctrlz --no-owner --no-privileges --no-comments -n tenant_extract"}, "", true},
		{[]string{"scratch-stop", "ctrlz-rehearsal"}, []string{"rm -f ctrlz-rehearsal"}, "", false},
		{[]string{"scratch-amcheck"}, []string{"exec ctrlz-scratch pg_amcheck -U postgres -d ctrlz "}, "", true},
		{[]string{"pg-image"}, []string{base + " config --images postgres"}, "", false},
		{[]string{"svc-stop"}, []string{base + " ps --services --status running", base + " stop api worker"}, "", false},
		{[]string{"pg-stop"}, []string{base + " stop -t 120 postgres"}, "", true},
		{[]string{"pg-up"}, []string{base + " up -d --no-deps --wait --wait-timeout 300 postgres"}, "", true},
		{[]string{"set-passwords"}, []string{pg + "psql -U postgres -d postgres --no-psqlrc -X -q -v ON_ERROR_STOP=1 -f -"}, "ALTER ROLE ctrlz_tenant PASSWORD :'pw_tenant';", true},
		{[]string{"bootstrap-repair"}, []string{pg + "sh /ctrlz-bootstrap/repair.sh"}, "", true},
		{[]string{"migrate"}, []string{base + " run --rm migrate"}, "", true},
		{[]string{"ch-up"}, []string{base + " up -d --no-deps --wait --wait-timeout 300 clickhouse"}, "", true},
		{[]string{"migrate-analytics"}, []string{base + " run --rm --no-deps migrate-analytics"}, "", true},
	}

	// The two verbs of the WAL feed call no docker: they mount and unmount on the host, which a test must not. The two of the pull
	// account make and read a system account: TestThePullAccountNeverTakesANumberOfTheStack runs them against stand-ins of the account tools, and
	// internal/hostcli's TestTheOffSitePullRunsOnARealHost on the real host of the CI runner.
	covered := map[string]bool{"feed-create": true, "feed-remove": true, "pull-account": true, "pull-gid": true}
	for _, c := range cases {
		covered[c.args[0]] = true
	}
	verbs := regexp.MustCompile(`(?m)^  ([a-z][a-z-]*)\)\r?$`).FindAllStringSubmatch(src, -1)
	if len(verbs) != len(covered) {
		t.Errorf("the script has %d verbs and the cases know %d", len(verbs), len(covered))
	}
	for _, v := range verbs {
		if !covered[v[1]] {
			t.Errorf("the verb %s has no case here", v[1])
		}
	}

	run := func(c verbCase, rc string) (int, string, []string, string) {
		for _, f := range []string{calls, stdin} {
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := script
		if c.args[0] == "scratch-dump" {
			file = filepath.ToSlash(dumpScript)
		}
		cmd := exec.Command(sh, append([]string{file}, c.args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile),
			"STUB_CALLS="+filepath.ToSlash(calls), "STUB_STDIN="+filepath.ToSlash(stdin), "STUB_RC="+rc)
		cmd.Stdin = strings.NewReader(statement + "\n")
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		var got []string
		if logged := strings.TrimSpace(strings.ReplaceAll(slurp(t, calls), "\r\n", "\n")); logged != "" {
			got = strings.Split(logged, "\n")
		}
		return code, string(b), got, slurp(t, stdin)
	}
	for _, c := range cases {
		code, out, got, in := run(c, "0")
		if code != 0 || len(got) != len(c.want) {
			t.Errorf("%v: exit %d, output %q, calls %q, want %q", c.args, code, out, got, c.want)
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%v: call %d is %q, want %q", c.args, i+1, got[i], w)
			}
		}
		if c.stdin != "" && !strings.Contains(in, c.stdin) {
			t.Errorf("%v: docker read %q on its standard input, want %q", c.args, in, c.stdin)
		}
		if c.code {
			if code, out, _, _ := run(c, "3"); code != 3 {
				t.Errorf("%v: a docker that ends with 3 gives exit %d, %q", c.args, code, out)
			}
		}
	}
}

// shellFunctionRe finds the name of a function that a shell script defines.
var shellFunctionRe = regexp.MustCompile(`(?m)^[ \t]*(?:function[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(\)`)

// programOfPathRe finds a word that starts another command by looking for a program on the PATH, where the command begins: at the start
// of a line, after a separator, a bracket or a keyword, and after any assignments. The second group is the command it is given.
var programOfPathRe = regexp.MustCompile(`(?:^|[;&|({)]|\b(?:then|do|else)\b)[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^ \t;]*)[ \t]+)*` +
	`(?:exec|nohup|setsid|nice|env|xargs|timeout[ \t]+[^ \t]+)(?:[ \t]+(?:-[^ \t]+|[A-Za-z_][A-Za-z0-9_]*=[^ \t]*))*[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)

// execOfFunctions returns the lines of a shell script that give one of its own functions to a word that runs only programs.
func execOfFunctions(src string) []string {
	own := map[string]bool{}
	for _, m := range shellFunctionRe.FindAllStringSubmatch(src, -1) {
		own[m[1]] = true
	}
	var found []string
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range programOfPathRe.FindAllStringSubmatch(line, -1) {
			if own[m[1]] {
				found = append(found, strings.TrimSpace(line))
				break
			}
		}
	}
	return found
}

// `exec NAME`, like nohup, env or timeout before a name, looks for a program and never for a function of the script: the shell ends with
// 127 at that line. Every shell file of the tree is read, found by its name or its shebang.
func TestNoShellScriptExecsItsOwnFunction(t *testing.T) {
	root := repoRoot(t)
	skip := map[string]bool{".git": true, "node_modules": true, "docs": true, "apps": true, "packages": true, ".claude": true, ".codegraph": true, "testdata": true}
	read := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skip[d.Name()] || unreadRel(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		first, _, _ := strings.Cut(string(b), "\n")
		if !strings.HasSuffix(p, ".sh") && !(strings.HasPrefix(first, "#!") && strings.Contains(first, "sh")) {
			return nil
		}
		read[rel] = true
		for _, l := range execOfFunctions(string(b)) {
			t.Errorf("%s gives a function of its own to a word that runs only programs: %s", rel, l)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"scripts/host-backup.sh", "scripts/host-compose.sh", "internal/hostops/upgradescript/host-upgrade.sh", "deploy/host/ctrlz-acme-renew"} {
		if !read[f] {
			t.Errorf("%s was not read", f)
		}
	}
}

func TestExecOfAFunctionLintCanFail(t *testing.T) {
	const def = "compose() { docker compose \"$@\"; }\n"
	for _, bad := range []string{
		`exec compose exec -T postgres psql`,
		`  psql) exec compose exec -T postgres psql ;;`,
		`[ -n "$x" ] && exec compose stop`,
		`X="a b" exec compose ps`,
		`if true; then exec compose ps; fi`,
		`timeout 10 compose ps -q admin`,
		`nohup compose up &`,
		`env -i A=1 compose ps`,
	} {
		if got := execOfFunctions(def + bad + "\n"); len(got) != 1 {
			t.Errorf("%q is not found: %q", bad, got)
		}
	}
	for _, good := range []string{
		`compose exec -T postgres psql`,
		`exec docker compose exec -T api ctrlz`,
		`become() { exec docker compose "$@"; }`,
		`become exec -T postgres psql`,
		`# exec compose ps`,
		`exec composer`,
		`command compose ps`,
	} {
		if got := execOfFunctions(def + good + "\n"); len(got) != 0 {
			t.Errorf("%q is taken for an exec of a function: %q", good, got)
		}
	}
}
