package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The verbs of host-adopt.sh that `prepare` runs change the host, but never the panel that serves users: they add an image and a tag,
// and they make, fill and remove a scratch database of their own (p7-panel-convert 5.1, 5.2). docker is a stub with a little state; what
// a real one does with these calls is asked by the adopt-* checks of scripts/adoptlab/old-layout.sh.
//
// Mutations: a `stop`, `rm` or `exec` of a panel container that is not a dump, a scratch with a network or a published port, a docker
// call without a limit, a password as an argument, a row in the output of a failed migration or in a log of Docker, or a removal that
// stops at the first thing docker refuses, fails here.
func TestHostAdoptScriptPrepareVerbs(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	// The long name: the script refuses the `~` of a short one.
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, state := filepath.Join(work, "bin"), filepath.Join(work, "state")
	rel := filepath.ToSlash(filepath.Join(work, "release"))
	base := filepath.Join(work, "ctrlz-adopt-scratch")
	posix := filepath.ToSlash(base)
	if runtime.GOOS == "windows" {
		posix = "/" + strings.ToLower(posix[:1]) + posix[2:]
	}
	write := func(p, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"deploy/compose/seccomp.json", "migrations/postgres/bootstrap/repair.sh", "deploy/compose/postgres/initdb/10-bootstrap.sh",
		"images/panel.tar"} {
		write(filepath.Join(work, "release", filepath.FromSlash(f)), "x\n", 0o644)
	}
	for _, f := range []string{"containers", "volumes"} {
		write(filepath.Join(state, f), "", 0o644)
	}
	s := "'" + filepath.ToSlash(state) + "'"
	// A record is one write, ended by RS, its fields by US: the ends of a pipe run at once. The first field says whether `timeout` was
	// around the call.
	write(filepath.Join(bin, "docker"), `#!/bin/sh
rec=$(printf '%s\037' "${UNDER_TIMEOUT:-0}" "$@")
printf '%s\036' "$rec" >> `+s+`/calls
[ ! -e `+s+`/down ] || exit 1
drop() { grep -vx -e "$2" -e "${3:-$2}" `+s+`/"$1" > `+s+`/tmp || true; mv `+s+`/tmp `+s+`/"$1"; }
case "$1 $*" in
  "images "*) echo sha256:0123 ;;
  "load "* | "tag "*) ;;
  "ps ps -a --format"*) cat `+s+`/containers ;;
  "ps "*service=postgres*) echo live1 ;;
  "ps "*) echo c1; echo c2 ;;
  "volume volume ls"*) cat `+s+`/volumes ;;
  "volume volume rm"*) drop volumes "$4" ;;
  "rm rm -fv"*) drop containers "$3" "$4" ;;
  "rm rm -f"*) drop containers "$3" ;;
  "inspect "*) echo 'api|sha256:aaaa'; echo 'hub|sha256:bbbb' ;;
  "run run -d"*) echo ctrlz-adopt-scratch >> `+s+`/containers; echo ctrlz-adopt-scratch >> `+s+`/volumes; echo id ;;
  "run "*) if [ -e `+s+`/badmigration ]; then echo '0107_dedupe.sql failed: Key (email)=(a row of a tenant) exists' >&2
      echo 'set D82_ACK_TENANTS to 00000000-0000-7000-8000-0000000a0001 and 00000000-0000-7000-8000-0000000b0001' >&2; exit 1; fi ;;
  "exec "*"cat /proc/1/comm") echo postgres ;;
  "exec "*"live1 pg_dumpall"*) echo 'CREATE ROLE postgres;'; echo 'CREATE ROLE ctrlz_tenant;' ;;
  "exec "*"live1 pg_dump "*) echo DUMP ;;
  "exec exec -i"*"psql"*) cat > `+s+`/roles-in ;;
  "exec exec -i"*"pg_restore"*) cat > `+s+`/database-in ;;
esac
`, 0o755)
	write(filepath.Join(bin, "timeout"), "#!/bin/sh\nshift\nUNDER_TIMEOUT=1 exec \"$@\"\n", 0o755)
	// The socket directory is handed to the database's user, which only root can do.
	write(filepath.Join(bin, "chown"), "#!/bin/sh\n", 0o755)
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "adoptscript", "host-adopt.sh"))
	run := func(stdin string, args ...string) (int, string) {
		t.Helper()
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CTRLZ_ADOPT_SCRATCH="+posix)
		cmd.Stdin = strings.NewReader(stdin)
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return string(b)
	}
	var all [][]string
	recorded := func() [][]string {
		t.Helper()
		p := filepath.Join(state, "calls")
		var out [][]string
		for _, c := range strings.Split(read(p), "\x1e") {
			if c != "" {
				out = append(out, strings.Split(strings.TrimSuffix(c, "\x1f"), "\x1f"))
			}
		}
		_ = os.Remove(p)
		all = append(all, out...)
		return out
	}
	ok := func(stdin string, args ...string) string {
		t.Helper()
		code, out := run(stdin, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d, %q", args, code, out)
		}
		return out
	}

	if out := ok("", "image-id", "ctrlz/panel:26.12.1"); strings.TrimSpace(out) != "sha256:0123" {
		t.Errorf("image-id: %q", out)
	}
	ok("", "load", rel+"/images/panel.tar")
	if out := ok("", "keep-images"); out != "api|sha256:aaaa\nhub|sha256:bbbb\n" {
		t.Errorf("keep-images: %q", out)
	}
	tags := 0
	for _, c := range recorded() {
		if c[1] == "tag" && len(c) == 4 && regexp.MustCompile(`^ctrlz/(api|hub):pre-adopt$`).MatchString(c[3]) {
			tags++
		}
	}
	if tags != 2 {
		t.Errorf("%d images were tagged", tags)
	}

	ok("", "scratch-make")
	passwords := map[string]bool{}
	secrets, err := os.ReadDir(filepath.Join(base, "secrets"))
	if err != nil || len(secrets) != 9 {
		t.Fatalf("%d secrets, %v", len(secrets), err)
	}
	for _, e := range secrets {
		pw := read(filepath.Join(base, "secrets", e.Name()))
		if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(pw) {
			t.Errorf("%s: not a random password of 48 characters", e.Name())
		}
		passwords[pw] = true
	}
	if len(passwords) != 9 {
		t.Errorf("%d different passwords", len(passwords))
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{base: 0o700, filepath.Join(base, "secrets", "pg_superuser_password"): 0o444,
			filepath.Join(base, "migrate", "pg_migrator_password"): 0o444} {
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s: %v, %v", p, fi.Mode(), err)
			}
		}
	}
	if code, _ := run("", "scratch-make"); code == 0 {
		t.Error("a second scratch was made over the first")
	}

	ok("CTRLZ_DB_NAME=ctrlz\nCTRLZ_PG_CONN_TENANT=31\nCTRLZ_PG_WORK_MEM=$(reboot)\nPOSTGRES_HOST_AUTH_METHOD=trust\nD82_ACK_TENANTS=ab,cd\n", "scratch-env")
	pgEnv, migrateEnv := read(filepath.Join(base, "pg.env")), read(filepath.Join(base, "migrate.env"))
	want := "CTRLZ_DB_NAME=ctrlz\nCTRLZ_PG_CONN_TENANT=31\nPOSTGRES_USER=postgres\nPOSTGRES_DB=postgres\nPOSTGRES_PASSWORD_FILE=/run/secrets/pg_superuser_password\n"
	if pgEnv != want {
		t.Errorf("pg.env:\n%s", pgEnv)
	}
	if !strings.Contains(migrateEnv, "\nCTRLZ_D82_ACK_TENANTS=ab,cd\n") || !strings.Contains(migrateEnv, "CTRLZ_DB_HOST=/var/run/postgresql\n") {
		t.Errorf("migrate.env:\n%s", migrateEnv)
	}

	for _, bad := range [][]string{{"scratch-db", "clean", "--privileged", rel}, {"scratch-db", "other", "ctrlz/postgres:1", rel},
		{"scratch-db", "clean", "ctrlz/postgres:1", "release"}, {"scratch-db", "clean", "ctrlz/postgres:1", rel + "/images"},
		{"load", rel + "/deploy/compose/seccomp.json"}, {"image-id", "-a"}} {
		if code, out := run("", bad...); code == 0 {
			t.Errorf("%v: exit 0, %q", bad, out)
		}
	}
	if got := recorded(); len(got) != 0 {
		t.Errorf("a refused verb ran %q", got)
	}

	// The clean database runs the release's first-start hook; the copy is a bare server.
	for kind, hook := range map[string]bool{"clean": true, "copy": false} {
		ok("", "scratch-db", kind, "ctrlz/postgres:26.12.1", rel)
		started := false
		for _, c := range recorded() {
			if len(c) < 3 || c[1] != "run" {
				continue
			}
			started = true
			line := " " + strings.Join(c[1:], " ") + " "
			// The server keeps the rows and statements of an error out of its own log too, as the release's configuration does.
			for _, need := range []string{" --network none ", " --name ctrlz-adopt-scratch ", " --memory 512m ", " --pull never ", " --cap-drop ALL ",
				" -c log_min_error_statement=panic ", " -c log_error_verbosity=terse "} {
				if !strings.Contains(line, need) {
					t.Errorf("%s: the scratch runs without%s", kind, need)
				}
			}
			if strings.Contains(line, "docker-entrypoint-initdb.d") != hook {
				t.Errorf("%s: the first-start hook: %v", kind, !hook)
			}
		}
		if !started {
			t.Errorf("%s: nothing started", kind)
		}
	}
	ok("", "scratch-load")
	if got := read(filepath.Join(state, "roles-in")); got != "CREATE ROLE ctrlz_tenant;\n" {
		t.Errorf("the roles restored: %q", got)
	}
	if got := read(filepath.Join(state, "database-in")); got != "DUMP\n" {
		t.Errorf("the database restored: %q", got)
	}
	if _, err := os.Stat(filepath.Join(base, "status")); err == nil {
		t.Error("the status file of a pipe stayed")
	}
	for _, v := range []string{"scratch-counts", "scratch-repair", "scratch-dump", "scratch-roles"} {
		ok("", v)
	}
	ok("", "scratch-migrate", "ctrlz/panel:26.12.1", rel)
	write(filepath.Join(state, "badmigration"), "", 0o644)
	code, out := run("", "scratch-migrate", "ctrlz/panel:26.12.1", rel)
	for _, need := range []string{"failed-migration 0107_dedupe.sql\n", "d82-tenant 00000000-0000-7000-8000-0000000a0001\n",
		"d82-tenant 00000000-0000-7000-8000-0000000b0001\n"} {
		if !strings.Contains(out, need) {
			t.Errorf("a failed migration: no %q in %q", need, out)
		}
	}
	if code == 0 || strings.Contains(out, "a row of a tenant") {
		t.Errorf("a failed migration: exit %d, %q", code, out)
	}
	ok("", "scratch-db-remove")
	if read(filepath.Join(state, "containers")) != "" || read(filepath.Join(state, "volumes")) != "" {
		t.Error("the database stayed")
	}
	if _, err := os.Stat(base); err != nil {
		t.Error("scratch-db-remove took the directory too")
	}

	ok("", "scratch-db", "copy", "ctrlz/postgres:26.12.1", rel)
	// docker does not answer: the passwords still leave the host, and the exit says that not all of it is gone.
	write(filepath.Join(state, "down"), "", 0o644)
	if code, out := run("", "scratch-remove"); code == 0 {
		t.Errorf("scratch-remove with a silent docker: exit 0, %q", out)
	}
	if _, err := os.Stat(base); err == nil {
		t.Error("the directory stayed while docker did not answer")
	}
	if err := os.Remove(filepath.Join(state, "down")); err != nil {
		t.Fatal(err)
	}
	ok("", "scratch-remove")
	if read(filepath.Join(state, "containers")) != "" || read(filepath.Join(state, "volumes")) != "" {
		t.Error("scratch-remove left the database")
	}
	ok("", "scratch-remove")
	recorded()

	ours := []string{"ctrlz-adopt-scratch", "ctrlz-adopt-scratch-migrate"}
	for _, c := range all {
		line := strings.Join(c[1:], " ")
		if c[0] != "1" {
			t.Errorf("a docker call without a limit: %s", line)
		}
		allowed := false
		switch c[1] {
		case "ps", "inspect", "images", "load", "tag":
			allowed = true
		case "volume":
			allowed = c[2] == "ls" || (c[2] == "rm" && slices.Equal(c[3:], []string{"-f", "ctrlz-adopt-scratch"}))
		case "rm":
			allowed = len(c) > 3 && !slices.ContainsFunc(c[3:], func(n string) bool { return !slices.Contains(ours, n) })
		case "run":
			i := slices.Index(c, "--name")
			// What runs over the copy writes no log of Docker's: an error of a restore or a migration can quote a row.
			allowed = i > 0 && slices.Contains(ours, c[i+1]) && strings.Contains(line, "--network none") && strings.Contains(line, "--log-driver none") &&
				!slices.ContainsFunc(c, func(a string) bool { return a == "-p" || strings.HasPrefix(a, "--publish") })
		case "exec":
			// Into the panel's own database only to read it out.
			allowed = slices.Contains(c, "ctrlz-adopt-scratch") ||
				regexp.MustCompile(`^exec -u postgres live1 (pg_dumpall --globals-only --no-role-passwords|pg_dump -Fc -d ctrlz)$`).MatchString(line)
		}
		if !allowed {
			t.Errorf("not a call `prepare` may make: %s", line)
		}
		for pw := range passwords {
			if strings.Contains(line, pw) {
				t.Errorf("a password is an argument of docker %s", c[1])
			}
		}
	}
	if len(all) < 30 {
		t.Errorf("only %d calls were seen", len(all))
	}
}
