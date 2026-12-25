package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The verbs of host-adopt.sh that the window runs are the only ones that stop the panel that serves users and move its data
// (p7-panel-convert 6.3, 10). docker is a stub with the containers of the old stack and their states; what a real one does with these
// calls is asked by the adopt-* checks of scripts/adoptlab/old-layout.sh.
//
// Mutations: stopping a data store before the counts, taking a writer that did not stop for stopped, removing containers when
// PostgreSQL did not end cleanly, setting aside a volume under a container or one that both sides share, reading the database for
// writing, a docker call without a limit, or the request lines of the web side in the journal, fails here.
func TestHostAdoptScriptWindowVerbs(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, state := filepath.Join(work, "bin"), filepath.Join(work, "state")
	write := func(p, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return string(b)
	}
	stack := func() {
		var b strings.Builder
		for _, s := range []string{"postgres", "clickhouse", "valkey-api", "valkey-admin", "api", "admin", "hub", "worker", "web-panel",
			"web-admin", "caddy", "migrate-analytics"} {
			b.WriteString("c-" + s + " " + s + " False running\n")
		}
		b.WriteString("c-oneoff migrate True running\n")
		write(filepath.Join(state, "containers"), b.String(), 0o644)
	}
	vol := func(name string) string { return filepath.Join(state, "vol", name) }
	s := "'" + filepath.ToSlash(state) + "'"
	// A record is one write, ended by RS, its fields by US. The first field says whether `timeout` was around the call.
	write(filepath.Join(bin, "docker"), `#!/bin/sh
rec=$(printf '%s\037' "${UNDER_TIMEOUT:-0}" "$@")
printf '%s\036' "$rec" >> `+s+`/calls
st=`+s+`
list() {
  svc= one= all=0
  for a in "$@"; do
    case "$a" in
      label=com.docker.compose.service=*) svc=${a#label=com.docker.compose.service=} ;;
      label=com.docker.compose.oneoff=*) one=${a#label=com.docker.compose.oneoff=} ;;
      -a | -aq) all=1 ;;
    esac
  done
  while read -r id s o run; do
    [ -z "$svc" ] || [ "$s" = "$svc" ] || continue
    [ -z "$one" ] || [ "$o" = "$one" ] || continue
    [ "$all" = 1 ] || [ "$run" = running ] || continue
    echo "$id"
  done < $st/containers
}
rewrite() { # rewrite ID STATE|gone
  : > $st/tmp
  while read -r id s o run; do
    [ "$id" = "$1" ] || { echo "$id $s $o $run" >> $st/tmp; continue; }
    [ "$2" = gone ] || echo "$id $s $o $2" >> $st/tmp
  done < $st/containers
  mv $st/tmp $st/containers
}
case "$1" in
  ps) list "$@" ;;
  stop) shift 3; for id in "$@"; do grep -qx "$id" $st/stubborn 2>/dev/null || rewrite "$id" exited; done ;;
  rm) shift 2; for id in "$@"; do rewrite "$id" gone; done ;;
  network) [ "$2" != ls ] || echo net1 ;;
  volume)
    if [ "$2" = ls ]; then
      for d in "$st"/vol/*; do [ ! -d "$d" ] || echo "ctrlz_${d##*/}"; done
      exit 0
    fi
    for a in "$@"; do name=${a#ctrlz_}; done; [ -d "$st/vol/$name" ] || exit 1; echo "$st/vol/$name" ;;
  inspect)
    case "$3" in
      *ExitCode*State*|*State.Status*) cat $st/health-"$4" 2>/dev/null || echo 'running healthy 0' ;;
      *ExitCode*) cat $st/exit 2>/dev/null || echo 0 ;;
    esac ;;
  logs) echo "lines of $4" ;;
  run) cat $st/controldata ;;
  exec)
    case "$*" in
      *webauthn_credentials*) echo '1|2|3|4|5|6|7|8' ;;
      *entry_hash*) echo '7|abab' ;;
      *schema_compat*) echo '139|140' ;;
      *ctrlz.leases*) echo 1 ;;
      *"pg_dump --schema-only"*) echo DUMP ;;
      *"pg_dumpall --roles-only"*) echo ROLES ;;
      *"keys status"*) echo 'domain admin_totp: 1' ;;
      *audit-verify*) cat > $st/head ;;
    esac ;;
esac
`, 0o755)
	write(filepath.Join(bin, "timeout"), "#!/bin/sh\n[ \"$1\" != -s ] || shift 2\nshift\nUNDER_TIMEOUT=1 exec \"$@\"\n", 0o755)
	write(filepath.Join(bin, "systemd-analyze"), "#!/bin/sh\ncat "+s+"/analyze 2>/dev/null\nexit 0\n", 0o755)
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "adoptscript", "host-adopt.sh"))
	run := func(stdin string, args ...string) (int, string) {
		t.Helper()
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		cmd.Stdin = strings.NewReader(stdin)
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	ok := func(stdin string, args ...string) string {
		t.Helper()
		code, out := run(stdin, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d, %q", args, code, out)
		}
		return out
	}
	fails := func(args ...string) {
		t.Helper()
		if code, out := run("", args...); code == 0 {
			t.Errorf("%v: exit 0, %q", args, out)
		}
	}
	calls := func() [][]string {
		t.Helper()
		p := filepath.Join(state, "calls")
		var out [][]string
		for _, c := range strings.Split(read(p), "\x1e") {
			if c != "" {
				out = append(out, strings.Split(strings.TrimSuffix(c, "\x1f"), "\x1f"))
			}
		}
		_ = os.Remove(p)
		return out
	}
	var all [][]string
	running := func() []string {
		var out []string
		for _, l := range strings.Split(read(filepath.Join(state, "containers")), "\n") {
			if f := strings.Fields(l); len(f) == 4 && f[3] == "running" {
				out = append(out, f[1])
			}
		}
		slices.Sort(out)
		return out
	}

	// stop-writers: what writes is stopped with 45 s, the four stores stay up for the counts.
	stack()
	ok("", "stop-writers")
	if got := running(); !slices.Equal(got, []string{"clickhouse", "postgres", "valkey-admin", "valkey-api"}) {
		t.Errorf("after stop-writers these run: %v", got)
	}
	if out := ok("", "counts"); out != "1|2|3|4|5|6|7|8\n" {
		t.Errorf("counts: %q", out)
	}
	if out := ok("", "audit-head"); out != "7|abab\n" {
		t.Errorf("audit-head: %q", out)
	}
	got := calls()
	all = append(all, got...)
	for _, c := range got {
		if len(c) > 2 && c[1] == "exec" && !strings.Contains(strings.Join(c, " "), "default_transaction_read_only = on") {
			t.Errorf("a query that could write: %q", c)
		}
	}
	// A writer that stays up is a failure: the counts would be of a database that still changes.
	stack()
	write(filepath.Join(state, "stubborn"), "c-api\n", 0o644)
	fails("stop-writers")
	if err := os.Remove(filepath.Join(state, "stubborn")); err != nil {
		t.Fatal(err)
	}

	// down: PostgreSQL ends with 0 or nothing is removed, since its directory could not be set aside.
	stack()
	write(filepath.Join(state, "exit"), "137\n", 0o644)
	fails("down")
	if !strings.Contains(read(filepath.Join(state, "containers")), "c-postgres ") {
		t.Error("down removed the containers over a PostgreSQL that did not end cleanly")
	}
	if err := os.Remove(filepath.Join(state, "exit")); err != nil {
		t.Fatal(err)
	}
	calls()
	stack()
	ok("", "down")
	if read(filepath.Join(state, "containers")) != "" {
		t.Errorf("down left %q", read(filepath.Join(state, "containers")))
	}
	got = calls()
	all = append(all, got...)
	if !slices.ContainsFunc(got, func(c []string) bool { return len(c) > 3 && c[1] == "network" && c[2] == "rm" }) {
		t.Error("down left the networks")
	}

	// pg-shutdown: the data directory says so itself.
	write(filepath.Join(state, "controldata"), "Database cluster state:               shut down\n", 0o644)
	ok("", "pg-shutdown", "ctrlz/postgres:pre-adopt")
	write(filepath.Join(state, "controldata"), "Database cluster state:               in production\n", 0o644)
	fails("pg-shutdown", "ctrlz/postgres:pre-adopt")
	got = calls()
	all = append(all, got...)
	for _, c := range got {
		line := " " + strings.Join(c[1:], " ") + " "
		for _, need := range []string{" --network none ", " --pull never ", " -v ctrlz_pgdata:/var/lib/postgresql:ro "} {
			if !strings.Contains(line, need) {
				t.Errorf("pg_controldata runs without%s: %s", need, line)
			}
		}
	}

	// set-aside: the directory is renamed and a copy takes its name; PostgreSQL's is the directory below the volume.
	for name, sub := range map[string]string{"caddy_data": "", "pgdata": "18/docker"} {
		dir := filepath.Join(vol(name), filepath.FromSlash(sub))
		write(filepath.Join(dir, "PG_VERSION"), "18\n", 0o600)
		ok("", "set-aside", name)
		if read(filepath.Join(dir+".pre-adopt", "PG_VERSION")) != "18\n" || read(filepath.Join(dir, "PG_VERSION")) != "18\n" {
			t.Errorf("set-aside %s: the original or the copy is not there", name)
		}
		// A second time would take the copy for the original and write over the only good one.
		fails("set-aside", name)
	}
	// A database directory that is a link is refused before anything is renamed: the way back refuses it (`place`), so a run that set
	// it aside could never be brought back. Mutation: set-aside with path code of its own, which looks only at 18/docker, through the
	// link.
	linked := vol("pgdata")
	if err := os.RemoveAll(linked); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(linked, "real18", "docker", "PG_VERSION"), "18\n", 0o600)
	if err := os.Symlink("real18", filepath.Join(linked, "18")); err != nil {
		t.Logf("no symbolic link on this machine: %v", err)
	} else {
		fails("set-aside", "pgdata")
		if _, err := os.Lstat(filepath.Join(linked, "real18", "docker.pre-adopt")); err == nil {
			t.Error("a database behind a link was set aside")
		}
	}
	write(filepath.Join(vol("chdata"), "x"), "x", 0o600)
	write(filepath.Join(vol("hub_spool"), "x"), "x", 0o600)
	for _, shared := range []string{"chdata", "hub_spool", "../etc", "postgres"} {
		fails("set-aside", shared)
	}
	write(filepath.Join(vol("api_spool"), "x"), "x", 0o600)
	stack()
	fails("set-aside", "api_spool")
	if _, err := os.Stat(vol("api_spool") + ".pre-adopt"); err == nil {
		t.Error("a volume was renamed under a running container")
	}
	all = append(all, calls()...)

	// What the checks of 8 read.
	if out := ok("", "db-schema"); out != "139|140\n" {
		t.Errorf("db-schema: %q", out)
	}
	if out := ok("", "db-lease"); out != "1\n" {
		t.Errorf("db-lease: %q", out)
	}
	if out := ok("", "schema-dump"); out != "DUMP\n" {
		t.Errorf("schema-dump: %q", out)
	}
	if out := ok("", "schema-roles"); out != "ROLES\n" {
		t.Errorf("schema-roles: %q", out)
	}
	ok("", "keys-status")
	head := `{"kind":"head","audit_id":7,"audit_hash":"abab"}` + "\n"
	ok(head, "audit-verify")
	if read(filepath.Join(state, "head")) != head {
		t.Errorf("the head did not reach audit-verify: %q", read(filepath.Join(state, "head")))
	}

	// unhealthy-logs: only of what is not healthy, and never of the web side, whose lines hold request lines.
	for _, c := range []string{"c-api", "c-web-panel", "c-caddy"} {
		write(filepath.Join(state, "health-"+c), "exited unhealthy 1\n", 0o644)
	}
	out := ok("", "unhealthy-logs")
	if !strings.Contains(out, "lines of c-api") || strings.Contains(out, "lines of c-web") || strings.Contains(out, "lines of c-caddy") ||
		strings.Contains(out, "lines of c-worker") {
		t.Errorf("unhealthy-logs: %q", out)
	}
	all = append(all, calls()...)

	// verify-units: any word of systemd about a unit of adopt is a failure, and only those units are read.
	units := []string{"ctrlz-adopt-job.service", "ctrlz-adopt-back.service", "ctrlz-adopt-back.timer"}
	args := []string{"verify-units"}
	for _, u := range units {
		p := filepath.Join(work, "units", u)
		write(p, "[Unit]\n", 0o644)
		args = append(args, filepath.ToSlash(p))
	}
	ok("", args...)
	write(filepath.Join(state, "analyze"), "/etc/systemd/system/ctrlz-adopt-back.service:7: Unknown key name, ignoring.\n", 0o644)
	fails(args...)
	other := filepath.Join(work, "units", "sshd.service")
	write(other, "[Unit]\n", 0o644)
	fails("verify-units", args[1], args[2], filepath.ToSlash(other))
	fails("verify-units", args[1], args[2])

	for _, c := range all {
		if c[0] != "1" {
			t.Errorf("a docker call without a limit: %s", strings.Join(c[1:], " "))
		}
		if len(c) > 2 && c[1] == "stop" {
			if !regexp.MustCompile(`^stop -t (30|45) c-`).MatchString(strings.Join(c[1:], " ")) {
				t.Errorf("a stop without the grace of the step: %q", c[1:])
			}
		}
		if len(c) > 1 && c[1] == "volume" && (len(c) < 3 || c[2] != "inspect" && strings.Join(c[2:], " ") != "ls -q") {
			t.Errorf("a volume is changed by docker: %q", c[1:])
		}
	}
	if len(all) < 30 {
		t.Errorf("only %d calls were seen", len(all))
	}
}

// The verbs of the way back and of `cleanup` (10) move the data of every tenant back and delete what stands in its place. docker and
// timeout are stand-ins; what a real one does with these calls is asked by the adopt-back-* checks of scripts/adoptlab/old-layout.sh.
//
// Mutations: deleting the copy where no original waits, or before one is seen; putting a volume back under a container; taking a
// volume that is listed and not inspected for one that is not there; a way back that passes over a missing volume; removing a
// volume or pruning; an old stack that pulls or builds; a hung daemon that looks like a plain failure, or a slow start that looks
// like a hung one; a tag removed that is neither the old panel's nor adopt's; a docker call without a limit.
func TestHostAdoptScriptWayBackVerbs(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, state := filepath.Join(work, "bin"), filepath.Join(work, "state")
	write := func(p, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(p)
		return string(b)
	}
	there := func(p string) bool {
		_, err := os.Lstat(p)
		return err == nil
	}
	set := func(name, text string) { write(filepath.Join(state, name), text, 0o644) }
	clear := func(name string) { _ = os.Remove(filepath.Join(state, name)) }
	stack := func() {
		set("containers", "c-postgres postgres False running\nc-api api False running\nc-migrate migrate False exited\nc-oneoff migrate True running\n")
	}
	vol := func(name string) string { return filepath.Join(state, "vol", name) }
	// data is the directory of a volume that is set aside, and aside is where its original waits.
	data := func(name string) string {
		if name == "pgdata" {
			return filepath.Join(vol(name), "18", "docker")
		}
		return vol(name)
	}
	aside := func(name string) string { return data(name) + ".pre-adopt" }
	setAside := func(name string) {
		write(filepath.Join(aside(name), "whose"), "original", 0o600)
		write(filepath.Join(data(name), "whose"), "copy", 0o600)
	}
	s := "'" + filepath.ToSlash(state) + "'"
	write(filepath.Join(bin, "docker"), `#!/bin/sh
rec=$(printf '%s\037' "${UNDER_TIMEOUT:-0}" "$@")
printf '%s\036' "$rec" >> `+s+`/calls
st=`+s+`
if [ -f $st/fail ]; then case " $* " in *" $(cat $st/fail) "*) exit 1 ;; esac; fi
list() {
  svc= one=
  for a in "$@"; do
    case "$a" in
      label=com.docker.compose.service=*) svc=${a#label=com.docker.compose.service=} ;;
      label=com.docker.compose.oneoff=*) one=${a#label=com.docker.compose.oneoff=} ;;
    esac
  done
  while read -r id s o run; do
    [ -z "$svc" ] || [ "$s" = "$svc" ] || continue
    [ -z "$one" ] || [ "$o" = "$one" ] || continue
    echo "$id"
  done < $st/containers
}
drop() {
  : > $st/tmp
  while read -r id s o run; do [ "$id" = "$1" ] || echo "$id $s $o $run" >> $st/tmp; done < $st/containers
  mv $st/tmp $st/containers
}
case "$1" in
  ps) list "$@" ;;
  stop | tag | image) ;;
  exec)
    case "$*" in
      *clickhouse-client*)
        sql=$(cat)
        case "$sql" in
          "SHOW TABLES"*) i=0; while [ $i -lt "$(cat $st/views)" ]; do echo "mv_$i"; i=$((i + 1)); done ;;
          *) printf '%s\n' "$sql" > $st/applied; [ -f $st/noapply ] || echo 5 > $st/views ;;
        esac ;;
    esac ;;
  rm) shift 2; for id in "$@"; do grep -qx "$id" $st/stubborn 2>/dev/null || drop "$id"; done ;;
  network) if [ "$2" = ls ]; then echo net1; fi ;;
  volume)
    if [ "$2" = ls ]; then
      for d in "$st"/vol/*; do [ ! -d "$d" ] || echo "ctrlz_${d##*/}"; done
      exit 0
    fi
    for a in "$@"; do name=${a#ctrlz_}; done
    [ -d "$st/vol/$name" ] || exit 1
    echo "$st/vol/$name" ;;
  inspect)
    shift 3
    for want in "$@"; do
      while read -r id s o run; do [ "$id" != "$want" ] || echo "$s $run healthy 0"; done < $st/containers
    done ;;
  compose) pwd > $st/pwd ;;
  images) if grep -qx "$3" $st/tags 2>/dev/null; then echo 0123456789ab; fi ;;
esac
`, 0o755)
	// timeout ends a call of the words in `hang` as the real one does, with 124.
	write(filepath.Join(bin, "timeout"), "#!/bin/sh\n[ \"$1\" != -s ] || shift 2\nshift\nif [ -f "+s+"/hang ]; then case \" $* \" in *\" $(cat "+
		s+"/hang) \"*) exit 124 ;; esac; fi\nUNDER_TIMEOUT=1 exec \"$@\"\n", 0o755)
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "adoptscript", "host-adopt.sh"))
	stdin := ""
	run := func(args ...string) (int, string) {
		t.Helper()
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		cmd.Stdin = strings.NewReader(stdin)
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	ok := func(args ...string) string {
		t.Helper()
		code, out := run(args...)
		if code != 0 {
			t.Fatalf("%v: exit %d, %q", args, code, out)
		}
		return out
	}
	// ends runs a verb that must fail, and says how: 124 for a daemon that hangs and nothing else.
	ends := func(code int, args ...string) {
		t.Helper()
		got, out := run(args...)
		if got == 0 || (got == 124) != (code == 124) {
			t.Errorf("%v: exit %d, want %d: %q", args, got, code, out)
		}
	}
	var all []string
	calls := func() []string {
		t.Helper()
		p := filepath.Join(state, "calls")
		var out []string
		for _, c := range strings.Split(read(p), "\x1e") {
			if c == "" {
				continue
			}
			f := strings.Split(strings.TrimSuffix(c, "\x1f"), "\x1f")
			if f[0] != "1" {
				t.Errorf("a docker call without a limit: %s", strings.Join(f[1:], " "))
			}
			out = append(out, strings.Join(f[1:], " "))
		}
		_ = os.Remove(p)
		all = append(all, out...)
		return out
	}

	// pre-list: the disk says which were set aside, and only those of the eight.
	set("containers", "")
	if out := ok("pre-list"); out != "" {
		t.Errorf("pre-list of nothing: %q", out)
	}
	setAside("pgdata")
	setAside("caddy_data")
	write(filepath.Join(vol("hub_public"), "x"), "x", 0o600)
	write(filepath.Join(vol("chdata")+".pre-adopt", "x"), "x", 0o600)
	if out := ok("pre-list"); out != "pgdata\ncaddy_data\n" {
		t.Errorf("pre-list: %q", out)
	}
	set("fail", "volume ls")
	ends(1, "pre-list")
	clear("fail")
	set("hang", "volume ls")
	ends(124, "pre-list")
	set("hang", "volume inspect")
	ends(124, "pre-list")
	clear("hang")

	// A volume that is on the list and whose inspect fails, as one does when the daemon dies under the call, is not a volume that is
	// not there: every verb that moves or deletes by it ends as a failure and touches nothing. Mutation: `place` returning 1 on any
	// failure of inspect, with which pre-list, pre-remove and the way back say nothing of the volume and end with 0.
	set("fail", "ctrlz_pgdata")
	set("containers", "")
	for _, args := range [][]string{{"pre-list"}, {"pre-list", "whole"}, {"put-back", "pgdata"}, {"pre-remove", "pgdata"}} {
		ends(1, args...)
	}
	if read(filepath.Join(data("pgdata"), "whose")) != "copy" || read(filepath.Join(aside("pgdata"), "whose")) != "original" {
		t.Error("a volume that was not looked at was changed")
	}
	clear("fail")

	// With whole, as the way back asks, all eight have to be there; without it, as cleanup asks, one that is gone is passed over.
	// Mutation: the same skip for both.
	ends(1, "pre-list", "whole")
	var made []string
	for _, name := range []string{"valkey_api_data", "valkey_admin_data", "caddy_config", "api_spool", "artifacts"} {
		if err := os.MkdirAll(vol(name), 0o755); err != nil {
			t.Fatal(err)
		}
		made = append(made, vol(name))
	}
	if out := ok("pre-list", "whole"); out != "pgdata\ncaddy_data\n" {
		t.Errorf("pre-list whole: %q", out)
	}
	ends(1, "pre-list", "all")
	for _, dir := range made {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	calls()

	// new-down: every container of the project, one-offs too, then its networks; no Compose file and no volume.
	stack()
	ok("new-down")
	got := calls()
	if read(filepath.Join(state, "containers")) != "" || !slices.Contains(got, "stop -t 10 c-postgres c-api c-migrate c-oneoff") ||
		!slices.Contains(got, "network rm net1") {
		t.Errorf("new-down left %q after %q", read(filepath.Join(state, "containers")), got)
	}
	stack()
	set("stubborn", "c-api\n")
	ends(1, "new-down")
	clear("stubborn")
	stack()
	set("hang", "docker stop")
	ends(124, "new-down")
	clear("hang")
	calls()

	// put-back: nothing moves under a container; then the copy goes and the original takes its name, and a second call does nothing.
	stack()
	ends(1, "put-back", "pgdata")
	if read(filepath.Join(data("pgdata"), "whose")) != "copy" || !there(aside("pgdata")) {
		t.Error("put-back moved a volume under a container")
	}
	set("containers", "")
	for range 2 {
		ok("put-back", "pgdata")
		if read(filepath.Join(data("pgdata"), "whose")) != "original" || there(aside("pgdata")) {
			t.Errorf("put-back: %q, aside %v", read(filepath.Join(data("pgdata"), "whose")), there(aside("pgdata")))
		}
	}
	// A volume that was never set aside keeps what it holds.
	ok("put-back", "hub_public")
	if !there(filepath.Join(vol("hub_public"), "x")) {
		t.Error("put-back deleted a volume with no original")
	}
	ends(1, "put-back", "chdata")
	ends(1, "put-back", "api_spool")
	// A link at the name of an original is no original.
	if err := os.Symlink(vol("hub_public"), aside("hub_public")); err == nil {
		ends(1, "put-back", "hub_public")
		if !there(filepath.Join(vol("hub_public"), "x")) {
			t.Error("put-back followed a link")
		}
		_ = os.Remove(aside("hub_public"))
	}
	calls()

	// old-up: the old Compose file and settings, no pull and no build, after the three names are tagged back.
	dir := filepath.Join(work, "old", "deploy", "compose")
	write(filepath.Join(dir, "docker-compose.yml"), "name: ctrlz\n", 0o644)
	ends(1, "old-up", filepath.ToSlash(dir))
	write(filepath.Join(dir, ".env"), "CTRLZ_WEB_PANEL_IMAGE=\"ctrlz/web-panel:old\"\r\nCTRLZ_WEB_ADMIN_IMAGE=registry.example/admin@sha256:00\n", 0o600)
	ends(1, "old-up", filepath.ToSlash(work))
	ok("old-up", filepath.ToSlash(dir))
	got = calls()
	want := []string{"tag ctrlz/api:pre-adopt ctrlz/panel:dev", "tag ctrlz/web-panel:pre-adopt ctrlz/web-panel:old",
		"compose -p ctrlz -f docker-compose.yml --env-file .env up -d --pull never --no-build"}
	if !slices.Equal(got, want) {
		t.Errorf("old-up ran %q", got)
	}
	if pwd := strings.TrimSpace(read(filepath.Join(state, "pwd"))); !strings.HasSuffix(pwd, "old/deploy/compose") {
		t.Errorf("old-up ran Compose in %q", pwd)
	}
	set("hang", "docker tag")
	ends(124, "old-up", filepath.ToSlash(dir))
	set("hang", "docker compose")
	ends(1, "old-up", filepath.ToSlash(dir))
	clear("hang")
	calls()

	// old-data: the four stores alone, waited for. old-views: the SQL goes in only over a missing view, on standard input, and the
	// password of the migrator only from its file inside the container.
	ok("old-data", filepath.ToSlash(dir))
	if got := calls(); !slices.Equal(got, []string{
		"compose -p ctrlz -f docker-compose.yml --env-file .env up -d --pull never --no-build --wait postgres clickhouse valkey-api valkey-admin"}) {
		t.Errorf("old-data ran %q", got)
	}
	stack()
	ends(1, "old-views")
	set("containers", "c-clickhouse clickhouse False running\n")
	const up = "DROP VIEW IF EXISTS ctrlz.mv_domain;\nCREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_domain TO ctrlz.agg_domain AS SELECT 1;\n"
	stdin = up
	set("views", "5")
	if out := ok("old-views"); out != "" || there(filepath.Join(state, "applied")) {
		t.Errorf("old-views over five views: %q", out)
	}
	set("views", "4")
	if out := ok("old-views"); out != "made\n" || read(filepath.Join(state, "applied")) != up {
		t.Errorf("old-views over four views: %q, applied %q", out, read(filepath.Join(state, "applied")))
	}
	set("views", "4")
	set("noapply", "")
	ends(1, "old-views")
	clear("noapply")
	set("fail", "exec -i")
	ends(1, "old-views")
	clear("fail")
	stdin = ""
	for _, c := range calls() {
		if strings.HasPrefix(c, "exec ") && !strings.Contains(c, "cat /run/secrets/clickhouse_migrator_password") {
			t.Errorf("clickhouse-client without the password's file: %s", c)
		}
	}

	// old-health and old-ready.
	stack()
	if out := ok("old-health"); out != "postgres running healthy 0\napi running healthy 0\nmigrate exited healthy 0\n" {
		t.Errorf("old-health: %q", out)
	}
	set("containers", "")
	if out := ok("old-health"); out != "" {
		t.Errorf("old-health of nothing: %q", out)
	}
	set("containers", "c-api api False running\n")
	ends(1, "old-ready")
	set("containers", "c-api api False running\nc-admin admin False running\n")
	set("fail", "healthcheck http://127.0.0.1:8081/readyz")
	ends(1, "old-ready")
	clear("fail")
	set("containers", "c-api api False running\nc-admin admin False running\n")
	ok("old-ready")
	calls()

	// pre-remove: only what stands renamed.
	setAside("caddy_data")
	ok("pre-remove", "caddy_data")
	ok("pre-remove", "caddy_data")
	ok("pre-remove", "api_spool")
	if there(aside("caddy_data")) || read(filepath.Join(data("caddy_data"), "whose")) != "copy" {
		t.Error("pre-remove did not remove the original, or removed what is served")
	}
	ends(1, "pre-remove", "chdata")
	calls()

	// tags-remove: a name that is not the old panel's refuses all of them; a name that is gone is passed over.
	set("tags", "ctrlz/api:pre-adopt\n")
	ends(1, "tags-remove", "ctrlz/api:pre-adopt", "ctrlz/api:26.12.1")
	if got := calls(); len(got) != 0 {
		t.Errorf("tags-remove with a tag of a release ran %q", got)
	}
	ok("tags-remove", "ctrlz/api:pre-adopt", "ctrlz/panel:dev")
	got = calls()
	if !slices.Contains(got, "image rm ctrlz/api:pre-adopt") || slices.Contains(got, "image rm ctrlz/panel:dev") {
		t.Errorf("tags-remove ran %q", got)
	}

	for _, c := range all {
		if regexp.MustCompile(`(^| )(volume (rm|prune)|system |image prune|builder |container prune| --volumes| -v$)`).MatchString(c) {
			t.Errorf("the way back removes what it must not: %s", c)
		}
	}
	if len(all) < 30 {
		t.Errorf("only %d calls were seen", len(all))
	}
}
